//! Servidor TCP / UDP Discovery de ultra baja latencia para comunicación con NFC Bridge Android.
//!
//! Es el núcleo de transporte en Windows: gestiona las conexiones entrantes (TCP, USB AOA, etc.),
//! responde al auto-descubrimiento UDP en la red local y sincroniza el estado en vivo hacia
//! el lector virtual CCID y las aplicaciones de escritorio vía IPC Named Pipe.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex, Notify};
use tracing::{debug, error, info, warn};

use crate::emulator::ccid_handler::is_write_apdu;
use crate::emulator::CcidHandler;
use crate::ipc::events::IpcEvent;
use crate::network::pairing_manager::{
    parse_hello_paused, HelloAuthOutcome, HelloAuthResult, PairingManager,
};
use crate::network::tls_cert;
use crate::protocol::codec::{FrameCodec, StreamFrameDecoder};
use crate::protocol::constants::DEFAULT_TCP_PORT;
use crate::protocol::crc::compute_crc16;
use crate::protocol::frame::{NfcBridgeFrame, TagInfo};
use crate::protocol::message_type::{MessageType, TransceiveStatus};

#[derive(Debug, Clone, Default)]
pub struct DriverRuntimeStatus {
    pub connected: bool,
    pub device_name: Option<String>,
    pub endpoint: Option<String>,
    pub transport: Option<String>,
    pub mobile_id: Option<String>,
    pub device_os: Option<String>,
    pub active_device_id: Option<String>,
    pub last_active_device_id: Option<(String, Instant)>,
    pub latency_ms: u64,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub tag_present: bool,
    pub tag_uid: Option<String>,
    pub tag_technologies: Vec<String>,
    pub current_tag: Option<TagInfo>,
}

type PendingTransceive = Arc<Mutex<Option<(u16, oneshot::Sender<Vec<u8>>)>>>;
type LastUsbPeer = StdMutex<Option<(String, Option<String>, Option<String>)>>;
type PendingSwitch = Arc<Mutex<Option<(String, oneshot::Sender<bool>)>>>;
type ApprovedSyncSwitch = Arc<Mutex<Option<(Option<String>, String, Instant)>>>;

pub struct BridgeTcpServer {
    event_tx: broadcast::Sender<IpcEvent>,
    ccid_handler: Arc<Mutex<CcidHandler>>,
    pairing: Arc<PairingManager>,
    sequence_counter: AtomicU16,
    active_client_tx: Arc<Mutex<Option<mpsc::Sender<NfcBridgeFrame>>>>,
    pending_transceive: PendingTransceive,
    runtime_status: Arc<Mutex<DriverRuntimeStatus>>,
    is_paused: AtomicBool,
    read_only_mode: AtomicBool,
    disconnect_notify: Arc<Notify>,
    tls_acceptor: Option<tokio_rustls::TlsAcceptor>,
    tcp_enabled: Arc<AtomicBool>,
    wfd_accept_allowed: Arc<AtomicBool>,
    wfd_host_ip: Arc<StdMutex<Option<String>>>,
    usb_auto_connect: AtomicBool,
    usb_active: AtomicBool,
    last_usb_peer: LastUsbPeer,
    tcp_rebind_notify: Arc<Notify>,
    pending_switch: PendingSwitch,
    approved_sync_switch: ApprovedSyncSwitch,
}

impl BridgeTcpServer {
    pub fn with_pairing(
        event_tx: broadcast::Sender<IpcEvent>,
        ccid_handler: Arc<Mutex<CcidHandler>>,
        pairing: Arc<PairingManager>,
    ) -> Self {
        let tls_acceptor = match tls_cert::load_or_create_default() {
            Ok(id) => {
                pairing.set_tcp_cert_sha256(Some(id.cert_sha256_hex));
                Some(id.acceptor)
            }
            Err(e) => {
                warn!("No se pudo inicializar certificado TLS local: {}", e);
                None
            }
        };
        let initial_ro = pairing.get_read_only_mode();
        if let Ok(mut handler) = ccid_handler.try_lock() {
            handler.set_read_only(initial_ro);
        }
        Self {
            event_tx,
            ccid_handler,
            pairing,
            sequence_counter: AtomicU16::new(1),
            active_client_tx: Arc::new(Mutex::new(None)),
            pending_transceive: Arc::new(Mutex::new(None)),
            runtime_status: Arc::new(Mutex::new(DriverRuntimeStatus::default())),
            is_paused: AtomicBool::new(false),
            read_only_mode: AtomicBool::new(initial_ro),
            disconnect_notify: Arc::new(Notify::new()),
            tls_acceptor,
            tcp_enabled: Arc::new(AtomicBool::new(true)),
            wfd_accept_allowed: Arc::new(AtomicBool::new(false)),
            wfd_host_ip: Arc::new(StdMutex::new(None)),
            usb_auto_connect: AtomicBool::new(true),
            usb_active: AtomicBool::new(false),
            last_usb_peer: StdMutex::new(None),
            tcp_rebind_notify: Arc::new(Notify::new()),
            pending_switch: Arc::new(Mutex::new(None)),
            approved_sync_switch: Arc::new(Mutex::new(None)),
        }
    }

    pub fn trigger_tcp_rebind(&self) {
        self.tcp_rebind_notify.notify_waiters();
    }

    pub async fn clear_last_active_device(&self) {
        let mut st = self.runtime_status.lock().await;
        st.last_active_device_id = None;
    }

    pub async fn mark_approved_sync_switch(&self, mobile_id: Option<String>, transport: String) {
        let mut guard = self.approved_sync_switch.lock().await;
        *guard = Some((mobile_id, transport, Instant::now() + Duration::from_secs(20)));
    }

    pub async fn respond_mobile_switch(&self, request_id: &str, accept: bool) -> bool {
        let mut guard = self.pending_switch.lock().await;
        if let Some((ref cur_id, _)) = *guard {
            if cur_id == request_id {
                if let Some((_, tx)) = guard.take() {
                    let _ = tx.send(accept);
                    let _ = self.event_tx.send(IpcEvent::PendingMobileSwitchCleared {
                        request_id: request_id.to_string(),
                    });
                    return true;
                }
            }
        }
        false
    }

    async fn confirm_mobile_takeover_if_needed(
        &self,
        auth_res: &HelloAuthResult,
        device_label: &str,
        is_fresh_qr_pair: bool,
    ) -> bool {
        let (is_connected, active_id, last_active_id) = {
            let st = self.runtime_status.lock().await;
            let recent_last = st
                .last_active_device_id
                .as_ref()
                .filter(|(_, ts)| ts.elapsed() < Duration::from_secs(45))
                .map(|(id, _)| id.clone());
            (st.connected, st.active_device_id.clone(), recent_last)
        };
        let previous_id = if is_connected { active_id } else { last_active_id };
        if previous_id.is_none() || previous_id == auth_res.device_id {
            return true;
        }
        if self.pairing.get_auto_accept_mobile_switch() || is_fresh_qr_pair {
            if is_connected {
                self.disconnect_notify.notify_waiters();
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            return true;
        }
        {
            let mut app_guard = self.approved_sync_switch.lock().await;
            if let Some((ref exp_mid, ref exp_tr, expires)) = *app_guard {
                if Instant::now() < expires && *exp_tr == auth_res.transport {
                    let mid_match = match (exp_mid, &auth_res.mobile_id) {
                        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                        _ => true,
                    };
                    if mid_match {
                        *app_guard = None;
                        self.disconnect_notify.notify_waiters();
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        return true;
                    }
                }
            }
        }

        let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
        let req_id = format!("sw-{}-{}", seq, std::process::id());
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self.pending_switch.lock().await;
            if let Some((old_id, old_tx)) = guard.take() {
                let _ = old_tx.send(false);
                let _ = self.event_tx.send(IpcEvent::PendingMobileSwitchCleared {
                    request_id: old_id,
                });
            }
            *guard = Some((req_id.clone(), tx));
        }

        let _ = self.event_tx.send(IpcEvent::PendingMobileSwitch {
            request_id: req_id.clone(),
            device_id: auth_res.device_id.clone(),
            device_name: device_label.to_string(),
            mobile_id: auth_res.mobile_id.clone(),
            device_os: Some(auth_res.device_os.clone()),
            transport: auth_res.transport.clone(),
        });

        let accepted = match tokio::time::timeout(Duration::from_secs(25), rx).await {
            Ok(Ok(val)) => val,
            _ => false,
        };
        {
            let mut guard = self.pending_switch.lock().await;
            if guard.as_ref().is_some_and(|(id, _)| id == &req_id) {
                *guard = None;
            }
        }
        let _ = self.event_tx.send(IpcEvent::PendingMobileSwitchCleared {
            request_id: req_id,
        });

        if accepted {
            self.disconnect_notify.notify_waiters();
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        accepted
    }

    pub fn is_tcp_enabled(&self) -> bool {
        self.tcp_enabled.load(Ordering::Relaxed)
    }

    pub fn is_usb_connected(&self) -> bool {
        self.usb_active.load(Ordering::Relaxed)
    }

    pub fn get_last_usb_peer_sync(&self) -> Option<(String, Option<String>, Option<String>)> {
        self.last_usb_peer.lock().ok().and_then(|g| g.clone())
    }

    pub fn clear_last_usb_peer_sync(&self) {
        if let Ok(mut g) = self.last_usb_peer.lock() {
            *g = None;
        }
    }

    pub fn get_connected_peer_meta_sync(&self) -> Option<(String, Option<String>, Option<String>)> {
        let st = self.runtime_status.try_lock().ok()?;
        if st.connected {
            Some((
                st.device_name.clone()?,
                st.mobile_id.clone(),
                st.device_os.clone(),
            ))
        } else {
            None
        }
    }

    pub fn is_usb_auto_connect(&self) -> bool {
        self.usb_auto_connect.load(Ordering::Relaxed)
    }

    pub async fn set_usb_auto_connect(&self, enabled: bool) {
        self.usb_auto_connect.store(enabled, Ordering::Relaxed);
        self.send_usb_priority_hint(enabled).await;
    }

    pub async fn send_usb_priority_hint(&self, auto_usb_priority: bool) {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        if let Some(tx) = client_tx {
            let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
            let payload = serde_json::json!({ "auto_usb_priority": auto_usb_priority }).to_string();
            let frame = NfcBridgeFrame::new(MessageType::UsbPriorityHint, seq, payload.into_bytes());
            let _ = tx.send(frame).await;
        }
    }

    pub fn set_wfd_accept_allowed(&self, allowed: bool, wfd_ip: Option<String>) {
        self.wfd_accept_allowed.store(allowed, Ordering::Relaxed);
        if let Ok(mut guard) = self.wfd_host_ip.lock() {
            *guard = wfd_ip;
        }
    }

    pub async fn set_tcp_enabled(&self, enabled: bool) {
        self.tcp_enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.disconnect_if_tcp_lan().await;
        }
    }

    pub async fn disconnect_if_endpoint_starts_with(&self, prefix: &str) {
        let matches = {
            let st = self.runtime_status.lock().await;
            st.connected
                && st
                    .endpoint
                    .as_deref()
                    .map(|ep| ep.starts_with(prefix))
                    .unwrap_or(false)
        };
        if matches {
            self.disconnect_active().await;
        }
    }

    pub async fn disconnect_if_tcp_lan(&self) {
        let matches = {
            let st = self.runtime_status.lock().await;
            st.connected
                && st
                    .endpoint
                    .as_deref()
                    .map(|ep| {
                        !ep.starts_with("USB-AOA")
                            && !ep.starts_with("Bluetooth")
                            && ep != "Cloud Relay"
                            && !is_wfd_endpoint_str(ep, &self.wfd_host_ip)
                    })
                    .unwrap_or(false)
        };
        if matches {
            self.disconnect_active().await;
        }
    }

    pub async fn disconnect_if_wfd(&self) {
        let matches = {
            let st = self.runtime_status.lock().await;
            st.connected
                && st
                    .endpoint
                    .as_deref()
                    .map(|ep| is_wfd_endpoint_str(ep, &self.wfd_host_ip))
                    .unwrap_or(false)
        };
        if matches {
            self.disconnect_active().await;
        }
    }

    fn should_accept_tcp_socket(&self, socket: &TcpStream, peer_addr: SocketAddr) -> bool {
        if self.tcp_enabled.load(Ordering::Relaxed) {
            return true;
        }
        if !self.wfd_accept_allowed.load(Ordering::Relaxed) {
            return false;
        }
        let peer_ip = peer_addr.ip().to_string();
        if peer_ip.starts_with("192.168.137.") || peer_ip.starts_with("192.168.49.") {
            return true;
        }
        if let Ok(local) = socket.local_addr() {
            let local_ip = local.ip().to_string();
            if let Ok(guard) = self.wfd_host_ip.lock() {
                if guard.as_deref() == Some(local_ip.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    pub async fn update_active_device_name(&self, device_id: &str, new_name: &str) {
        let updated = {
            let mut st = self.runtime_status.lock().await;
            if st.connected && st.active_device_id.as_deref() == Some(device_id) {
                st.device_name = Some(new_name.to_string());
                true
            } else {
                false
            }
        };
        if updated {
            let evt = self.get_status_event().await;
            let _ = self.event_tx.send(evt);
        }
    }

    pub async fn get_status_event(&self) -> IpcEvent {
        let st = self.runtime_status.lock().await;
        IpcEvent::Status {
            connected: st.connected,
            device_name: st.device_name.clone(),
            latency_ms: st.latency_ms,
            paused: self.is_paused.load(Ordering::Relaxed),
            pause_reason: st.pause_reason.clone(),
            tag_present: st.tag_present,
            tag_uid: st.tag_uid.clone(),
            tag_technologies: st.tag_technologies.clone(),
            read_only_mode: self.read_only_mode.load(Ordering::Relaxed),
            transport: st.transport.clone(),
            mobile_id: st.mobile_id.clone(),
            device_os: st.device_os.clone(),
            active_device_id: st.active_device_id.clone(),
        }
    }

    pub fn is_read_only_mode(&self) -> bool {
        self.read_only_mode.load(Ordering::Relaxed)
    }

    pub async fn set_read_only_mode(&self, enabled: bool) {
        self.read_only_mode.store(enabled, Ordering::Relaxed);
        self.pairing.set_read_only_mode(enabled);
        {
            let mut handler = self.ccid_handler.lock().await;
            handler.set_read_only(enabled);
        }
        let status_evt = self.get_status_event().await;
        let _ = self.event_tx.send(status_evt);
    }

    async fn apply_pause_state(&self, paused: bool, reason: Option<String>) {
        self.is_paused.store(paused, Ordering::Relaxed);
        {
            let mut st = self.runtime_status.lock().await;
            st.paused = paused;
            st.pause_reason = if paused {
                Some(
                    reason
                        .filter(|r| !r.trim().is_empty() && !r.eq_ignore_ascii_case("none"))
                        .unwrap_or_else(|| "manual".to_string()),
                )
            } else {
                None
            };
            if paused {
                st.tag_present = false;
                st.tag_uid = None;
                st.tag_technologies.clear();
                st.current_tag = None;
            }
        }
        if paused {
            let mut handler = self.ccid_handler.lock().await;
            handler.set_tag(None);
        }
        let status_evt = self.get_status_event().await;
        let _ = self.event_tx.send(status_evt);
    }

    pub async fn set_paused(&self, paused: bool) {
        let reason_str = if paused { "manual" } else { "none" };
        self.apply_pause_state(paused, if paused { Some("manual".to_string()) } else { None })
            .await;
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        if let Some(tx) = client_tx {
            let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
            let payload = serde_json::json!({ "paused": paused, "reason": reason_str }).to_string();
            let frame = NfcBridgeFrame::new(MessageType::DeviceState, seq, payload.into_bytes());
            let _ = tx.send(frame).await;
        }
    }

    pub async fn disconnect_active(&self) {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        if let Some(tx) = client_tx {
            let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
            let payload = br#"{"reason":"manual_disconnect"}"#.to_vec();
            let frame = NfcBridgeFrame::new(MessageType::Disconnect, seq, payload);
            let _ = tx.send(frame).await;
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        self.disconnect_notify.notify_waiters();
    }

    pub async fn switch_active_transport(&self, payload_json: String) {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        if let Some(tx) = client_tx {
            let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
            let frame = NfcBridgeFrame::new(
                MessageType::SwitchTransport,
                seq,
                payload_json.into_bytes(),
            );
            let _ = tx.send(frame).await;
        }
    }

    pub async fn notify_profile_revoked(&self, payload_json: String, disconnect_session: bool) {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        if let Some(tx) = client_tx {
            let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
            let frame = NfcBridgeFrame::new(
                MessageType::ProfileRevoked,
                seq,
                payload_json.into_bytes(),
            );
            let _ = tx.send(frame).await;
            if disconnect_session {
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        }
        if disconnect_session {
            self.disconnect_notify.notify_waiters();
        }
    }

    /// Inicia el listener TCP y el responder UDP de auto-descubrimiento (puerto configurable).
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        loop {
            let port = self.pairing.get_tcp_port();
            let addr = format!("0.0.0.0:{}", port);
            let listener = match TcpListener::bind(&addr).await {
                Ok(l) => l,
                Err(e) => {
                    if port != DEFAULT_TCP_PORT {
                        warn!(
                            "No se pudo enlazar puerto manual {} ({}); usando {} por defecto.",
                            port, e, DEFAULT_TCP_PORT
                        );
                        TcpListener::bind(format!("0.0.0.0:{}", DEFAULT_TCP_PORT)).await?
                    } else {
                        return Err(e.into());
                    }
                }
            };
            let active_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
            let cert_fp = self.pairing.get_tcp_cert_sha256();
            info!(
                "Driver TCP{} escuchando en 0.0.0.0:{} (Esperando teléfono móvil)",
                if self.tls_acceptor.is_some() { "+TLS" } else { "" },
                active_port
            );

            let udp_stop = Arc::new(Notify::new());
            let udp_stop_task = Arc::clone(&udp_stop);
            let pc_name = self.pairing.pc_name().to_string();
            let tcp_enabled_udp = Arc::clone(&self.tcp_enabled);
            tokio::spawn(async move {
                tokio::select! {
                    _ = udp_stop_task.notified() => {},
                    res = Self::run_udp_discovery_responder(
                        active_port,
                        pc_name,
                        cert_fp,
                        tcp_enabled_udp,
                    ) => {
                        if let Err(e) = res {
                            warn!("UDP discovery responder en driver finalizó con error: {}", e);
                        }
                    }
                }
            });

            let mut rebind_requested = false;
            loop {
                tokio::select! {
                    _ = self.tcp_rebind_notify.notified() => {
                        info!("Reiniciando escucha TCP/UDP por cambio de configuración de red...");
                        rebind_requested = true;
                        break;
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((socket, peer_addr)) => {
                                if !self.should_accept_tcp_socket(&socket, peer_addr) {
                                    debug!(
                                        "Conexión TCP rechazada desde {} (Red Local TCP desactivada)",
                                        peer_addr
                                    );
                                    drop(socket);
                                    continue;
                                }
                                info!("Dispositivo móvil conectado vía TCP desde: {}", peer_addr);
                                let server = Arc::clone(&self);
                                tokio::spawn(async move {
                                    server.handle_client(socket, peer_addr.to_string()).await;
                                });
                            }
                            Err(e) => {
                                error!("Error al aceptar conexión TCP: {}", e);
                                break;
                            }
                        }
                    }
                }
            }
            udp_stop.notify_waiters();
            drop(listener);
            if rebind_requested {
                tokio::time::sleep(Duration::from_millis(80)).await;
            } else {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }

    async fn run_udp_discovery_responder(
        port: u16,
        pc_name: String,
        cert_sha256: Option<String>,
        tcp_enabled: Arc<AtomicBool>,
    ) -> anyhow::Result<()> {
        let addr = SocketAddr::from(([0, 0, 0, 0], port));
        let socket = UdpSocket::bind(addr).await?;
        info!("Driver UDP auto-descubrimiento activo en {}", addr);

        let mut buf = [0u8; 1024];
        let mut last_logged: HashMap<String, Instant> = HashMap::new();

        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer_addr)) => {
                    if !tcp_enabled.load(Ordering::Relaxed) {
                        continue;
                    }
                    let msg = String::from_utf8_lossy(&buf[..len]);
                    if msg.contains("NFC_BRIDGE_DISCOVERY") {
                        let pc_id = format!(
                            "{:04X}{:04X}",
                            compute_crc16(pc_name.as_bytes()),
                            compute_crc16(&port.to_le_bytes())
                        );
                        let mut resp_json = serde_json::json!({
                            "id": pc_id,
                            "name": pc_name,
                            "port": port,
                            "model": "WINDOWS",
                            "status": "ready"
                        });
                        if let (Some(ref c), Some(obj)) = (&cert_sha256, resp_json.as_object_mut()) {
                            obj.insert("cert".to_string(), serde_json::Value::String(c.clone()));
                        }
                        let response = resp_json.to_string();
                        if let Err(e) = socket.send_to(response.as_bytes(), peer_addr).await {
                            warn!("Error respondiendo descubrimiento UDP a {}: {}", peer_addr, e);
                        } else {
                            let peer_ip = peer_addr.ip().to_string();
                            let now = Instant::now();
                            let should_log = last_logged
                                .get(&peer_ip)
                                .map(|prev| now.duration_since(*prev) >= Duration::from_secs(3))
                                .unwrap_or(true);
                            if should_log {
                                last_logged.insert(peer_ip, now);
                                info!("Descubrimiento Wi-Fi respondido a {} (PC: '{}')", peer_addr, pc_name);
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!("Error recibiendo datagrama UDP: {}", e);
                }
            }
        }
    }

    /// Envía un comando transceive crudo / APDU al teléfono Android conectado y espera la respuesta.
    pub async fn transceive(&self, payload: Vec<u8>) -> Option<Vec<u8>> {
        if self.is_paused.load(Ordering::Relaxed) {
            return None;
        }
        if self.read_only_mode.load(Ordering::Relaxed) && is_write_apdu(&payload) {
            warn!("Escritura APDU bloqueada por política Solo Lectura en el driver");
            return Some(vec![0x69, 0x82]);
        }

        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        }?;

        let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
        let (resp_tx, resp_rx) = oneshot::channel();

        {
            let mut pending = self.pending_transceive.lock().await;
            *pending = Some((seq, resp_tx));
        }

        let wire_payload = FrameCodec::encode_transceive_req(1500, &payload);
        let frame = NfcBridgeFrame::new(MessageType::TransceiveReq, seq, wire_payload);
        if let Err(e) = client_tx.send(frame).await {
            warn!("Fallo al encolar TRANSCEIVE_REQ para el móvil: {}", e);
            let mut pending = self.pending_transceive.lock().await;
            *pending = None;
            return None;
        }

        match tokio::time::timeout(Duration::from_secs(2), resp_rx).await {
            Ok(Ok(response_bytes)) => {
                if let Some((status, data)) = FrameCodec::decode_transceive_resp(&response_bytes) {
                    if status == TransceiveStatus::Success || !data.is_empty() {
                        Some(data)
                    } else {
                        None
                    }
                } else {
                    Some(response_bytes)
                }
            }
            Ok(Err(_)) => {
                debug!("Canal oneshot cancelado antes de recibir respuesta");
                None
            }
            Err(_) => {
                warn!("Timeout esperando respuesta TRANSCEIVE_RESP del móvil (seq={})", seq);
                let mut pending = self.pending_transceive.lock().await;
                *pending = None;
                None
            }
        }
    }

    /// Realiza una lectura técnica completa (solo lectura) de la etiqueta actualmente presente.
    pub async fn inspect_attached_tag(&self) -> IpcEvent {
        let (connected, paused, tag_opt, techs) = {
            let st = self.runtime_status.lock().await;
            (
                st.connected,
                st.paused || self.is_paused.load(Ordering::Relaxed),
                st.current_tag.clone(),
                st.tag_technologies.clone(),
            )
        };

        let Some(tag) = tag_opt.filter(|_| connected && !paused) else {
            return IpcEvent::TagInspected {
                uid: String::new(),
                technologies: Vec::new(),
                atqa_hex: String::new(),
                sak_hex: String::new(),
                historical_hex: String::new(),
                get_version_hex: None,
                pages_hex: String::new(),
                page_size: 4,
                cfg_pages_hex: None,
                cfg_start_page: None,
                type4_cc_hex: None,
                type4_ndef_hex: String::new(),
                read_error: Some(if !connected {
                    "Dispositivo desconectado".to_string()
                } else if paused {
                    "Puente NFC en pausa".to_string()
                } else {
                    "No hay ninguna etiqueta NFC presente".to_string()
                }),
            };
        };

        let uid = tag.uid_hex();
        let atqa_hex = if tag.atqa != 0 {
            format!("0x{:04X}", tag.atqa)
        } else {
            String::new()
        };
        let sak_hex = if tag.is_nfc_a() || tag.sak != 0 {
            format!("0x{:02X}", tag.sak)
        } else {
            String::new()
        };
        let historical_hex = encode_hex_upper(&tag.historical_bytes);

        let mut get_version_hex: Option<String> = None;
        let mut pages_buf: Vec<u8> = Vec::new();
        let mut page_size: u8 = 4;
        let mut cfg_pages_hex: Option<String> = None;
        let mut cfg_start_page: Option<u16> = None;
        let mut type4_cc_hex: Option<String> = None;
        let mut type4_ndef_buf: Vec<u8> = Vec::new();
        let mut read_error: Option<String> = None;

        if tag.is_iso_dep() {
            // 1) GET_VERSION ISO-wrapped (DESFire / NTAG 424 DNA)
            if let Some(resp) = self.transceive(vec![0x90, 0x60, 0x00, 0x00, 0x00]).await {
                if resp.len() >= 9
                    && (resp.ends_with(&[0x91, 0xAF])
                        || resp.ends_with(&[0x90, 0x00])
                        || resp.ends_with(&[0x91, 0x00]))
                {
                    get_version_hex = Some(encode_hex_upper(&resp[..resp.len() - 2]));
                }
            }
            // 2) Type 4 NDEF Tag Application
            if is_sw_ok_opt(
                self.transceive(vec![
                    0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
                ])
                .await
                .as_deref(),
            ) && is_sw_ok_opt(
                self.transceive(vec![0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03])
                    .await
                    .as_deref(),
            ) {
                if let Some(cc_resp) = self.transceive(vec![0x00, 0xB0, 0x00, 0x00, 0x0F]).await {
                    if is_sw_ok(&cc_resp) && cc_resp.len() >= 13 {
                        let cc = &cc_resp[..cc_resp.len() - 2];
                        type4_cc_hex = Some(encode_hex_upper(cc));
                        let (fid_hi, fid_lo) = if cc.len() >= 11 {
                            (cc[9], cc[10])
                        } else {
                            (0xE1, 0x04)
                        };
                        if is_sw_ok_opt(
                            self.transceive(vec![0x00, 0xA4, 0x00, 0x0C, 0x02, fid_hi, fid_lo])
                                .await
                                .as_deref(),
                        ) {
                            if let Some(len_resp) =
                                self.transceive(vec![0x00, 0xB0, 0x00, 0x00, 0x02]).await
                            {
                                if is_sw_ok(&len_resp) && len_resp.len() >= 4 {
                                    let ndef_len =
                                        u16::from_be_bytes([len_resp[0], len_resp[1]]) as usize;
                                    let capped = ndef_len.min(8192);
                                    let mut off = 0usize;
                                    while off < capped {
                                        let chunk = (capped - off).min(128) as u8;
                                        let file_off = (2 + off) as u16;
                                        let cmd = vec![
                                            0x00,
                                            0xB0,
                                            (file_off >> 8) as u8,
                                            (file_off & 0xFF) as u8,
                                            chunk,
                                        ];
                                        let Some(part) = self.transceive(cmd).await else {
                                            break;
                                        };
                                        if !is_sw_ok(&part) || part.len() <= 2 {
                                            break;
                                        }
                                        let data = &part[..part.len() - 2];
                                        if data.is_empty() {
                                            break;
                                        }
                                        type4_ndef_buf.extend_from_slice(data);
                                        off += data.len();
                                    }
                                    if type4_ndef_buf.len() > capped {
                                        type4_ndef_buf.truncate(capped);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if tag.is_mifare_ultralight()
            || (tag.is_nfc_a() && !tag.is_mifare_classic() && tag.sak == 0x00)
        {
            page_size = 4;
            if let Some(p0) = self.transceive(vec![0x30, 0x00]).await {
                if !p0.is_empty() {
                    let take = p0.len().min(16);
                    pages_buf.extend_from_slice(&p0[..take]);
                }
            } else {
                read_error = Some("Sin respuesta al leer las páginas iniciales".to_string());
            }

            if pages_buf.len() >= 16 {
                let cc_size = if pages_buf[12] == 0xE1 {
                    (pages_buf[14] as usize) * 8
                } else {
                    0
                };
                let max_bytes = if cc_size > 0 {
                    (16 + cc_size + 16).min(1024)
                } else {
                    256
                };

                let mut page = 4usize;
                while pages_buf.len() < max_bytes && page <= 240 {
                    let Some(chunk) = self.transceive(vec![0x30, page as u8]).await else {
                        if pages_buf.len() <= 16 {
                            read_error = Some(
                                "Lectura de páginas NDEF bloqueada o fuera de alcance".to_string(),
                            );
                        }
                        break;
                    };
                    if chunk.is_empty() {
                        break;
                    }
                    let take = chunk.len().min(16);
                    pages_buf.extend_from_slice(&chunk[..take]);
                    if type2_tlv_complete(&pages_buf[16..]) {
                        break;
                    }
                    page += 4;
                }

                // Probar GET_VERSION al final para no dejar en HALT etiquetas Ultralight sin soporte 0x60
                if let Some(ver) = self.transceive(vec![0x60]).await {
                    if ver.len() >= 7 {
                        get_version_hex = Some(encode_hex_upper(&ver));
                        if let Some(cfg_page) = ntag_config_base_page(&ver) {
                            if let Some(cfg) = self.transceive(vec![0x30, cfg_page]).await {
                                if !cfg.is_empty() {
                                    cfg_start_page = Some(cfg_page as u16);
                                    cfg_pages_hex =
                                        Some(encode_hex_upper(&cfg[..cfg.len().min(16)]));
                                }
                            }
                        }
                    }
                }
            }
        }

        IpcEvent::TagInspected {
            uid,
            technologies: techs,
            atqa_hex,
            sak_hex,
            historical_hex,
            get_version_hex,
            pages_hex: encode_hex_upper(&pages_buf),
            page_size,
            cfg_pages_hex,
            cfg_start_page,
            type4_cc_hex,
            type4_ndef_hex: encode_hex_upper(&type4_ndef_buf),
            read_error,
        }
    }

    /// Escribe un mensaje NDEF (en bytes hexadecimales) sobre la etiqueta NFC actualmente presente.
    pub async fn write_attached_tag(&self, ndef_hex: &str, verify: bool) -> IpcEvent {
        let Some(ndef_bytes) = decode_hex_bytes(ndef_hex) else {
            return IpcEvent::TagWriteResult {
                success: false,
                bytes_written: 0,
                verified: false,
                message: "Payload NDEF inválido (hex)".to_string(),
            };
        };
        if self.read_only_mode.load(Ordering::Relaxed) {
            return IpcEvent::TagWriteResult {
                success: false,
                bytes_written: 0,
                verified: false,
                message: "Modo Solo Lectura activo en el driver".to_string(),
            };
        }

        let (connected, paused, tag_opt) = {
            let st = self.runtime_status.lock().await;
            (
                st.connected,
                st.paused || self.is_paused.load(Ordering::Relaxed),
                st.current_tag.clone(),
            )
        };
        let Some(tag) = tag_opt.filter(|_| connected && !paused) else {
            return IpcEvent::TagWriteResult {
                success: false,
                bytes_written: 0,
                verified: false,
                message: if !connected {
                    "Dispositivo móvil desconectado".to_string()
                } else if paused {
                    "Puente NFC en pausa".to_string()
                } else {
                    "Acerca una etiqueta NFC al teléfono para escribir".to_string()
                },
            };
        };

        if tag.is_iso_dep() {
            let err = |msg: String| IpcEvent::TagWriteResult {
                success: false,
                bytes_written: 0,
                verified: false,
                message: msg,
            };
            if !is_sw_ok_opt(
                self.transceive(vec![
                    0x00, 0xA4, 0x04, 0x00, 0x07, 0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01, 0x00,
                ])
                .await
                .as_deref(),
            ) {
                return err("La etiqueta Type 4 no expone la aplicación NDEF".to_string());
            }
            if !is_sw_ok_opt(
                self.transceive(vec![0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03])
                    .await
                    .as_deref(),
            ) {
                return err("No se pudo seleccionar el archivo CC (E103)".to_string());
            }
            let Some(cc_resp) = self.transceive(vec![0x00, 0xB0, 0x00, 0x00, 0x0F]).await else {
                return err("Sin respuesta leyendo Capability Container Type 4".to_string());
            };
            if !is_sw_ok(&cc_resp) || cc_resp.len() < 15 {
                return err("Capability Container Type 4 inválido".to_string());
            }
            let cc = &cc_resp[..cc_resp.len() - 2];
            if cc.len() >= 15 && cc[14] != 0x00 {
                return err("Etiqueta Type 4 protegida contra escritura".to_string());
            }
            let fid_hi = cc.get(9).copied().unwrap_or(0xE1);
            let fid_lo = cc.get(10).copied().unwrap_or(0x04);
            let max_file_size = u16::from_be_bytes([
                cc.get(11).copied().unwrap_or(0x04),
                cc.get(12).copied().unwrap_or(0x00),
            ]) as usize;
            let needed = ndef_bytes.len() + 2;
            if max_file_size > 0 && needed > max_file_size {
                return err(format!(
                    "Mensaje NDEF ({} B) excede capacidad Type 4 ({} B)",
                    ndef_bytes.len(),
                    max_file_size.saturating_sub(2)
                ));
            }
            if !is_sw_ok_opt(
                self.transceive(vec![0x00, 0xA4, 0x00, 0x0C, 0x02, fid_hi, fid_lo])
                    .await
                    .as_deref(),
            ) {
                return err("No se pudo seleccionar el archivo NDEF Type 4".to_string());
            }
            // Poner NLEN = 0 antes de escribir cuerpo
            if !is_sw_ok_opt(
                self.transceive(vec![0x00, 0xD6, 0x00, 0x00, 0x02, 0x00, 0x00])
                    .await
                    .as_deref(),
            ) {
                return err("Fallo reiniciando cabecera NLEN en etiqueta Type 4".to_string());
            }
            let mut off = 0usize;
            while off < ndef_bytes.len() {
                let chunk_len = (ndef_bytes.len() - off).min(52);
                let file_off = (2 + off) as u16;
                let mut cmd = Vec::with_capacity(5 + chunk_len);
                cmd.extend_from_slice(&[
                    0x00,
                    0xD6,
                    (file_off >> 8) as u8,
                    (file_off & 0xFF) as u8,
                    chunk_len as u8,
                ]);
                cmd.extend_from_slice(&ndef_bytes[off..off + chunk_len]);
                if !is_sw_ok_opt(self.transceive(cmd).await.as_deref()) {
                    return err(format!("Fallo escribiendo NDEF Type 4 en offset {}", off));
                }
                off += chunk_len;
            }
            let nlen = ndef_bytes.len() as u16;
            if !is_sw_ok_opt(
                self.transceive(vec![
                    0x00,
                    0xD6,
                    0x00,
                    0x00,
                    0x02,
                    (nlen >> 8) as u8,
                    (nlen & 0xFF) as u8,
                ])
                .await
                .as_deref(),
            ) {
                return err("Fallo actualizando NLEN final en etiqueta Type 4".to_string());
            }

            if verify {
                let mut read_back = Vec::with_capacity(ndef_bytes.len());
                let mut r_off = 0usize;
                while r_off < ndef_bytes.len() {
                    let chunk = (ndef_bytes.len() - r_off).min(120) as u8;
                    let file_off = (2 + r_off) as u16;
                    let Some(part) = self
                        .transceive(vec![
                            0x00,
                            0xB0,
                            (file_off >> 8) as u8,
                            (file_off & 0xFF) as u8,
                            chunk,
                        ])
                        .await
                    else {
                        return err("No se pudo verificar lectura Type 4".to_string());
                    };
                    if !is_sw_ok(&part) || part.len() <= 2 {
                        return err("Lectura de verificación Type 4 falló".to_string());
                    }
                    read_back.extend_from_slice(&part[..part.len() - 2]);
                    r_off += part.len() - 2;
                }
                if read_back.get(..ndef_bytes.len()) != Some(ndef_bytes.as_slice()) {
                    return err("La verificación byte a byte Type 4 no coincide".to_string());
                }
            }

            return IpcEvent::TagWriteResult {
                success: true,
                bytes_written: ndef_bytes.len(),
                verified: verify,
                message: if verify {
                    format!("Escrito y verificado ({} B Type 4)", ndef_bytes.len())
                } else {
                    format!("Escrito correctamente ({} B Type 4)", ndef_bytes.len())
                },
            };
        }

        if tag.is_mifare_ultralight()
            || (tag.is_nfc_a() && !tag.is_mifare_classic() && tag.sak == 0x00)
        {
            let err = |msg: String| IpcEvent::TagWriteResult {
                success: false,
                bytes_written: 0,
                verified: false,
                message: msg,
            };
            let Some(p0) = self.transceive(vec![0x30, 0x00]).await else {
                return err("Sin respuesta al leer páginas iniciales de la etiqueta".to_string());
            };
            if p0.len() < 16 {
                return err("Respuesta incompleta de páginas Type 2".to_string());
            }
            if p0[12] != 0xE1 {
                return err("Etiqueta sin formatear (Capability Container Type 2 ausente)".to_string());
            }
            if p0[15] != 0x00 {
                return err("Etiqueta Type 2 protegida contra escritura".to_string());
            }
            let cc_capacity = (p0[14] as usize) * 8;
            let tlv = build_type2_ndef_tlv(&ndef_bytes);
            if tlv.len() > cc_capacity {
                return err(format!(
                    "TLV NDEF ({} B) excede capacidad disponible ({} B)",
                    tlv.len(),
                    cc_capacity
                ));
            }
            let total_pages = tlv.len() / 4;
            for idx in 0..total_pages {
                let page = (4 + idx) as u8;
                let off = idx * 4;
                let cmd = vec![
                    0xA2,
                    page,
                    tlv[off],
                    tlv[off + 1],
                    tlv[off + 2],
                    tlv[off + 3],
                ];
                if self.transceive(cmd).await.is_none() {
                    return err(format!("Fallo escribiendo página Type 2 #{}", page));
                }
            }
            if verify {
                let mut verified_buf = Vec::with_capacity(tlv.len() + 16);
                let mut page = 4usize;
                while verified_buf.len() < tlv.len() {
                    let Some(chunk) = self.transceive(vec![0x30, page as u8]).await else {
                        return err(format!("Fallo leyendo página #{} para verificar", page));
                    };
                    if chunk.len() < 4 {
                        return err(format!("Lectura de verificación incompleta en página #{}", page));
                    }
                    verified_buf.extend_from_slice(&chunk[..chunk.len().min(16)]);
                    page += 4;
                }
                if verified_buf.get(..tlv.len()) != Some(tlv.as_slice()) {
                    return err("La verificación byte a byte Type 2 no coincide".to_string());
                }
            }
            return IpcEvent::TagWriteResult {
                success: true,
                bytes_written: ndef_bytes.len(),
                verified: verify,
                message: if verify {
                    format!("Escrito y verificado ({} B NDEF)", ndef_bytes.len())
                } else {
                    format!("Escrito correctamente ({} B NDEF)", ndef_bytes.len())
                },
            };
        }

        IpcEvent::TagWriteResult {
            success: false,
            bytes_written: 0,
            verified: false,
            message: "Escritura por Sync disponible para Type 2 (NTAG/Ultralight) y Type 4 (DESFire/ISO-DEP)".to_string(),
        }
    }

    /// Envía un comando HCE Start/Stop hacia Android usando la trama SyncData (0x50).
    pub async fn send_hce_sync_data(
        &self,
        enable: bool,
        ndef_hex: &str,
        summary: &str,
    ) -> IpcEvent {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        let Some(tx) = client_tx else {
            return IpcEvent::HceEmulationResult {
                success: false,
                active: false,
                message: "Conecta un teléfono Android por Sync para emular HCE".to_string(),
            };
        };

        let body = if enable {
            let Some(bytes) = decode_hex_bytes(ndef_hex) else {
                return IpcEvent::HceEmulationResult {
                    success: false,
                    active: false,
                    message: "Payload NDEF inválido para HCE".to_string(),
                };
            };
            if bytes.is_empty() {
                return IpcEvent::HceEmulationResult {
                    success: false,
                    active: false,
                    message: "Agrega al menos un registro antes de emular HCE".to_string(),
                };
            }
            bytes
        } else {
            Vec::new()
        };

        let kind: u8 = if enable { 0x05 } else { 0x06 };
        let payload = encode_sync_data_packet(kind, summary, &body);

        let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
        let frame = NfcBridgeFrame::new(MessageType::SyncData, seq, payload);
        if let Err(e) = tx.send(frame).await {
            return IpcEvent::HceEmulationResult {
                success: false,
                active: false,
                message: format!("No se pudo enviar HCE por Sync: {}", e),
            };
        }

        IpcEvent::HceEmulationResult {
            success: true,
            active: enable,
            message: if enable {
                format!("HCE activo en Android ({} B)", body.len())
            } else {
                "Emulación HCE detenida en Android".to_string()
            },
        }
    }

    /// Envía una consulta SyncData (`REMOTE_APPS_REQ` / `REMOTE_FILES_REQ`) al móvil conectado.
    pub async fn request_remote_sync_query(&self, kind: u8, item_name: &str) -> bool {
        let client_tx = {
            let guard = self.active_client_tx.lock().await;
            guard.clone()
        };
        let Some(tx) = client_tx else {
            return false;
        };
        let payload = encode_sync_data_packet(kind, item_name, &[]);
        let seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
        let frame = NfcBridgeFrame::new(MessageType::SyncData, seq, payload);
        tx.send(frame).await.is_ok()
    }

    async fn handle_client(&self, socket: TcpStream, peer_endpoint: String) {
        if let Err(e) = socket.set_nodelay(true) {
            warn!("No se pudo configurar TCP_NODELAY: {}", e);
        }

        if let Some(ref acceptor) = self.tls_acceptor {
            match tokio::time::timeout(Duration::from_secs(6), acceptor.accept(socket)).await {
                Ok(Ok(tls_stream)) => {
                    let (reader, writer) = tokio::io::split(tls_stream);
                    self.handle_stream(reader, writer, peer_endpoint).await;
                }
                Ok(Err(e)) => {
                    warn!("Handshake TLS rechazado desde {}: {}", peer_endpoint, e);
                }
                Err(_) => {
                    warn!("Timeout en handshake TLS desde {}", peer_endpoint);
                }
            }
            return;
        }

        let (reader, writer) = socket.into_split();
        self.handle_stream(reader, writer, peer_endpoint).await;
    }

    /// Maneja cualquier flujo bidireccional de tramas BAP v1 (TCP, USB AOA, Bluetooth, etc.).
    pub async fn handle_stream<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        peer_endpoint: String,
    ) where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<NfcBridgeFrame>(128);
        let session_cancel = Arc::new(Notify::new());
        let require_token = peer_endpoint == "Cloud Relay";
        let mut authenticated = false;

        let write_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                let encoded = FrameCodec::encode(&frame);
                if let Err(e) = writer.write_all(&encoded).await {
                    debug!("Error escribiendo hacia móvil: {}", e);
                    break;
                }
                if let Err(e) = writer.flush().await {
                    debug!("Error en flush hacia móvil: {}", e);
                    break;
                }
            }
        });

        let pending_hb: Arc<Mutex<Option<(u16, Instant)>>> = Arc::new(Mutex::new(None));
        let hb_authed = Arc::new(AtomicBool::new(false));
        let hb_kick = Arc::new(Notify::new());

        let hb_tx = out_tx.clone();
        let hb_active = Arc::new(AtomicBool::new(true));
        let hb_flag = Arc::clone(&hb_active);
        let hb_pending = Arc::clone(&pending_hb);
        let hb_authed_flag = Arc::clone(&hb_authed);
        let hb_kick_wait = Arc::clone(&hb_kick);

        let heartbeat_task = tokio::spawn(async move {
            let mut next_seq: u16 = 100;
            while hb_flag.load(Ordering::Relaxed) {
                if !hb_authed_flag.load(Ordering::Relaxed) {
                    hb_kick_wait.notified().await;
                    continue;
                }
                let seq = next_seq;
                next_seq = if next_seq == u16::MAX { 100 } else { next_seq + 1 };
                {
                    let mut pending = hb_pending.lock().await;
                    *pending = Some((seq, Instant::now()));
                }
                let ping_frame = NfcBridgeFrame::new(MessageType::Heartbeat, seq, vec![]);
                if hb_tx.send(ping_frame).await.is_err() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    _ = hb_kick_wait.notified() => {}
                }
            }
        });

        let mut decoder = StreamFrameDecoder::new();
        let mut buffer = [0u8; 4096];

        loop {
            tokio::select! {
                _ = self.disconnect_notify.notified(), if authenticated => {
                    info!("Desconexión solicitada vía IPC para {}", peer_endpoint);
                    break;
                }
                _ = session_cancel.notified() => {
                    info!("Sesión cerrada tras rechazo o fin de enlace ({})", peer_endpoint);
                    break;
                }
                read_res = reader.read(&mut buffer) => {
                    match read_res {
                        Ok(0) => {
                            info!("Dispositivo Android desconectado ({})", peer_endpoint);
                            break;
                        }
                        Ok(n) => {
                            let frames = decoder.feed(&buffer[..n]);
                            for frame in frames {
                                let just_authed = self
                                    .process_frame(
                                        frame,
                                        &out_tx,
                                        authenticated,
                                        require_token,
                                        &peer_endpoint,
                                        &session_cancel,
                                        &pending_hb,
                                    )
                                    .await;
                                if just_authed && !authenticated {
                                    authenticated = true;
                                    {
                                        let mut active = self.active_client_tx.lock().await;
                                        *active = Some(out_tx.clone());
                                    }
                                    hb_authed.store(true, Ordering::Relaxed);
                                    hb_kick.notify_one();
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Error de lectura en enlace con móvil ({}): {}", peer_endpoint, e);
                            break;
                        }
                    }
                }
            }
        }

        hb_active.store(false, Ordering::Relaxed);
        heartbeat_task.abort();
        write_task.abort();

        if authenticated {
            self.is_paused.store(false, Ordering::Relaxed);
            self.usb_active.store(false, Ordering::Relaxed);
            {
                let mut active = self.active_client_tx.lock().await;
                *active = None;
            }
            {
                let mut st = self.runtime_status.lock().await;
                if st.connected && st.active_device_id.is_some() {
                    st.last_active_device_id = st.active_device_id.clone().map(|id| (id, Instant::now()));
                }
                st.connected = false;
                st.device_name = None;
                st.endpoint = None;
                st.transport = None;
                st.mobile_id = None;
                st.device_os = None;
                st.active_device_id = None;
                st.paused = false;
                st.pause_reason = None;
                st.tag_present = false;
                st.tag_uid = None;
                st.tag_technologies.clear();
                st.current_tag = None;
            }
            {
                let mut handler = self.ccid_handler.lock().await;
                handler.set_tag(None);
            }

            let _ = self.event_tx.send(IpcEvent::DeviceDisconnected);
            let status_evt = self.get_status_event().await;
            let _ = self.event_tx.send(status_evt);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_frame(
        &self,
        frame: NfcBridgeFrame,
        out_tx: &mpsc::Sender<NfcBridgeFrame>,
        authenticated: bool,
        require_token: bool,
        peer_endpoint: &str,
        session_cancel: &Arc<Notify>,
        pending_hb: &Arc<Mutex<Option<(u16, Instant)>>>,
    ) -> bool {
        match frame.message_type {
            MessageType::HelloSyn => {
                let pc_name = self.pairing.pc_name().to_string();
                let phone_paused = parse_hello_paused(&frame.payload);
                let fallback_tr = infer_transport_from_endpoint(peer_endpoint, &self.wfd_host_ip);
                let auth_res = self.pairing.validate_hello_payload_with_meta(
                    &frame.payload,
                    require_token,
                    &fallback_tr,
                    peer_endpoint,
                );
                let auth_outcome = auth_res.outcome.clone();
                match auth_outcome {
                    HelloAuthOutcome::Rejected { reason } => {
                        warn!("Handshake HELLO_SYN rechazado ({})", reason);
                        if reason == "device_token_unknown"
                            || reason == "pairing_credentials_missing"
                            || reason == "token_required"
                        {
                            let dev_info = auth_res
                                .device_id
                                .as_deref()
                                .and_then(|id| self.pairing.get_trusted_device(id))
                                .or_else(|| {
                                    self.pairing.find_trusted_device_by_meta(
                                        auth_res.mobile_id.as_deref(),
                                        &auth_res.transport,
                                        None,
                                    )
                                });
                            if let Some(info) = dev_info {
                                let _ = self.event_tx.send(IpcEvent::PairingInvalidNotice {
                                    device_id: Some(info.device_id),
                                    device_name: info.device_name,
                                    mobile_id: auth_res.mobile_id.clone(),
                                    transport: Some(auth_res.transport.clone()),
                                    reason: reason.clone(),
                                });
                            }
                        }
                        let payload = serde_json::json!({
                            "pc_name": pc_name,
                            "status": "rejected",
                            "reason": reason
                        })
                        .to_string();
                        let ack_frame = NfcBridgeFrame::new(
                            MessageType::HelloAck,
                            frame.sequence_id,
                            payload.into_bytes(),
                        );
                        let _ = out_tx.send(ack_frame).await;
                        let cancel = Arc::clone(session_cancel);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            cancel.notify_waiters();
                        });
                        false
                    }
                    HelloAuthOutcome::Paired {
                        device_name,
                        new_device_token,
                    } => {
                        let label = device_name
                            .clone()
                            .unwrap_or_else(|| "Dispositivo móvil".to_string());
                        if !self
                            .confirm_mobile_takeover_if_needed(&auth_res, &label, true)
                            .await
                        {
                            let payload = serde_json::json!({
                                "pc_name": pc_name,
                                "status": "rejected",
                                "reason": "switch_declined_by_pc"
                            })
                            .to_string();
                            let _ = out_tx
                                .send(NfcBridgeFrame::new(
                                    MessageType::HelloAck,
                                    frame.sequence_id,
                                    payload.into_bytes(),
                                ))
                                .await;
                            let cancel = Arc::clone(session_cancel);
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                cancel.notify_waiters();
                            });
                            return false;
                        }
                        info!("Handshake HELLO_SYN emparejado (nuevo device_token emitido)");
                        let consumed_tok = auth_res.consumed_pair_token.clone();
                        self.accept_hello_session(
                            device_name,
                            Some(new_device_token),
                            Some(auth_res.transport),
                            auth_res.mobile_id,
                            Some(auth_res.device_os),
                            auth_res.device_id,
                            phone_paused,
                            &pc_name,
                            peer_endpoint,
                            frame.sequence_id,
                            out_tx,
                        )
                        .await;
                        if let Some(pair_token) = consumed_tok {
                            let _ = self.event_tx.send(IpcEvent::PairingTokenConsumed { pair_token });
                        }
                        true
                    }
                    HelloAuthOutcome::Trusted { device_name }
                    | HelloAuthOutcome::LegacyAllowed { device_name } => {
                        let label = device_name
                            .clone()
                            .unwrap_or_else(|| "Dispositivo móvil".to_string());
                        if !self
                            .confirm_mobile_takeover_if_needed(&auth_res, &label, false)
                            .await
                        {
                            let payload = serde_json::json!({
                                "pc_name": pc_name,
                                "status": "rejected",
                                "reason": "switch_declined_by_pc"
                            })
                            .to_string();
                            let _ = out_tx
                                .send(NfcBridgeFrame::new(
                                    MessageType::HelloAck,
                                    frame.sequence_id,
                                    payload.into_bytes(),
                                ))
                                .await;
                            let cancel = Arc::clone(session_cancel);
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                cancel.notify_waiters();
                            });
                            return false;
                        }
                        info!("Handshake HELLO_SYN recibido del móvil. Respondiendo HELLO_ACK...");
                        self.accept_hello_session(
                            device_name,
                            None,
                            Some(auth_res.transport),
                            auth_res.mobile_id,
                            Some(auth_res.device_os),
                            auth_res.device_id,
                            phone_paused,
                            &pc_name,
                            peer_endpoint,
                            frame.sequence_id,
                            out_tx,
                        )
                        .await;
                        true
                    }
                }
            }
            MessageType::TagAttached => {
                if !authenticated || self.is_paused.load(Ordering::Relaxed) {
                    return false;
                }
                if let Some(tag) = FrameCodec::decode_tag_attached(&frame.payload) {
                    let uid_hex = tag.uid_hex();
                    let is_ntag215 = tag.is_mifare_ultralight();
                    let tag_type = if is_ntag215 {
                        "NTAG / Ultralight (ISO 14443-3A)"
                    } else if tag.is_iso_dep() {
                        "ISO-DEP / Tarjeta inteligente (ISO 14443-4)"
                    } else if tag.is_mifare_classic() || tag.sak == 0x08 || tag.sak == 0x18 {
                        "MIFARE Classic (ISO 14443-3A)"
                    } else if tag.is_nfc_b() {
                        "ISO 14443-3B (NfcB)"
                    } else if tag.is_nfc_f() {
                        "FeliCa (JIS X 6319-4 / NfcF)"
                    } else if tag.is_nfc_v() {
                        "ISO 15693 (Vicinity / NfcV)"
                    } else if tag.is_nfc_a() {
                        "ISO 14443-3A (NfcA)"
                    } else {
                        "Etiqueta NFC"
                    };
                    info!("Etiqueta NFC detectada: {}", tag_type);

                    let mut techs = Vec::new();
                    if tag.is_nfc_a() { techs.push("NfcA".to_string()); }
                    if tag.is_nfc_b() { techs.push("NfcB".to_string()); }
                    if tag.is_iso_dep() { techs.push("IsoDep".to_string()); }
                    if tag.is_nfc_f() { techs.push("NfcF".to_string()); }
                    if tag.is_nfc_v() { techs.push("NfcV".to_string()); }
                    if tag.is_mifare_classic() { techs.push("MifareClassic".to_string()); }
                    if tag.is_mifare_ultralight() { techs.push("MifareUltralight".to_string()); }

                    {
                        let mut st = self.runtime_status.lock().await;
                        st.tag_present = true;
                        st.tag_uid = Some(uid_hex.clone());
                        st.tag_technologies = techs.clone();
                        st.current_tag = Some(tag.clone());
                    }
                    {
                        let mut handler = self.ccid_handler.lock().await;
                        handler.set_tag(Some(tag.clone()));
                    }

                    let _ = self.event_tx.send(IpcEvent::TagAttached {
                        uid: uid_hex,
                        technologies: techs,
                        is_ntag215,
                    });
                }
                false
            }
            MessageType::TagDetached => {
                if !authenticated {
                    return false;
                }
                info!("ETIQUETA NFC RETIRADA del campo");
                {
                    let mut st = self.runtime_status.lock().await;
                    st.tag_present = false;
                    st.tag_uid = None;
                    st.tag_technologies.clear();
                    st.current_tag = None;
                }
                {
                    let mut handler = self.ccid_handler.lock().await;
                    handler.set_tag(None);
                }
                let _ = self.event_tx.send(IpcEvent::TagDetached);
                false
            }
            MessageType::TransceiveResp => {
                if !authenticated {
                    return false;
                }
                debug!("TRANSCEIVE_RESP recibido del móvil para seq={}", frame.sequence_id);
                let mut pending = self.pending_transceive.lock().await;
                if let Some((expected_seq, _)) = &*pending {
                    if *expected_seq == frame.sequence_id {
                        if let Some((_, sender)) = pending.take() {
                            let _ = sender.send(frame.payload);
                        }
                    }
                }
                false
            }
            MessageType::Heartbeat => {
                let ack = NfcBridgeFrame::new(MessageType::HeartbeatAck, frame.sequence_id, vec![]);
                let _ = out_tx.send(ack).await;
                false
            }
            MessageType::HeartbeatAck => {
                if !authenticated {
                    return false;
                }
                let measured = {
                    let mut pending = pending_hb.lock().await;
                    if let Some((expected_seq, sent_at)) = *pending {
                        if expected_seq == frame.sequence_id {
                            *pending = None;
                            Some((sent_at.elapsed().as_millis() as u64).max(1))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };
                if let Some(latency) = measured {
                    {
                        let mut st = self.runtime_status.lock().await;
                        if st.connected {
                            st.latency_ms = latency;
                        }
                    }
                    let _ = self.event_tx.send(IpcEvent::LatencyUpdated { latency_ms: latency });
                }
                false
            }
            MessageType::DeviceState => {
                if !authenticated {
                    return false;
                }
                if let Some((remote_paused, reason)) = parse_device_state(&frame.payload) {
                    info!(
                        "Estado de pausa recibido desde el móvil: paused={} reason={:?}",
                        remote_paused, reason
                    );
                    self.apply_pause_state(remote_paused, reason).await;
                }
                false
            }
            MessageType::ProfileRevoked => {
                if authenticated {
                    let (dev_id, dev_name, mob_id, tr) = {
                        let st = self.runtime_status.lock().await;
                        (
                            st.active_device_id.clone(),
                            st.device_name.clone().unwrap_or_else(|| "Dispositivo".to_string()),
                            st.mobile_id.clone(),
                            st.transport.clone(),
                        )
                    };
                    let parsed = serde_json::from_slice::<serde_json::Value>(&frame.payload).ok();
                    let req_tr = parsed
                        .as_ref()
                        .and_then(|v| v.get("transport").and_then(|t| t.as_str()))
                        .map(str::to_string)
                        .or(tr);

                    let mut requested_ids: Vec<String> = Vec::new();
                    if let Some(arr) = parsed
                        .as_ref()
                        .and_then(|v| v.get("revoked_device_ids").and_then(|a| a.as_array()))
                    {
                        for item in arr {
                            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                                if !requested_ids.iter().any(|existing| existing == s) {
                                    requested_ids.push(s.to_string());
                                }
                            }
                        }
                    }
                    if let Some(single) = parsed
                        .as_ref()
                        .and_then(|v| v.get("device_id").and_then(|s| s.as_str()))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        if !requested_ids.iter().any(|existing| existing == single) {
                            requested_ids.push(single.to_string());
                        }
                    }

                    if !requested_ids.is_empty() {
                        for req_id in &requested_ids {
                            if let Some(info) = self.pairing.get_trusted_device(req_id) {
                                let _ = self.event_tx.send(IpcEvent::PairingInvalidNotice {
                                    device_id: Some(info.device_id),
                                    device_name: info.device_name,
                                    mobile_id: info.mobile_id.or_else(|| mob_id.clone()),
                                    transport: info.transport.or_else(|| req_tr.clone()),
                                    reason: "deleted_on_mobile".to_string(),
                                });
                            }
                        }
                    } else {
                        let target_info = req_tr.as_deref().and_then(|tr_name| {
                            self.pairing.find_trusted_device_by_meta(
                                mob_id.as_deref(),
                                tr_name,
                                Some(dev_name.as_str()),
                            )
                        });
                        let _ = self.event_tx.send(IpcEvent::PairingInvalidNotice {
                            device_id: target_info.as_ref().map(|d| d.device_id.clone()).or_else(|| dev_id.clone()),
                            device_name: target_info
                                .as_ref()
                                .map(|d| d.device_name.clone())
                                .unwrap_or(dev_name),
                            mobile_id: mob_id,
                            transport: req_tr,
                            reason: "deleted_on_mobile".to_string(),
                        });
                    }

                    let explicit_active = parsed
                        .as_ref()
                        .and_then(|v| v.get("active").and_then(|b| b.as_bool()));
                    let hits_active_id = dev_id
                        .as_deref()
                        .is_some_and(|aid| requested_ids.iter().any(|id| id == aid));
                    let is_active_revoked = hits_active_id || explicit_active.unwrap_or(requested_ids.is_empty());
                    if is_active_revoked {
                        session_cancel.notify_waiters();
                    }
                }
                false
            }
            MessageType::Disconnect => {
                if authenticated {
                    info!("Móvil solicitó desconexión limpia ({})", peer_endpoint);
                    {
                        let mut st = self.runtime_status.lock().await;
                        st.last_active_device_id = None;
                    }
                    session_cancel.notify_waiters();
                }
                false
            }
            MessageType::SyncData => {
                if authenticated {
                    if let Some((kind, name, body)) = decode_sync_data_packet(&frame.payload) {
                        let json_str = String::from_utf8_lossy(&body).to_string();
                        match kind {
                            0x08 => {
                                let _ = self.event_tx.send(IpcEvent::RemoteAppsResult {
                                    apps_json: json_str,
                                });
                            }
                            0x0A => {
                                let _ = self.event_tx.send(IpcEvent::RemoteFilesResult {
                                    scope: name,
                                    files_json: json_str,
                                });
                            }
                            0x0C => {
                                let _ = self.event_tx.send(IpcEvent::RemoteContactsResult {
                                    status: name,
                                    contacts_json: json_str,
                                });
                            }
                            0x0D => {
                                let _ = self.event_tx.send(IpcEvent::RemoteAppIconsChunk {
                                    icons_json: json_str,
                                });
                            }
                            _ => {}
                        }
                    }
                }
                false
            }
            _ => {
                info!("Trama recibida: tipo={:?}, seq={}", frame.message_type, frame.sequence_id);
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn accept_hello_session(
        &self,
        device_name: Option<String>,
        new_device_token: Option<String>,
        transport: Option<String>,
        mobile_id: Option<String>,
        device_os: Option<String>,
        active_device_id: Option<String>,
        phone_paused: bool,
        pc_name: &str,
        peer_endpoint: &str,
        sequence_id: u16,
        out_tx: &mpsc::Sender<NfcBridgeFrame>,
    ) {
        let name = device_name.unwrap_or_else(|| {
            if device_os.as_deref() == Some("ios") {
                "iPhone".to_string()
            } else {
                "Android Phone".to_string()
            }
        });
        let is_usb_link =
            peer_endpoint.starts_with("USB-AOA") || transport.as_deref() == Some("usb");
        self.usb_active.store(is_usb_link, Ordering::Relaxed);
        if is_usb_link {
            if let Ok(mut g) = self.last_usb_peer.lock() {
                *g = Some((name.clone(), mobile_id.clone(), device_os.clone()));
            }
        }
        {
            let mut st = self.runtime_status.lock().await;
            st.connected = true;
            st.device_name = Some(name.clone());
            st.endpoint = Some(peer_endpoint.to_string());
            st.transport = transport;
            st.mobile_id = mobile_id;
            st.device_os = device_os;
            st.active_device_id = active_device_id.clone();
            st.last_active_device_id = active_device_id.map(|id| (id, Instant::now()));
        }
        self.apply_pause_state(
            phone_paused,
            if phone_paused {
                Some("manual".to_string())
            } else {
                None
            },
        )
        .await;
        let _ = self.event_tx.send(IpcEvent::DeviceConnected {
            device_name: name,
            endpoint: peer_endpoint.to_string(),
        });
        let trusted_device_ids: Vec<String> = self
            .pairing
            .list_trusted_devices()
            .into_iter()
            .map(|d| d.device_id)
            .collect();
        let mut ack_obj = serde_json::json!({
            "pc_name": pc_name,
            "status": "ready",
            "paused": phone_paused,
            "trusted_device_ids": trusted_device_ids,
        });
        if let (Some(tok), Some(map)) = (new_device_token, ack_obj.as_object_mut()) {
            map.insert("device_token".to_string(), serde_json::Value::String(tok));
        }
        let ack_frame = NfcBridgeFrame::new(
            MessageType::HelloAck,
            sequence_id,
            ack_obj.to_string().into_bytes(),
        );
        let _ = out_tx.send(ack_frame).await;

        let hint_seq = self.sequence_counter.fetch_add(1, Ordering::SeqCst);
        let hint_payload = serde_json::json!({
            "auto_usb_priority": self.usb_auto_connect.load(Ordering::Relaxed)
        })
        .to_string();
        let hint_frame = NfcBridgeFrame::new(
            MessageType::UsbPriorityHint,
            hint_seq,
            hint_payload.into_bytes(),
        );
        let _ = out_tx.send(hint_frame).await;
    }
}

fn infer_transport_from_endpoint(endpoint: &str, wfd_host_ip: &StdMutex<Option<String>>) -> String {
    if endpoint.starts_with("USB-AOA") {
        "usb".to_string()
    } else if endpoint.starts_with("Bluetooth") {
        "bluetooth".to_string()
    } else if endpoint == "Cloud Relay" {
        "relay".to_string()
    } else if is_wfd_endpoint_str(endpoint, wfd_host_ip) {
        "wifi_direct".to_string()
    } else {
        "tcp".to_string()
    }
}

fn is_wfd_endpoint_str(endpoint: &str, wfd_host_ip: &StdMutex<Option<String>>) -> bool {
    if endpoint.starts_with("192.168.137.") || endpoint.starts_with("192.168.49.") {
        return true;
    }
    if let (Some(ip), Ok(guard)) = (endpoint.split(':').next(), wfd_host_ip.lock()) {
        if let Some(host_ip) = guard.as_deref() {
            if let (Some(prefix), Some(peer_prefix)) = (
                host_ip.rsplit_once('.').map(|(p, _)| p),
                ip.rsplit_once('.').map(|(p, _)| p),
            ) {
                return prefix == peer_prefix;
            }
        }
    }
    false
}

fn parse_device_state(payload: &[u8]) -> Option<(bool, Option<String>)> {
    if payload.len() == 1 && (payload[0] == 0 || payload[0] == 1) {
        let p = payload[0] == 1;
        return Some((p, if p { Some("manual".to_string()) } else { None }));
    }
    #[derive(serde::Deserialize)]
    struct DeviceStateJson {
        paused: Option<bool>,
        #[serde(default)]
        reason: Option<String>,
    }
    let parsed = serde_json::from_slice::<DeviceStateJson>(payload).ok()?;
    let paused = parsed.paused?;
    let reason = if paused {
        parsed
            .reason
            .map(|r| r.trim().to_ascii_lowercase())
            .filter(|r| !r.is_empty() && r != "none")
            .or_else(|| Some("manual".to_string()))
    } else {
        None
    };
    Some((paused, reason))
}

fn encode_sync_data_packet(kind: u8, item_name: &str, body: &[u8]) -> Vec<u8> {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let name_bytes = item_name.as_bytes();
    let name_len = name_bytes.len().min(u16::MAX as usize);
    let mut payload = Vec::with_capacity(11 + name_len + body.len());
    payload.push(kind);
    payload.extend_from_slice(&ts_ms.to_be_bytes());
    payload.extend_from_slice(&(name_len as u16).to_be_bytes());
    payload.extend_from_slice(&name_bytes[..name_len]);
    payload.extend_from_slice(body);
    payload
}

fn decode_sync_data_packet(bytes: &[u8]) -> Option<(u8, String, Vec<u8>)> {
    if bytes.len() < 11 {
        return None;
    }
    let kind = bytes[0];
    let name_len = u16::from_be_bytes([bytes[9], bytes[10]]) as usize;
    if 11 + name_len > bytes.len() {
        return None;
    }
    let name = String::from_utf8_lossy(&bytes[11..11 + name_len]).to_string();
    let body = bytes[11 + name_len..].to_vec();
    Some((kind, name, body))
}

fn encode_hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02X}", b)).collect()
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn build_type2_ndef_tlv(ndef_bytes: &[u8]) -> Vec<u8> {
    let mut tlv = Vec::with_capacity(ndef_bytes.len() + 8);
    tlv.push(0x03);
    if ndef_bytes.len() < 0xFF {
        tlv.push(ndef_bytes.len() as u8);
    } else {
        tlv.push(0xFF);
        tlv.extend_from_slice(&(ndef_bytes.len() as u16).to_be_bytes());
    }
    tlv.extend_from_slice(ndef_bytes);
    tlv.push(0xFE);
    while !tlv.len().is_multiple_of(4) {
        tlv.push(0x00);
    }
    tlv
}

fn is_sw_ok(resp: &[u8]) -> bool {
    resp.len() >= 2 && resp[resp.len() - 2] == 0x90 && resp[resp.len() - 1] == 0x00
}

fn is_sw_ok_opt(resp: Option<&[u8]>) -> bool {
    resp.is_some_and(is_sw_ok)
}

fn type2_tlv_complete(user_bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < user_bytes.len() {
        let t = user_bytes[i];
        i += 1;
        match t {
            0x00 => continue,
            0xFE => return true,
            _ => {
                if i >= user_bytes.len() {
                    return false;
                }
                let len = if user_bytes[i] == 0xFF {
                    if i + 2 >= user_bytes.len() {
                        return false;
                    }
                    let l = u16::from_be_bytes([user_bytes[i + 1], user_bytes[i + 2]]) as usize;
                    i += 3;
                    l
                } else {
                    let l = user_bytes[i] as usize;
                    i += 1;
                    l
                };
                if i + len > user_bytes.len() {
                    return false;
                }
                i += len;
                if t == 0x03 && i < user_bytes.len() && user_bytes[i] == 0xFE {
                    return true;
                }
            }
        }
    }
    false
}

fn ntag_config_base_page(ver: &[u8]) -> Option<u8> {
    let off = if ver.len() >= 8 && ver[1] == 0x04 {
        1
    } else if ver.len() >= 7 && ver[0] == 0x04 {
        0
    } else {
        return None;
    };
    if ver[off + 1] != 0x04 {
        return None;
    }
    let sub_type = ver[off + 2];
    let storage = ver[off + 5];
    match (sub_type, storage) {
        (0x02, 0x0B) => Some(16),
        (_, 0x0E) => Some(37),
        (_, 0x0F) => Some(41),
        (_, 0x11) => Some(131),
        (_, 0x13) => Some(227),
        _ => None,
    }
}
