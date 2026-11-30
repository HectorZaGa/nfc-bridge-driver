# NFC Bridge Driver (Windows)

Controlador en segundo plano y servicio de baja latencia para Windows desarrollado en **Rust**.
Actúa como receptor universal para los dispositivos móviles (**NFC Bridge Lite** y **NFC Bridge Tools**) y expone un canal IPC para las aplicaciones de escritorio (**NFC Bridge Sync** y **NFC Bridge Tools Desktop**).

---

## Características Principales

- **Ultra Baja Latencia (< 1 ms):** Desarrollado en Rust nativo sobre Tokio con `TCP_NODELAY`, sin recolección de basura (Garbage Collector) ni sobrecarga de runtime.
- **Múltiples Transportes Seguros:**
  - **TCP/TLS (Puerto `45362`):** Escucha conexiones del móvil sobre Wi-Fi LAN con TLS autofirmado y verificación SHA-256 + Discovery UDP.
  - **USB AOA (Android Open Accessory):** Comunicación directa por USB WinUSB sin Depuración USB (ADB).
  - **Bluetooth RFCOMM SPP:** Canal SPP nativo Windows (`Win32_Devices_Bluetooth`).
  - **Wi-Fi Direct (P2P + SoftAP):** Servidor WinRT Wi-Fi Direct con credenciales efímeras.
  - **Cloud Relay WebSocket:** Cliente WebSocket saliente configurable (`NFC_BRIDGE_RELAY_URL`).
- **Emulación USB/IP + CCID (Puerto `3240`):** Emulación de lector smartcard ACS ACR122U estándar compatible con PC/SC de Windows.
- **Canal IPC Local (Named Pipe):** Expone la tubería `\\.\pipe\nfc_bridge_driver` para que las aplicaciones de escritorio reciban eventos JSON en tiempo real y envíen comandos.
- **Protocolo Binario v1:** Validación por trama con CRC-16 CCITT, soporte de desfragmentación automática y resincronización de flujo.
- **Modo Consola / Servicio Windows:** Puede ejecutarse interactivamente desde consola o instalarse como Windows Service (`NfcBridgeDriver`).

---

## Estructura del Código

```text
nfc-bridge-driver/
├── Cargo.toml                  # Configuración y dependencias (Tokio, Rusb, Rustls, Serde, Tracing)
├── build.rs                    # Metadatos de compilación y manifiesto Windows
├── src/
│   ├── lib.rs                  # Módulos exportados
│   ├── main.rs                 # Punto de entrada interactivo / Windows Service
│   ├── protocol/               # Codecs binarios v1 compatibles con Android
│   │   ├── constants.rs        # Magic 0x4E, 0x42, versión 0x01, puertos
│   │   ├── crc.rs              # Cálculo CRC-16 CCITT (0x1021, 0xFFFF)
│   │   ├── message_type.rs     # Opcodes (HELLO, HEARTBEAT, TAG_ATTACH, etc.)
│   │   ├── frame.rs            # Estructuras NfcBridgeFrame y TagInfo
│   │   └── codec.rs            # Serialización y StreamFrameDecoder
│   ├── emulator/               # Emulador USB/IP y CCID (ACR122U virtual)
│   │   ├── ccid_constants.rs   # Opcodes CCID y ATR por defecto
│   │   ├── ccid_handler.rs     # Máquina de estados CCID -> APDU
│   │   └── usbip_server.rs     # Servidor USB/IP (puerto 3240)
│   ├── network/                # Coordinación de red, transportes y pairing
│   │   ├── mod.rs              # Exportaciones de transporte
│   │   ├── tcp_server.rs       # Servidor TCP/TLS + UDP Discovery (puerto 45362)
│   │   ├── pairing_manager.rs  # Tokens efímeros QR, device tokens y config Cloud Relay
│   │   ├── tls_cert.rs         # Certificado TLS local y huella SHA-256
│   │   ├── usb_aoa_host.rs     # Host USB AOA sin ADB (libusb / WinUSB)
│   │   ├── bluetooth_server.rs # Servidor Bluetooth RFCOMM SPP nativo
│   │   ├── wifi_direct_server.rs # Servidor Wi-Fi Direct WinRT P2P/SoftAP
│   │   └── relay_client.rs     # Cliente WebSocket Cloud Relay
│   └── ipc/                    # Servidor IPC de Windows
│       ├── events.rs           # Modelos de eventos y comandos JSON
│       └── named_pipe_server.rs # Servidor \\.\pipe\nfc_bridge_driver
└── tests/
    └── integration_test.rs     # Pruebas de compatibilidad cruzada del protocolo
```

---

## Compilación y Ejecución

### Ejecutar pruebas unitarias:
```bash
cargo test
```

### Validación estática (Clippy):
```bash
cargo clippy --all-targets
```

### Compilar binario de producción optimizado:
```bash
cargo build --release
```
El ejecutable resultante se genera en `target/release/nfc-bridge-driver.exe`.

---

## Licencia

Distribuido bajo la licencia **GNU General Public License v3.0 (`GPL-3.0-only`)**.  
Copyright (c) 2026 Hector Zarate (`@HectorZaGa`). Consulta el archivo [LICENSE](LICENSE) para más detalles.

---

## Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

- **Committers & Approvers:** Hector Zarate (`@HectorZaGa`)
- **Reviewers:** Repository maintainers (`@HectorZaGa`)
- **Privacy Policy:** Signed binaries are built exclusively from public source code via GitHub Actions. This software does not transmit personal data or telemetry to external servers without explicit user action (such as checking GitHub Releases for updates or using user-configured Relay connections).
