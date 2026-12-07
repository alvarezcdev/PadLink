# Padlink

Usa tu celular Android como gamepad de tu PC, pensado para emuladores **PPSSPP** (PSP) y **PCSX2** (PS2).
100 % offline: UDP por la red local (Wi-Fi 5 GHz) o, más adelante, USB vía ADB. Sin nube.

```
 Android (Kotlin + Compose)  ── UDP 125 Hz, HMAC por paquete ──►  Servidor Rust  ──►  mando virtual
   sticks, botones, ajustes                                       (Windows / Linux)     ViGEm (XInput) / uinput
```

## Estructura

```
padlink/
├── Cargo.toml · src/ · examples/     servidor Rust (daemon)
├── docs/protocol.md                  formato del protocolo en el cable
├── native/                           C++17: núcleo del protocolo, emisor nativo y herramientas (probe)
├── tests/vectors.rs                  test de paridad con los vectores comunes
├── android/                          app Android (Gradle + Jetpack Compose)
├── LICENSE                           licencia del proyecto
└── padlink.token                     se genera al primer arranque del servidor (NO se commitea)
```

Servidor (`src/`): `protocol.rs` (codec puro) · `session.rs` (handshake, anti-replay, watchdog, slots) ·
`net.rs` (UDP) · `input.rs` (`PadState`, `VirtualPad`) · `platform/{vigem,uinput}.rs` · `config.rs`.

App (`android/app/src/main/java/com/tuapp/padlink/`): `net/` (`Protocol`, `Hkdf`, `UdpClient`) ·
`ui/` (`GamepadScreen`, `AnalogStick`, `GamepadButton`, `GamepadViewModel`) · `settings/`.

## Servidor

```sh
cargo test                      # protocolo, sesiones y saneo de input
cargo run -- --dry-run          # sin drivers: solo registra el input recibido
cargo run --example fake_client -- 127.0.0.1:38400 <token-hex> 10    # cliente de prueba sin el móvil
```

El primer arranque crea `padlink.token` (128 bits, permisos 0600) e imprime el token: cópialo a la app.

**Linux (uinput)**

```sh
echo uinput | sudo tee /etc/modules-load.d/uinput.conf && sudo modprobe uinput
sudo tee /etc/udev/rules.d/99-padlink-uinput.rules <<'RULE'
KERNEL=="uinput", SUBSYSTEM=="misc", GROUP="input", MODE="0660", TAG+="uaccess", OPTIONS+="static_node=uinput"
RULE
sudo udevadm control --reload && sudo udevadm trigger
sudo usermod -aG input "$USER"   # cerrar sesión y volver a entrar
```

El dispositivo aparece como «Padlink Virtual Xbox 360 Pad N» con VID/PID de un mando Xbox 360, así que
SDL lo mapea solo. Si usas Steam Input, excluye el dispositivo para evitar mandos duplicados.

**Windows (ViGEm)**: instala el driver ViGEmBus (administrador, una vez) y abre el puerto:
`netsh advfirewall firewall add rule name="Padlink" dir=in action=allow protocol=UDP localport=38400`

## App Android

1. Abre `android/` con Android Studio (JDK 17). Si falta el wrapper de Gradle, se genera con
   `gradle wrapper --gradle-version 8.9` dentro de `android/` (crea `gradlew`, `gradlew.bat` y
   `gradle/wrapper/gradle-wrapper.jar`) o simplemente deja que Android Studio sincronice.
2. Cambia el paquete `com.tuapp.padlink` (namespace, `applicationId` y carpetas) por el tuyo.
3. Ejecútala en el teléfono, abre **Ajustes**, escribe la IP del PC, el puerto (38400) y el token, y pulsa **Conectar**.

Detalles de latencia ya incluidos: envío a 125 Hz con deadline absoluto + envío inmediato al cambiar el
estado, `WifiLock` de baja latencia, `requestUnbufferedDispatch`, DSCP EF y pantalla siempre encendida.

## Herramientas C++ (`native/`)

```sh
cmake -S native -B native/build && cmake --build native/build && ctest --test-dir native/build --output-on-failure
native/build/padlink_probe discover                          # busca servidores en la LAN
native/build/padlink_probe run 192.168.1.20:38400 <token> 10 # prueba el servidor sin el teléfono
```

El mismo código C++ (`native/core`, `native/sender`) se compila en la app como `libpadlink_native.so`: un hilo
propio manda el estado a 125 Hz sin pausas del recolector de basura. Detalles en [docs/native.md](docs/native.md).
Los vectores de prueba (`docs/test-vectors.json`) los comparten C++, Rust y Kotlin.

## Seguridad

* El token nunca viaja por la red: solo deriva las claves de sesión (HKDF-SHA256).
* Cada paquete (salvo descubrimiento) lleva un HMAC-SHA256 truncado a 64 bits.
* v1 **autentica pero no cifra**. No expongas el puerto a internet.

## Estado

El diseño completo está documentado; la implementación cubre el camino principal.

* Hecho: servidor UDP, handshake con token, anti-replay, watchdog, ViGEm y uinput, app con 2 sticks,
  botones, D-pad y reconexión automática.
* Pendiente: rumble, PING/STATS, mDNS/QR, transporte TCP para USB/ADB, hold mínimo de botón, perfiles
  de deadzone, layouts editables, tests de paridad Kotlin↔Rust con vectores comunes.

> **Aviso:** este código se escribió sin poder compilarlo (sin toolchain de Rust ni de Android en el entorno).
> Si algo no compila, lo más probable es un detalle de API en `vigem-client 0.1` / `evdev 0.12` (`src/platform/`)
> o una versión de dependencia en `android/`. Los tests de `cargo test` cubren el protocolo y las sesiones.

## Licencia

Ver [LICENSE](LICENSE).
