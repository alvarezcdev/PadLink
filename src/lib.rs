//! Padlink server: celular Android -> gamepad virtual en la PC.
//!
//! Flujo del camino caliente:
//! `net` (UDP) -> `session` (handshake, HMAC, anti-replay) -> `input` (PadState) -> `platform` (ViGEm / uinput).
//!
//! * `protocol`: codec puro de paquetes (sin I/O).
//! * `session`: máquina de estados por sesión, slots de mando y watchdog.
//! * `net`: socket UDP y bucle de recepción.
//! * `input`: estado canónico del mando y trait `VirtualPad`.
//! * `platform`: backends por sistema operativo.
//! * `config`: argumentos de línea de comandos y token de emparejamiento.

pub mod config;
pub mod input;
pub mod net;
pub mod platform;
pub mod protocol;
pub mod session;
