//! Backends de mando virtual por sistema operativo.
//!
//! * Windows: ViGEmBus -> mando Xbox 360 (XInput) mediante `vigem-client`.
//! * Linux: `/dev/uinput` -> dispositivo evdev con identidad de mando Xbox 360.

#[cfg(windows)]
mod vigem;
#[cfg(target_os = "linux")]
mod uinput;

use anyhow::Result;

use crate::input::VirtualPad;

#[cfg(windows)]
pub fn create_pad(slot: u8) -> Result<Box<dyn VirtualPad>> {
    Ok(Box::new(vigem::ViGEmPad::new(slot)?))
}

#[cfg(target_os = "linux")]
pub fn create_pad(slot: u8) -> Result<Box<dyn VirtualPad>> {
    Ok(Box::new(uinput::UinputPad::new(slot)?))
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn create_pad(_slot: u8) -> Result<Box<dyn VirtualPad>> {
    anyhow::bail!("plataforma no soportada: usa --dry-run para probar el protocolo")
}
