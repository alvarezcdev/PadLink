//! Estado canónico del mando y la interfaz que implementan los backends.

use anyhow::Result;
use log::{info, trace};

use crate::protocol::{btn, InputFrame};

/// Estado completo del mando, ya saneado. Convención: **arriba = Y positivo** (como XInput).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PadState {
    pub buttons: u32,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub lt: u8,
    pub rt: u8,
}

impl PadState {
    pub const NEUTRAL: PadState = PadState { buttons: 0, lx: 0, ly: 0, rx: 0, ry: 0, lt: 0, rt: 0 };

    /// Sanea un frame recibido: bits desconocidos, -32768, direcciones opuestas del D-pad y
    /// L2/R2 digitales sin valor analógico.
    pub fn from_frame(f: &InputFrame) -> Self {
        let mut s = PadState {
            buttons: resolve_socd(f.buttons & btn::ALL),
            lx: clamp_axis(f.lx),
            ly: clamp_axis(f.ly),
            rx: clamp_axis(f.rx),
            ry: clamp_axis(f.ry),
            lt: f.lt,
            rt: f.rt,
        };
        if s.buttons & btn::L2 != 0 && s.lt == 0 {
            s.lt = 255;
        }
        if s.buttons & btn::R2 != 0 && s.rt == 0 {
            s.rt = 255;
        }
        s
    }
}

/// Mantiene el rango simétrico −32767..=32767.
fn clamp_axis(v: i16) -> i16 {
    v.max(-32767)
}

/// SOCD: arriba+abajo o izquierda+derecha se anulan (estado neutro en ese eje).
fn resolve_socd(mut b: u32) -> u32 {
    if b & btn::UP != 0 && b & btn::DOWN != 0 {
        b &= !(btn::UP | btn::DOWN);
    }
    if b & btn::LEFT != 0 && b & btn::RIGHT != 0 {
        b &= !(btn::LEFT | btn::RIGHT);
    }
    b
}

/// Un mando virtual del sistema operativo. Se llama desde el hilo de red: debe ser rápido y no bloquear.
pub trait VirtualPad {
    fn update(&mut self, state: &PadState) -> Result<()>;
}

/// Mando "nulo" para `--dry-run` y pruebas: solo registra lo que recibiría el emulador.
pub struct NullPad {
    slot: u8,
    last: PadState,
}

impl NullPad {
    pub fn new(slot: u8) -> Self {
        info!("[dry-run] mando nulo creado en slot {slot}");
        Self { slot, last: PadState::NEUTRAL }
    }
}

impl VirtualPad for NullPad {
    fn update(&mut self, s: &PadState) -> Result<()> {
        if s.buttons != self.last.buttons {
            info!("[dry-run] slot {} botones {:#07x}", self.slot, s.buttons);
        } else if *s != self.last {
            trace!("[dry-run] slot {} {:?}", self.slot, s);
        }
        self.last = *s;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socd_cancels_opposite_directions() {
        let f = InputFrame { buttons: btn::UP | btn::DOWN | btn::LEFT | btn::CROSS, ..Default::default() };
        let s = PadState::from_frame(&f);
        assert_eq!(s.buttons, btn::LEFT | btn::CROSS);
    }

    #[test]
    fn axes_and_triggers_are_sanitized() {
        let f = InputFrame {
            buttons: btn::L2 | (1 << 30), // bit desconocido
            lx: i16::MIN,
            ..Default::default()
        };
        let s = PadState::from_frame(&f);
        assert_eq!(s.lx, -32767);
        assert_eq!(s.lt, 255);
        assert_eq!(s.buttons, btn::L2);
    }
}
