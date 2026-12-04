//! Windows: mando Xbox 360 virtual con ViGEmBus (XInput).
//!
//! Requiere el driver ViGEmBus instalado (ver README). El mando queda conectado mientras viva el
//! `ViGEmPad`; al soltarlo (`Drop`) el crate lo desconecta.

use anyhow::{anyhow, Result};
use log::info;
use vigem_client::{Client, TargetId, XButtons, XGamepad, Xbox360Wired};

use crate::{
    input::{PadState, VirtualPad},
    protocol::btn,
};

/// (bit del protocolo, bit de `XINPUT_GAMEPAD.wButtons`).
const BUTTON_MAP: [(u32, u16); 15] = [
    (btn::UP, 0x0001),
    (btn::DOWN, 0x0002),
    (btn::LEFT, 0x0004),
    (btn::RIGHT, 0x0008),
    (btn::START, 0x0010),
    (btn::SELECT, 0x0020), // BACK
    (btn::L3, 0x0040),
    (btn::R3, 0x0080),
    (btn::L1, 0x0100), // LB
    (btn::R1, 0x0200), // RB
    (btn::GUIDE, 0x0400),
    (btn::CROSS, 0x1000),    // A
    (btn::CIRCLE, 0x2000),   // B
    (btn::SQUARE, 0x4000),   // X
    (btn::TRIANGLE, 0x8000), // Y
];

pub struct ViGEmPad {
    target: Xbox360Wired<Client>,
}

impl ViGEmPad {
    pub fn new(slot: u8) -> Result<Self> {
        let client = Client::connect().map_err(|e| {
            anyhow!("no se pudo conectar con ViGEmBus ({e:?}); ¿está instalado el driver?")
        })?;
        let mut target = Xbox360Wired::new(client, TargetId::XBOX360_WIRED);
        target
            .plugin()
            .map_err(|e| anyhow!("no se pudo conectar el mando virtual: {e:?}"))?;
        target
            .wait_ready()
            .map_err(|e| anyhow!("el mando virtual no quedó listo: {e:?}"))?;
        info!("ViGEm: mando Xbox 360 virtual conectado (slot {slot})");
        Ok(Self { target })
    }
}

impl VirtualPad for ViGEmPad {
    fn update(&mut self, s: &PadState) -> Result<()> {
        let mut raw = 0u16;
        for (bit, xinput) in BUTTON_MAP {
            if s.buttons & bit != 0 {
                raw |= xinput;
            }
        }
        // Mismas convenciones que XInput: -32767..32767 y arriba = positivo. No hay conversión.
        let gamepad = XGamepad {
            buttons: XButtons { raw },
            left_trigger: s.lt,
            right_trigger: s.rt,
            thumb_lx: s.lx,
            thumb_ly: s.ly,
            thumb_rx: s.rx,
            thumb_ry: s.ry,
        };
        self.target
            .update(&gamepad)
            .map_err(|e| anyhow!("ViGEm update falló: {e:?}"))
    }
}
