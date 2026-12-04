//! Linux: dispositivo evdev virtual vía `/dev/uinput`, con identidad de mando Xbox 360
//! (VID 045e, PID 028e, versión 0114) para que SDL (PPSSPP, PCSX2) lo mapee automáticamente.
//!
//! Convenciones evdev que difieren del protocolo:
//! * El eje Y de los sticks es "abajo positivo": se invierte.
//! * El D-pad es un hat (`ABS_HAT0X/Y`), no cuatro botones.
//! * Los gatillos son ejes (`ABS_Z`, `ABS_RZ`), no botones.
//! * El kernel llama `BTN_X`/`BTN_Y` a los códigos 0x133/0x134 (los del xpad para X/Y de Xbox).

use anyhow::{Context, Result};
use evdev::{
    uinput::{VirtualDevice, VirtualDeviceBuilder},
    AbsInfo, AbsoluteAxisType, AttributeSet, BusType, EventType, InputEvent, InputId, Key,
    UinputAbsSetup,
};
use log::info;

use crate::{
    input::{PadState, VirtualPad},
    protocol::btn,
};

/// (bit del protocolo, código de tecla). Códigos de linux/input-event-codes.h, como los emite xpad.
fn button_map() -> Vec<(u32, Key)> {
    vec![
        (btn::CROSS, Key::new(0x130)),    // BTN_A / BTN_SOUTH
        (btn::CIRCLE, Key::new(0x131)),   // BTN_B / BTN_EAST
        (btn::SQUARE, Key::new(0x133)),   // BTN_X (= BTN_NORTH en el header)
        (btn::TRIANGLE, Key::new(0x134)), // BTN_Y (= BTN_WEST en el header)
        (btn::L1, Key::new(0x136)),       // BTN_TL
        (btn::R1, Key::new(0x137)),       // BTN_TR
        (btn::SELECT, Key::new(0x13a)),   // BTN_SELECT
        (btn::START, Key::new(0x13b)),    // BTN_START
        (btn::GUIDE, Key::new(0x13c)),    // BTN_MODE
        (btn::L3, Key::new(0x13d)),       // BTN_THUMBL
        (btn::R3, Key::new(0x13e)),       // BTN_THUMBR
    ]
}

fn stick() -> AbsInfo {
    // valor, mín, máx, fuzz, flat (zona muerta), resolución
    AbsInfo::new(0, -32768, 32767, 16, 128, 0)
}

fn trigger() -> AbsInfo {
    AbsInfo::new(0, 0, 255, 0, 0, 0)
}

fn hat() -> AbsInfo {
    AbsInfo::new(0, -1, 1, 0, 0, 0)
}

pub struct UinputPad {
    dev: VirtualDevice,
    buttons: Vec<(u32, Key)>,
    /// `None` hasta el primer update: entonces se emite el estado completo.
    last: Option<PadState>,
}

impl UinputPad {
    pub fn new(slot: u8) -> Result<Self> {
        let buttons = button_map();
        let mut keys = AttributeSet::<Key>::new();
        for (_, key) in &buttons {
            keys.insert(*key);
        }

        let name = format!("Padlink Virtual Xbox 360 Pad {}", slot + 1);
        let mut builder = VirtualDeviceBuilder::new()
            .context("no se pudo abrir /dev/uinput (¿permisos? ver README: regla udev y grupo input)")?
            .name(&name)
            .input_id(InputId::new(BusType::BUS_USB, 0x045e, 0x028e, 0x0114))
            .with_keys(&keys)
            .context("registrar botones")?;

        let axes = [
            (AbsoluteAxisType::ABS_X, stick()),
            (AbsoluteAxisType::ABS_Y, stick()),
            (AbsoluteAxisType::ABS_RX, stick()),
            (AbsoluteAxisType::ABS_RY, stick()),
            (AbsoluteAxisType::ABS_Z, trigger()),
            (AbsoluteAxisType::ABS_RZ, trigger()),
            (AbsoluteAxisType::ABS_HAT0X, hat()),
            (AbsoluteAxisType::ABS_HAT0Y, hat()),
        ];
        for (axis, info) in axes {
            let code = axis.0;
            builder = builder
                .with_absolute_axis(&UinputAbsSetup::new(axis, info))
                .with_context(|| format!("registrar el eje {code:#x}"))?;
        }

        let dev = builder.build().context("crear el dispositivo uinput")?;
        info!("uinput: «{name}» creado (slot {slot})");
        Ok(Self { dev, buttons, last: None })
    }
}

fn push_axis(events: &mut Vec<InputEvent>, axis: AbsoluteAxisType, new: i32, old: Option<i32>) {
    if old != Some(new) {
        events.push(InputEvent::new(EventType::ABSOLUTE, axis.0, new));
    }
}

fn hat_values(buttons: u32) -> (i32, i32) {
    let x = i32::from(buttons & btn::RIGHT != 0) - i32::from(buttons & btn::LEFT != 0);
    let y = i32::from(buttons & btn::DOWN != 0) - i32::from(buttons & btn::UP != 0); // arriba = -1
    (x, y)
}

impl VirtualPad for UinputPad {
    fn update(&mut self, s: &PadState) -> Result<()> {
        let prev = self.last;
        let mut events: Vec<InputEvent> = Vec::with_capacity(16);

        for (bit, key) in &self.buttons {
            let pressed = s.buttons & *bit != 0;
            let changed = match prev {
                Some(p) => (p.buttons & *bit != 0) != pressed,
                None => true,
            };
            if changed {
                events.push(InputEvent::new(EventType::KEY, key.0, i32::from(pressed)));
            }
        }

        let (hx, hy) = hat_values(s.buttons);
        let (phx, phy) = match prev {
            Some(p) => {
                let (x, y) = hat_values(p.buttons);
                (Some(x), Some(y))
            }
            None => (None, None),
        };
        push_axis(&mut events, AbsoluteAxisType::ABS_HAT0X, hx, phx);
        push_axis(&mut events, AbsoluteAxisType::ABS_HAT0Y, hy, phy);

        // Sticks: evdev usa "abajo positivo", el protocolo "arriba positivo".
        push_axis(&mut events, AbsoluteAxisType::ABS_X, i32::from(s.lx), prev.map(|p| i32::from(p.lx)));
        push_axis(&mut events, AbsoluteAxisType::ABS_Y, -i32::from(s.ly), prev.map(|p| -i32::from(p.ly)));
        push_axis(&mut events, AbsoluteAxisType::ABS_RX, i32::from(s.rx), prev.map(|p| i32::from(p.rx)));
        push_axis(&mut events, AbsoluteAxisType::ABS_RY, -i32::from(s.ry), prev.map(|p| -i32::from(p.ry)));
        push_axis(&mut events, AbsoluteAxisType::ABS_Z, i32::from(s.lt), prev.map(|p| i32::from(p.lt)));
        push_axis(&mut events, AbsoluteAxisType::ABS_RZ, i32::from(s.rt), prev.map(|p| i32::from(p.rt)));

        // `emit` añade SYN_REPORT. Sin cambios no se escribe nada (125 Hz de estado repetido
        // no debe traducirse en 125 eventos/s).
        if !events.is_empty() {
            self.dev.emit(&events).context("escribir eventos en uinput")?;
        }
        self.last = Some(*s);
        Ok(())
    }
}
