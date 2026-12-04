//! Protocolo Padlink v1: codec puro (sin I/O), según el documento de diseño (secciones 1, 3 y 5).
//!
//! * Todo es **little-endian** y se lee/escribe campo a campo (sin transmutar structs).
//! * Cada paquete (salvo DISCOVER/ANNOUNCE/REJECT) termina con un tag de 8 bytes:
//!   HMAC-SHA256 truncado, que hace de checksum y de autenticación a la vez.
//! * INPUT es el estado completo del mando (idempotente): perder un paquete no desincroniza nada.

use anyhow::{anyhow, ensure, Result};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const MAGIC: [u8; 2] = [0x47, 0x50]; // "GP"
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 12;
pub const TAG_LEN: usize = 8;
pub const INPUT_LEN: usize = 40;
pub const INPUT_BODY_LEN: usize = INPUT_LEN - TAG_LEN;
pub const WELCOME_LEN: usize = HEADER_LEN + 28 + TAG_LEN;
pub const DISCOVER_MIN_LEN: usize = 64; // relleno anti-amplificación
pub const MAX_PACKET: usize = 256;
pub const MAX_NAME_LEN: usize = 32;

/// Tipos de mensaje (byte 3 de la cabecera).
pub mod msg {
    pub const DISCOVER: u8 = 0x01;
    pub const ANNOUNCE: u8 = 0x02;
    pub const HELLO: u8 = 0x10;
    pub const WELCOME: u8 = 0x11;
    pub const READY: u8 = 0x12;
    pub const REJECT: u8 = 0x13;
    pub const INPUT: u8 = 0x20;
    pub const BYE: u8 = 0x4F;
}

/// Motivos de REJECT. Son orientativos (el paquete no está autenticado).
pub mod reject {
    pub const VERSION: u8 = 1;
    pub const SERVER_FULL: u8 = 2;
    pub const SLOT_BUSY: u8 = 3;
    pub const SESSION_UNKNOWN: u8 = 4;
    pub const PAD_FAILED: u8 = 5;
}

/// Flags del ANNOUNCE.
pub mod announce_flags {
    pub const AUTH_REQUIRED: u8 = 1 << 0;
    pub const PAIRING_OPEN: u8 = 1 << 1;
    /// Bits 2-3: 0 = Windows, 1 = Linux, 2 = otro.
    pub const OS_SHIFT: u8 = 2;
}

/// Bitmask `buttons` (u32). Layout canónico propio, independiente de XInput.
pub mod btn {
    pub const CROSS: u32 = 1 << 0;
    pub const CIRCLE: u32 = 1 << 1;
    pub const SQUARE: u32 = 1 << 2;
    pub const TRIANGLE: u32 = 1 << 3;
    pub const L1: u32 = 1 << 4;
    pub const R1: u32 = 1 << 5;
    pub const L2: u32 = 1 << 6;
    pub const R2: u32 = 1 << 7;
    pub const SELECT: u32 = 1 << 8;
    pub const START: u32 = 1 << 9;
    pub const L3: u32 = 1 << 10;
    pub const R3: u32 = 1 << 11;
    pub const UP: u32 = 1 << 12;
    pub const DOWN: u32 = 1 << 13;
    pub const LEFT: u32 = 1 << 14;
    pub const RIGHT: u32 = 1 << 15;
    pub const GUIDE: u32 = 1 << 16;
    pub const MISC: u32 = 1 << 17;
    /// Todos los bits definidos en v1; el resto se ignora.
    pub const ALL: u32 = (1 << 18) - 1;
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn i16_at(b: &[u8], o: usize) -> i16 {
    i16::from_le_bytes([b[o], b[o + 1]])
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut n = max;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

// ---------------------------------------------------------------------------------------------
// Cabecera común (12 bytes)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub version: u8,
    pub kind: u8,
    pub session_id: u32,
    pub seq: u32,
}

impl Header {
    pub fn new(kind: u8, session_id: u32, seq: u32) -> Self {
        Self { version: VERSION, kind, session_id, seq }
    }

    pub fn parse(buf: &[u8]) -> Result<Self> {
        ensure!(buf.len() >= HEADER_LEN, "paquete demasiado corto ({} B)", buf.len());
        ensure!(buf[..2] == MAGIC, "magic inválido");
        Ok(Self {
            version: buf[2],
            kind: buf[3],
            session_id: u32_at(buf, 4),
            seq: u32_at(buf, 8),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        out.push(self.version);
        out.push(self.kind);
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
    }
}

// ---------------------------------------------------------------------------------------------
// Criptografía: tag de 8 bytes, derivación de claves, aleatoriedad
// ---------------------------------------------------------------------------------------------

fn new_mac(key: &[u8]) -> HmacSha256 {
    // HMAC acepta claves de cualquier longitud: esto no puede fallar.
    HmacSha256::new_from_slice(key).expect("HMAC acepta cualquier longitud de clave")
}

/// HMAC-SHA256 truncado a 64 bits sobre la concatenación de `parts`.
pub fn tag(key: &[u8], parts: &[&[u8]]) -> [u8; TAG_LEN] {
    let mut mac = new_mac(key);
    for part in parts {
        mac.update(part);
    }
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&full[..TAG_LEN]);
    out
}

/// Verificación en tiempo constante.
pub fn verify_tag(key: &[u8], parts: &[&[u8]], expected: &[u8]) -> bool {
    if expected.len() != TAG_LEN {
        return false;
    }
    let mut mac = new_mac(key);
    for part in parts {
        mac.update(part);
    }
    mac.verify_truncated_left(expected).is_ok()
}

/// Claves de sesión, una por dirección (evita reinyectar paquetes del servidor como si fueran del cliente).
pub struct SessionKeys {
    pub c2s: [u8; 32],
    pub s2c: [u8; 32],
}

/// `HKDF-SHA256(salt = nonce_c || nonce_s, ikm = token)`; `info` distinto por dirección.
pub fn derive_keys(token: &[u8], nonce_c: &[u8; 16], nonce_s: &[u8; 16]) -> Result<SessionKeys> {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(nonce_c);
    salt[16..].copy_from_slice(nonce_s);
    let hk = Hkdf::<Sha256>::new(Some(&salt[..]), token);
    let mut keys = SessionKeys { c2s: [0u8; 32], s2c: [0u8; 32] };
    hk.expand(b"padlink c2s v1", &mut keys.c2s)
        .map_err(|e| anyhow!("HKDF: {e}"))?;
    hk.expand(b"padlink s2c v1", &mut keys.s2c)
        .map_err(|e| anyhow!("HKDF: {e}"))?;
    Ok(keys)
}

/// Identificador estable del servidor, derivado del token (no revela el token).
pub fn server_id(token: &[u8]) -> [u8; 8] {
    tag(token, &[b"padlink server id"])
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|e| anyhow!("getrandom: {e}"))
}

// ---------------------------------------------------------------------------------------------
// Secuencias y ventana anti-replay (64 paquetes, como IPsec/DTLS)
// ---------------------------------------------------------------------------------------------

/// Aritmética serial: `a` es más nuevo que `b` aunque el contador dé la vuelta.
pub fn seq_newer(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Más nuevo que todo lo visto. `lost` = paquetes saltados (huecos).
    New { lost: u32 },
    /// Dentro de la ventana y no visto: llegó desordenado. No se inyecta.
    Reordered,
    Duplicate,
    TooOld,
}

#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest: u32,
    /// Bit `i` = se vio `highest - i`.
    bitmap: u64,
    started: bool,
}

impl ReplayWindow {
    /// Llamar **solo después** de verificar el tag; si no, un atacante podría adelantar la ventana.
    pub fn check(&mut self, seq: u32) -> Verdict {
        if !self.started {
            self.started = true;
            self.highest = seq;
            self.bitmap = 1;
            return Verdict::New { lost: 0 };
        }
        if seq_newer(seq, self.highest) {
            let diff = seq.wrapping_sub(self.highest);
            self.bitmap = if diff >= 64 { 0 } else { self.bitmap << diff };
            self.bitmap |= 1;
            self.highest = seq;
            return Verdict::New { lost: diff - 1 };
        }
        let back = self.highest.wrapping_sub(seq);
        if back >= 64 {
            return Verdict::TooOld;
        }
        let bit = 1u64 << back;
        if self.bitmap & bit != 0 {
            Verdict::Duplicate
        } else {
            self.bitmap |= bit;
            Verdict::Reordered
        }
    }
}

// ---------------------------------------------------------------------------------------------
// INPUT (0x20): 40 bytes
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputFrame {
    pub ts_us: u32,
    pub buttons: u32,
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
    pub lt: u8,
    pub rt: u8,
    pub flags: u8,
}

/// Decodifica un INPUT. **No** verifica el tag (necesita la clave de sesión): eso lo hace `session`.
pub fn parse_input(buf: &[u8]) -> Result<InputFrame> {
    ensure!(buf.len() == INPUT_LEN, "INPUT: longitud {} (se esperaban {INPUT_LEN})", buf.len());
    Ok(InputFrame {
        ts_us: u32_at(buf, 12),
        buttons: u32_at(buf, 16),
        lx: i16_at(buf, 20),
        ly: i16_at(buf, 22),
        rx: i16_at(buf, 24),
        ry: i16_at(buf, 26),
        lt: buf[28],
        rt: buf[29],
        flags: buf[30],
    })
}

pub fn build_input(c2s_key: &[u8], session_id: u32, seq: u32, f: &InputFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(INPUT_LEN);
    Header::new(msg::INPUT, session_id, seq).write(&mut out);
    out.extend_from_slice(&f.ts_us.to_le_bytes());
    out.extend_from_slice(&f.buttons.to_le_bytes());
    for axis in [f.lx, f.ly, f.rx, f.ry] {
        out.extend_from_slice(&axis.to_le_bytes());
    }
    out.push(f.lt);
    out.push(f.rt);
    out.push(f.flags);
    out.push(0); // reservado
    let t = tag(c2s_key, &[&out]);
    out.extend_from_slice(&t);
    out
}

// ---------------------------------------------------------------------------------------------
// Handshake: HELLO / WELCOME / READY / BYE / REJECT
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Hello {
    pub client_nonce: [u8; 16],
    pub client_id: [u8; 16],
    pub ver_min: u8,
    pub ver_max: u8,
    pub caps: u16,
    /// 0 = UDP, 1 = TCP sobre ADB.
    pub transport: u8,
    pub name: String,
}

/// Devuelve el paquete y su tag (el WELCOME queda atado a ese tag).
pub fn build_hello(token: &[u8], h: &Hello) -> (Vec<u8>, [u8; TAG_LEN]) {
    let name = truncate_utf8(&h.name, MAX_NAME_LEN);
    let mut out = Vec::with_capacity(HEADER_LEN + 38 + name.len() + TAG_LEN);
    Header::new(msg::HELLO, 0, 0).write(&mut out);
    out.extend_from_slice(&h.client_nonce);
    out.extend_from_slice(&h.client_id);
    out.push(h.ver_min);
    out.push(h.ver_max);
    out.extend_from_slice(&h.caps.to_le_bytes());
    out.push(h.transport);
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    let t = tag(token, &[b"hello", &out]);
    out.extend_from_slice(&t);
    (out, t)
}

/// Decodifica un HELLO. **No** verifica el tag: la verificación usa el token y la hace `session`.
pub fn parse_hello(buf: &[u8]) -> Result<Hello> {
    const FIXED: usize = HEADER_LEN + 16 + 16 + 1 + 1 + 2 + 1 + 1; // 50
    ensure!(buf.len() >= FIXED + TAG_LEN, "HELLO demasiado corto ({} B)", buf.len());
    let name_len = usize::from(buf[FIXED - 1]);
    ensure!(name_len <= MAX_NAME_LEN, "HELLO: nombre demasiado largo");
    ensure!(buf.len() == FIXED + name_len + TAG_LEN, "HELLO: longitud inconsistente");
    let mut client_nonce = [0u8; 16];
    client_nonce.copy_from_slice(&buf[12..28]);
    let mut client_id = [0u8; 16];
    client_id.copy_from_slice(&buf[28..44]);
    Ok(Hello {
        client_nonce,
        client_id,
        ver_min: buf[44],
        ver_max: buf[45],
        caps: u16_at(buf, 46),
        transport: buf[48],
        name: String::from_utf8_lossy(&buf[FIXED..FIXED + name_len]).into_owned(),
    })
}

#[derive(Debug, Clone)]
pub struct Welcome {
    pub server_nonce: [u8; 16],
    pub chosen_ver: u8,
    pub pad_slot: u8,
    pub caps: u16,
    pub tick_hz: u16,
    pub keepalive_ms: u16,
    pub boot_id: u32,
}

/// El tag cubre el HELLO original (`hello_tag`): autenticación mutua y anti-replay de WELCOMEs viejos.
pub fn build_welcome(session_id: u32, w: &Welcome, token: &[u8], hello_tag: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(WELCOME_LEN);
    Header::new(msg::WELCOME, session_id, 0).write(&mut out);
    out.extend_from_slice(&w.server_nonce);
    out.push(w.chosen_ver);
    out.push(w.pad_slot);
    out.extend_from_slice(&w.caps.to_le_bytes());
    out.extend_from_slice(&w.tick_hz.to_le_bytes());
    out.extend_from_slice(&w.keepalive_ms.to_le_bytes());
    out.extend_from_slice(&w.boot_id.to_le_bytes());
    let t = tag(token, &[b"welcome", hello_tag, &out]);
    out.extend_from_slice(&t);
    out
}

/// Lado cliente: valida el tag y devuelve cabecera + contenido.
pub fn parse_welcome(buf: &[u8], token: &[u8], hello_tag: &[u8]) -> Result<(Header, Welcome)> {
    ensure!(buf.len() == WELCOME_LEN, "WELCOME: longitud {} (se esperaban {WELCOME_LEN})", buf.len());
    let hdr = Header::parse(buf)?;
    ensure!(hdr.kind == msg::WELCOME, "no es un WELCOME (tipo 0x{:02x})", hdr.kind);
    let body = &buf[..WELCOME_LEN - TAG_LEN];
    ensure!(
        verify_tag(token, &[b"welcome", hello_tag, body], &buf[WELCOME_LEN - TAG_LEN..]),
        "WELCOME con tag inválido"
    );
    let mut server_nonce = [0u8; 16];
    server_nonce.copy_from_slice(&buf[12..28]);
    Ok((
        hdr,
        Welcome {
            server_nonce,
            chosen_ver: buf[28],
            pad_slot: buf[29],
            caps: u16_at(buf, 30),
            tick_hz: u16_at(buf, 32),
            keepalive_ms: u16_at(buf, 34),
            boot_id: u32_at(buf, 36),
        },
    ))
}

fn build_signed_header(kind: u8, key: &[u8], session_id: u32, seq: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + TAG_LEN);
    Header::new(kind, session_id, seq).write(&mut out);
    let t = tag(key, &[&out]);
    out.extend_from_slice(&t);
    out
}

pub fn build_ready(c2s_key: &[u8], session_id: u32, seq: u32) -> Vec<u8> {
    build_signed_header(msg::READY, c2s_key, session_id, seq)
}

pub fn build_bye(c2s_key: &[u8], session_id: u32, seq: u32) -> Vec<u8> {
    build_signed_header(msg::BYE, c2s_key, session_id, seq)
}

/// Valida paquetes de solo cabecera + tag (READY, BYE).
pub fn verify_header_tag(key: &[u8], buf: &[u8]) -> bool {
    buf.len() == HEADER_LEN + TAG_LEN
        && verify_tag(key, &[&buf[..HEADER_LEN]], &buf[HEADER_LEN..])
}

pub fn build_reject(session_id: u32, reason: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + 1);
    Header::new(msg::REJECT, session_id, 0).write(&mut out);
    out.push(reason);
    out
}

// ---------------------------------------------------------------------------------------------
// Descubrimiento: ANNOUNCE (respuesta a DISCOVER)
// ---------------------------------------------------------------------------------------------

pub struct Announce<'a> {
    pub server_id: [u8; 8],
    pub boot_id: u32,
    pub ver_min: u8,
    pub ver_max: u8,
    pub flags: u8,
    pub port: u16,
    pub name: &'a str,
}

/// Siempre mide < 64 B, o sea menos que cualquier DISCOVER válido (anti-amplificación).
pub fn build_announce(a: &Announce) -> Vec<u8> {
    let name = truncate_utf8(a.name, MAX_NAME_LEN);
    let mut out = Vec::with_capacity(HEADER_LEN + 18 + name.len());
    Header::new(msg::ANNOUNCE, 0, 0).write(&mut out);
    out.extend_from_slice(&a.server_id);
    out.extend_from_slice(&a.boot_id.to_le_bytes());
    out.push(a.ver_min);
    out.push(a.ver_max);
    out.push(a.flags);
    out.extend_from_slice(&a.port.to_le_bytes());
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seq_comparison_wraps() {
        assert!(seq_newer(1, u32::MAX));
        assert!(!seq_newer(u32::MAX, 1));
        assert!(!seq_newer(5, 5));
    }

    #[test]
    fn replay_window_classifies_packets() {
        let mut w = ReplayWindow::default();
        assert_eq!(w.check(10), Verdict::New { lost: 0 });
        assert_eq!(w.check(11), Verdict::New { lost: 0 });
        assert_eq!(w.check(14), Verdict::New { lost: 2 }); // faltan 12 y 13
        assert_eq!(w.check(12), Verdict::Reordered);
        assert_eq!(w.check(12), Verdict::Duplicate);
        assert_eq!(w.check(14), Verdict::Duplicate);
        assert_eq!(w.check(114), Verdict::New { lost: 99 });
        assert_eq!(w.check(14), Verdict::TooOld);
    }

    #[test]
    fn input_roundtrip_matches_the_design_example() {
        let key = [9u8; 32];
        let f = InputFrame {
            ts_us: 200_000,
            buttons: btn::CROSS,
            lx: 16384,
            ly: -5,
            rt: 255,
            flags: 1,
            ..Default::default()
        };
        let mut pkt = build_input(&key, 0x1234_5678, 42, &f);
        assert_eq!(pkt.len(), INPUT_LEN);
        assert_eq!(&pkt[..4], &[0x47, 0x50, 0x01, 0x20]);
        assert_eq!(&pkt[4..8], &[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(&pkt[12..16], &[0x40, 0x0D, 0x03, 0x00]);
        assert!(verify_tag(&key, &[&pkt[..INPUT_BODY_LEN]], &pkt[INPUT_BODY_LEN..]));

        let h = Header::parse(&pkt).unwrap();
        assert_eq!((h.session_id, h.seq), (0x1234_5678, 42));
        assert_eq!(parse_input(&pkt).unwrap(), f);

        pkt[20] ^= 1; // un bit alterado invalida el tag
        assert!(!verify_tag(&key, &[&pkt[..INPUT_BODY_LEN]], &pkt[INPUT_BODY_LEN..]));
    }

    #[test]
    fn handshake_roundtrip() {
        let token = [7u8; 16];
        let hello = Hello {
            client_nonce: [1; 16],
            client_id: [2; 16],
            ver_min: 1,
            ver_max: 1,
            caps: 0,
            transport: 0,
            name: "móvil de prueba".into(),
        };
        let (pkt, hello_tag) = build_hello(&token, &hello);
        let parsed = parse_hello(&pkt).unwrap();
        assert_eq!(parsed.client_id, hello.client_id);
        assert_eq!(parsed.name, hello.name);
        let body = pkt.len() - TAG_LEN;
        assert!(verify_tag(&token, &[b"hello", &pkt[..body]], &pkt[body..]));
        assert!(!verify_tag(&[8u8; 16], &[b"hello", &pkt[..body]], &pkt[body..]));

        let w = Welcome {
            server_nonce: [3; 16],
            chosen_ver: 1,
            pad_slot: 2,
            caps: 0,
            tick_hz: 125,
            keepalive_ms: 1000,
            boot_id: 99,
        };
        let wp = build_welcome(0xDEAD_BEEF, &w, &token, &hello_tag);
        assert_eq!(wp.len(), WELCOME_LEN);
        let (h, w2) = parse_welcome(&wp, &token, &hello_tag).unwrap();
        assert_eq!(h.session_id, 0xDEAD_BEEF);
        assert_eq!(w2.pad_slot, 2);
        assert!(parse_welcome(&wp, &[0u8; 16], &hello_tag).is_err());

        let a = derive_keys(&token, &hello.client_nonce, &w.server_nonce).unwrap();
        let b = derive_keys(&token, &parsed.client_nonce, &w2.server_nonce).unwrap();
        assert_eq!(a.c2s, b.c2s);
        assert_ne!(a.c2s, a.s2c);
    }

    #[test]
    fn announce_is_smaller_than_minimum_discover() {
        let long_name = "x".repeat(100);
        let a = Announce {
            server_id: [0; 8],
            boot_id: 1,
            ver_min: 1,
            ver_max: 1,
            flags: 0,
            port: 38400,
            name: &long_name,
        };
        assert!(build_announce(&a).len() < DISCOVER_MIN_LEN);
    }
}
