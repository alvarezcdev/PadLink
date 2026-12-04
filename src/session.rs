//! Sesiones: handshake, autenticación, anti-replay, watchdog y asignación de slots.
//!
//! Es lógica pura sobre bytes: `handle_datagram` recibe un datagrama y devuelve, como mucho, una
//! respuesta. El socket vive en `net` y los dispositivos virtuales en `platform`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use anyhow::{bail, Result};
use log::{debug, info, warn};

use crate::input::{PadState, VirtualPad};
use crate::protocol::{
    self, announce_flags, msg, reject, Announce, Header, ReplayWindow, SessionKeys, Verdict,
    Welcome, DISCOVER_MIN_LEN, INPUT_BODY_LEN, TAG_LEN, VERSION,
};

pub const MAX_SLOTS: usize = 4;

/// Sin paquetes válidos durante este tiempo, el mando pasa a neutro (evita entradas atascadas).
const WATCHDOG: Duration = Duration::from_millis(200);
/// Tiempo que se conserva una sesión sin tráfico (permite reanudar sin handshake).
const SESSION_EXPIRY: Duration = Duration::from_secs(30);
const PENDING_TTL: Duration = Duration::from_secs(5);
const MAX_PENDING: usize = 8;
const TICK_HZ: u16 = 125;
const KEEPALIVE_MS: u16 = 1000;

const OS_CODE: u8 = if cfg!(windows) {
    0
} else if cfg!(target_os = "linux") {
    1
} else {
    2
};

/// Crea el mando virtual de un slot. Se inyecta para poder probar sin drivers (`NullPad`).
pub type PadFactory = Box<dyn Fn(u8) -> Result<Box<dyn VirtualPad>>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Tras el WELCOME; pasa a `Active` con el primer READY o INPUT con tag válido.
    Pending,
    Active,
}

#[derive(Default)]
struct Stats {
    received: u64,
    lost: u64,
    reordered: u64,
    duplicates: u64,
    too_old: u64,
    ts_backwards: u64,
}

struct Session {
    client_id: [u8; 16],
    client_nonce: [u8; 16],
    name: String,
    peer: SocketAddr,
    slot: u8,
    keys: SessionKeys,
    state: State,
    replay: ReplayWindow,
    last_ts: Option<u32>,
    last_rx: Instant,
    created: Instant,
    neutralized: bool,
    /// WELCOME ya enviado: se reenvía idéntico si el cliente retransmite su HELLO.
    welcome: Vec<u8>,
    stats: Stats,
}

/// Limitador de ventana fija de 1 s (global; un límite por IP sería el siguiente paso).
struct RateLimit {
    window: Instant,
    count: u32,
    max: u32,
}

impl RateLimit {
    fn new(max: u32) -> Self {
        Self { window: Instant::now(), count: 0, max }
    }

    fn allow(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.count = 0;
        }
        if self.count >= self.max {
            false
        } else {
            self.count += 1;
            true
        }
    }
}

pub struct SessionManager {
    token: [u8; 16],
    server_id: [u8; 8],
    boot_id: u32,
    name: String,
    port: u16,
    sessions: HashMap<u32, Session>,
    pads: Vec<Option<Box<dyn VirtualPad>>>,
    factory: PadFactory,
    /// HELLO y DISCOVER.
    public_limit: RateLimit,
    /// REJECT orientativos (un cliente con sesión vieja inunda de INPUT al reiniciar el servidor).
    reject_limit: RateLimit,
    bad_packets: u64,
}

impl SessionManager {
    pub fn new(token: [u8; 16], name: String, port: u16, factory: PadFactory) -> Result<Self> {
        let mut boot = [0u8; 4];
        protocol::fill_random(&mut boot)?;
        Ok(Self {
            server_id: protocol::server_id(&token),
            token,
            boot_id: u32::from_le_bytes(boot),
            name,
            port,
            sessions: HashMap::new(),
            pads: (0..MAX_SLOTS).map(|_| None).collect(),
            factory,
            public_limit: RateLimit::new(50),
            reject_limit: RateLimit::new(10),
            bad_packets: 0,
        })
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.values().filter(|s| s.state == State::Active).count()
    }

    /// Procesa un datagrama. `Err` = descartado (malformado, tag inválido…); `Ok(Some)` = respuesta
    /// que hay que devolver a `peer`.
    pub fn handle_datagram(
        &mut self,
        buf: &[u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let hdr = Header::parse(buf)?;
        if hdr.version != VERSION && hdr.kind != msg::HELLO && hdr.kind != msg::DISCOVER {
            bail!("versión de protocolo {} no soportada", hdr.version);
        }
        match hdr.kind {
            msg::INPUT => self.on_input(hdr, buf, peer, now),
            msg::HELLO => self.on_hello(buf, peer, now),
            msg::READY => self.on_ready(hdr, buf, peer, now),
            msg::BYE => self.on_bye(hdr, buf),
            msg::DISCOVER => self.on_discover(buf, now),
            other => bail!("tipo de mensaje 0x{other:02x} no soportado"),
        }
    }

    // ----- camino caliente ------------------------------------------------------------------

    fn on_input(
        &mut self,
        hdr: Header,
        buf: &[u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let frame = protocol::parse_input(buf)?;
        let id = hdr.session_id;

        let sess = match self.sessions.get_mut(&id) {
            Some(s) => s,
            None => return Ok(unknown_session_reply(&mut self.reject_limit, id, now)),
        };

        // 1) Autenticidad primero: nada de esto toca el estado de la sesión si el tag es falso.
        if !protocol::verify_tag(&sess.keys.c2s, &[&buf[..INPUT_BODY_LEN]], &buf[INPUT_BODY_LEN..]) {
            self.bad_packets += 1;
            bail!("INPUT con tag inválido (sesión {id:08x})");
        }

        // 2) Duplicados / desorden / pérdida.
        match sess.replay.check(hdr.seq) {
            Verdict::New { lost } => sess.stats.lost += u64::from(lost),
            Verdict::Reordered => {
                sess.stats.reordered += 1;
                return Ok(None);
            }
            Verdict::Duplicate => {
                sess.stats.duplicates += 1;
                return Ok(None);
            }
            Verdict::TooOld => {
                sess.stats.too_old += 1;
                return Ok(None);
            }
        }

        // 3) El timestamp del cliente no debe retroceder (comparación modular).
        if let Some(prev) = sess.last_ts {
            if (frame.ts_us.wrapping_sub(prev) as i32) < 0 {
                sess.stats.ts_backwards += 1;
                debug!("sesión {id:08x}: timestamp retrocede, descartado");
                return Ok(None);
            }
        }
        sess.last_ts = Some(frame.ts_us);
        sess.stats.received += 1;
        sess.last_rx = now;
        if sess.neutralized {
            info!("slot {}: el tráfico se reanudó", sess.slot);
            sess.neutralized = false;
        }
        // La sesión se identifica por session_id + tag, no por IP:puerto (roaming, DHCP, NAT).
        if sess.peer != peer {
            info!("sesión {id:08x}: el cliente cambió de {} a {peer}", sess.peer);
            sess.peer = peer;
        }
        let slot = sess.slot;
        let pending = sess.state == State::Pending;

        // 4) El primer INPUT válido de una sesión pendiente equivale a un READY.
        if pending {
            if let Some(reply) = self.activate(id) {
                return Ok(Some(reply));
            }
        }

        // 5) "Newest wins": se inyecta directamente el último estado válido.
        let state = PadState::from_frame(&frame);
        if let Err(e) = self.inject(slot, &state) {
            warn!("slot {slot}: fallo al inyectar: {e:#}");
        }
        Ok(None)
    }

    // ----- handshake ------------------------------------------------------------------------

    fn on_hello(&mut self, buf: &[u8], peer: SocketAddr, now: Instant) -> Result<Option<Vec<u8>>> {
        if !self.public_limit.allow(now) {
            return Ok(None);
        }
        let hello = protocol::parse_hello(buf)?;
        let body_len = buf.len() - TAG_LEN;
        if !protocol::verify_tag(&self.token, &[b"hello", &buf[..body_len]], &buf[body_len..]) {
            self.bad_packets += 1;
            bail!("HELLO con token incorrecto desde {peer}"); // silencio: no damos pistas
        }
        if !(hello.ver_min <= VERSION && VERSION <= hello.ver_max) {
            return Ok(Some(protocol::build_reject(0, reject::VERSION)));
        }

        // Retransmisión de HELLO (se perdió el WELCOME): se repite el mismo.
        if let Some(s) = self
            .sessions
            .values()
            .find(|s| s.client_id == hello.client_id && s.client_nonce == hello.client_nonce)
        {
            return Ok(Some(s.welcome.clone()));
        }

        let pending = self.sessions.values().filter(|s| s.state == State::Pending).count();
        if pending >= MAX_PENDING {
            return Ok(Some(protocol::build_reject(0, reject::SERVER_FULL)));
        }
        let slot = match self.choose_slot(&hello.client_id) {
            Some(slot) => slot,
            None => return Ok(Some(protocol::build_reject(0, reject::SERVER_FULL))),
        };

        let mut server_nonce = [0u8; 16];
        protocol::fill_random(&mut server_nonce)?;
        let session_id = self.new_session_id()?;
        let keys = protocol::derive_keys(&self.token, &hello.client_nonce, &server_nonce)?;
        let mut hello_tag = [0u8; TAG_LEN];
        hello_tag.copy_from_slice(&buf[body_len..]);

        let welcome = protocol::build_welcome(
            session_id,
            &Welcome {
                server_nonce,
                chosen_ver: VERSION,
                pad_slot: slot,
                caps: 0,
                tick_hz: TICK_HZ,
                keepalive_ms: KEEPALIVE_MS,
                boot_id: self.boot_id,
            },
            &self.token,
            &hello_tag,
        );

        info!("HELLO de {:?} ({peer}) -> sesión {session_id:08x}, slot {slot}", hello.name);
        // El slot no se toma hasta que la sesión se confirme (READY/INPUT): así un HELLO
        // reenviado por un atacante no puede expulsar a un cliente legítimo.
        self.sessions.insert(
            session_id,
            Session {
                client_id: hello.client_id,
                client_nonce: hello.client_nonce,
                name: hello.name,
                peer,
                slot,
                keys,
                state: State::Pending,
                replay: ReplayWindow::default(),
                last_ts: None,
                last_rx: now,
                created: now,
                neutralized: false,
                welcome: welcome.clone(),
                stats: Stats::default(),
            },
        );
        Ok(Some(welcome))
    }

    fn on_ready(
        &mut self,
        hdr: Header,
        buf: &[u8],
        peer: SocketAddr,
        now: Instant,
    ) -> Result<Option<Vec<u8>>> {
        let sess = match self.sessions.get_mut(&hdr.session_id) {
            Some(s) => s,
            None => return Ok(unknown_session_reply(&mut self.reject_limit, hdr.session_id, now)),
        };
        if !protocol::verify_header_tag(&sess.keys.c2s, buf) {
            self.bad_packets += 1;
            bail!("READY con tag inválido");
        }
        sess.last_rx = now;
        sess.peer = peer;
        if sess.state == State::Pending {
            Ok(self.activate(hdr.session_id))
        } else {
            Ok(None)
        }
    }

    fn on_bye(&mut self, hdr: Header, buf: &[u8]) -> Result<Option<Vec<u8>>> {
        let sess = match self.sessions.get(&hdr.session_id) {
            Some(s) => s,
            None => return Ok(None),
        };
        if !protocol::verify_header_tag(&sess.keys.c2s, buf) {
            self.bad_packets += 1;
            bail!("BYE con tag inválido");
        }
        let slot = sess.slot;
        let was_active = sess.state == State::Active;
        if let Some(old) = self.sessions.remove(&hdr.session_id) {
            log_closed(hdr.session_id, &old);
        }
        if was_active {
            self.neutral(slot);
        }
        Ok(None)
    }

    fn on_discover(&mut self, buf: &[u8], now: Instant) -> Result<Option<Vec<u8>>> {
        // Anti-amplificación: el DISCOVER debe venir relleno (>= 64 B) y ANNOUNCE siempre es menor.
        if buf.len() < DISCOVER_MIN_LEN {
            bail!("DISCOVER sin relleno ({} B)", buf.len());
        }
        if !self.public_limit.allow(now) {
            return Ok(None);
        }
        Ok(Some(protocol::build_announce(&Announce {
            server_id: self.server_id,
            boot_id: self.boot_id,
            ver_min: VERSION,
            ver_max: VERSION,
            flags: announce_flags::AUTH_REQUIRED | (OS_CODE << announce_flags::OS_SHIFT),
            port: self.port,
            name: &self.name,
        })))
    }

    // ----- slots y mandos virtuales ---------------------------------------------------------

    /// Un cliente que ya tenía slot lo conserva; si no, el primero libre. Un slot cuya sesión está
    /// en neutro por inactividad se considera libre (cambio de teléfono sin esperar 30 s).
    fn choose_slot(&self, client_id: &[u8; 16]) -> Option<u8> {
        if let Some(s) = self
            .sessions
            .values()
            .find(|s| s.state == State::Active && &s.client_id == client_id)
        {
            return Some(s.slot);
        }
        (0..MAX_SLOTS as u8).find(|slot| {
            !self
                .sessions
                .values()
                .any(|s| s.state == State::Active && !s.neutralized && s.slot == *slot)
        })
    }

    fn new_session_id(&self) -> Result<u32> {
        loop {
            let mut b = [0u8; 4];
            protocol::fill_random(&mut b)?;
            let id = u32::from_le_bytes(b);
            if id != 0 && !self.sessions.contains_key(&id) {
                return Ok(id);
            }
        }
    }

    /// Confirma una sesión pendiente. Devuelve un REJECT si no puede activarse.
    fn activate(&mut self, id: u32) -> Option<Vec<u8>> {
        let (slot, client_id) = match self.sessions.get(&id) {
            Some(s) => (s.slot, s.client_id),
            None => return None,
        };

        let conflicts: Vec<(u32, [u8; 16], bool)> = self
            .sessions
            .iter()
            .filter(|(other, s)| **other != id && s.state == State::Active && s.slot == slot)
            .map(|(other, s)| (*other, s.client_id, s.neutralized))
            .collect();
        for (other_id, other_client, other_idle) in conflicts {
            if other_client == client_id || other_idle {
                if let Some(old) = self.sessions.remove(&other_id) {
                    info!("sesión {other_id:08x} reemplazada por {id:08x} en el slot {slot}");
                    log_closed(other_id, &old);
                }
            } else {
                self.sessions.remove(&id);
                warn!("slot {slot} ocupado por otro cliente: se rechaza la sesión {id:08x}");
                return Some(protocol::build_reject(id, reject::SLOT_BUSY));
            }
        }

        if let Err(e) = self.ensure_pad(slot) {
            warn!("no se pudo crear el mando virtual del slot {slot}: {e:#}");
            self.sessions.remove(&id);
            return Some(protocol::build_reject(id, reject::PAD_FAILED));
        }

        if let Some(s) = self.sessions.get_mut(&id) {
            s.state = State::Active;
            s.neutralized = false;
            info!("sesión {id:08x} activa ({:?}, {}) en el slot {slot}", s.name, s.peer);
        }
        None
    }

    /// El dispositivo virtual se crea una vez y se mantiene: crearlo/destruirlo por sesión provoca
    /// eventos de hotplug en el emulador y rompe el mapeo de controles.
    fn ensure_pad(&mut self, slot: u8) -> Result<()> {
        let entry = &mut self.pads[usize::from(slot)];
        if entry.is_none() {
            let pad = (self.factory)(slot)?;
            *entry = Some(pad);
            info!("mando virtual creado (slot {slot})");
        }
        Ok(())
    }

    fn inject(&mut self, slot: u8, state: &PadState) -> Result<()> {
        match self.pads.get_mut(usize::from(slot)) {
            Some(Some(pad)) => pad.update(state),
            _ => bail!("el slot {slot} no tiene mando virtual"),
        }
    }

    fn neutral(&mut self, slot: u8) {
        if let Some(Some(pad)) = self.pads.get_mut(usize::from(slot)) {
            if let Err(e) = pad.update(&PadState::NEUTRAL) {
                warn!("slot {slot}: no se pudo poner a neutro: {e:#}");
            }
        }
    }

    // ----- mantenimiento --------------------------------------------------------------------

    /// Watchdog y caducidad de sesiones. Llamar cada ~10 ms.
    pub fn tick(&mut self, now: Instant) {
        let mut to_neutral: Vec<u8> = Vec::new();
        let mut expired: Vec<u32> = Vec::new();

        for (id, s) in self.sessions.iter_mut() {
            match s.state {
                State::Pending => {
                    if now.saturating_duration_since(s.created) > PENDING_TTL {
                        expired.push(*id);
                    }
                }
                State::Active => {
                    let idle = now.saturating_duration_since(s.last_rx);
                    if idle > SESSION_EXPIRY {
                        expired.push(*id);
                    } else if idle > WATCHDOG && !s.neutralized {
                        s.neutralized = true;
                        to_neutral.push(s.slot);
                    }
                }
            }
        }

        for slot in to_neutral {
            warn!(
                "slot {slot}: sin paquetes durante {} ms, mando a neutro",
                WATCHDOG.as_millis()
            );
            self.neutral(slot);
        }
        for id in expired {
            if let Some(s) = self.sessions.remove(&id) {
                info!("sesión {id:08x} caducada");
                log_closed(id, &s);
            }
        }
    }

    /// Al cerrar el daemon: todos los mandos a neutro.
    pub fn shutdown(&mut self) {
        for slot in 0..MAX_SLOTS as u8 {
            self.neutral(slot);
        }
        for (id, s) in self.sessions.drain() {
            log_closed(id, &s);
        }
        info!("paquetes descartados por tag inválido: {}", self.bad_packets);
    }
}

fn unknown_session_reply(limit: &mut RateLimit, session_id: u32, now: Instant) -> Option<Vec<u8>> {
    if limit.allow(now) {
        Some(protocol::build_reject(session_id, reject::SESSION_UNKNOWN))
    } else {
        None
    }
}

fn log_closed(id: u32, s: &Session) {
    let st = &s.stats;
    info!(
        "sesión {id:08x} cerrada: recibidos={} perdidos={} reordenados={} duplicados={} viejos={} ts_atrás={}",
        st.received, st.lost, st.reordered, st.duplicates, st.too_old, st.ts_backwards
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::NullPad;
    use crate::protocol::{btn, Hello, InputFrame};

    const TOKEN: [u8; 16] = [7u8; 16];

    fn manager() -> SessionManager {
        let factory: PadFactory =
            Box::new(|slot: u8| -> Result<Box<dyn VirtualPad>> { Ok(Box::new(NullPad::new(slot))) });
        SessionManager::new(TOKEN, "test".into(), 38400, factory).unwrap()
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:50000".parse().unwrap()
    }

    fn hello(client: u8) -> Hello {
        Hello {
            client_nonce: [client; 16],
            client_id: [client; 16],
            ver_min: 1,
            ver_max: 1,
            caps: 0,
            transport: 0,
            name: "test".into(),
        }
    }

    /// Hace el handshake y devuelve (session_id, claves, slot).
    fn connect(m: &mut SessionManager, h: &Hello, now: Instant) -> (u32, SessionKeys, u8) {
        let (pkt, hello_tag) = protocol::build_hello(&TOKEN, h);
        let reply = m.handle_datagram(&pkt, peer(), now).unwrap().expect("WELCOME");
        let (hdr, w) = protocol::parse_welcome(&reply, &TOKEN, &hello_tag).unwrap();
        let keys = protocol::derive_keys(&TOKEN, &h.client_nonce, &w.server_nonce).unwrap();
        (hdr.session_id, keys, w.pad_slot)
    }

    #[test]
    fn handshake_then_input_activates_the_session() {
        let mut m = manager();
        let now = Instant::now();
        let (id, keys, slot) = connect(&mut m, &hello(1), now);
        assert_eq!(slot, 0);
        assert_eq!(m.active_sessions(), 0); // aún pendiente

        let frame = InputFrame { buttons: btn::CROSS, ..Default::default() };
        let first = protocol::build_input(&keys.c2s, id, 1, &frame);
        assert!(m.handle_datagram(&first, peer(), now).unwrap().is_none());
        assert_eq!(m.active_sessions(), 1);

        // Duplicado: se ignora en silencio.
        assert!(m.handle_datagram(&first, peer(), now).unwrap().is_none());

        // Tag alterado: error (descartado).
        let mut bad = protocol::build_input(&keys.c2s, id, 2, &frame);
        bad[20] ^= 1;
        assert!(m.handle_datagram(&bad, peer(), now).is_err());
    }

    #[test]
    fn wrong_token_is_dropped_silently() {
        let mut m = manager();
        let (pkt, _) = protocol::build_hello(&[1u8; 16], &hello(1));
        assert!(m.handle_datagram(&pkt, peer(), Instant::now()).is_err());
        assert_eq!(m.sessions.len(), 0);
    }

    #[test]
    fn retransmitted_hello_gets_the_same_welcome() {
        let mut m = manager();
        let now = Instant::now();
        let (pkt, _) = protocol::build_hello(&TOKEN, &hello(1));
        let a = m.handle_datagram(&pkt, peer(), now).unwrap().unwrap();
        let b = m.handle_datagram(&pkt, peer(), now).unwrap().unwrap();
        assert_eq!(a, b);
        assert_eq!(m.sessions.len(), 1);
    }

    #[test]
    fn watchdog_neutralizes_and_busy_slot_is_rejected_for_other_clients() {
        let mut m = manager();
        let t0 = Instant::now();
        let frame = InputFrame::default();

        let (id1, k1, slot1) = connect(&mut m, &hello(1), t0);
        let p = protocol::build_input(&k1.c2s, id1, 1, &frame);
        m.handle_datagram(&p, peer(), t0).unwrap();
        assert_eq!(m.active_sessions(), 1);

        // Otro cliente recibe otro slot mientras el primero está activo.
        let (_, _, slot2) = connect(&mut m, &hello(2), t0);
        assert_ne!(slot1, slot2);

        // Tras el watchdog el primer cliente queda en neutro y su slot vuelve a estar disponible.
        m.tick(t0 + Duration::from_millis(300));
        let (_, _, slot3) = connect(&mut m, &hello(3), t0 + Duration::from_millis(300));
        assert_eq!(slot3, slot1);
    }

    #[test]
    fn bye_closes_the_session() {
        let mut m = manager();
        let now = Instant::now();
        let (id, keys, _) = connect(&mut m, &hello(1), now);
        let ready = protocol::build_ready(&keys.c2s, id, 1);
        assert!(m.handle_datagram(&ready, peer(), now).unwrap().is_none());
        assert_eq!(m.active_sessions(), 1);
        let bye = protocol::build_bye(&keys.c2s, id, 2);
        m.handle_datagram(&bye, peer(), now).unwrap();
        assert_eq!(m.sessions.len(), 0);
    }

    #[test]
    fn discover_requires_padding() {
        let mut m = manager();
        let mut short = Vec::new();
        Header::new(msg::DISCOVER, 0, 0).write(&mut short);
        assert!(m.handle_datagram(&short, peer(), Instant::now()).is_err());

        let mut padded = short.clone();
        padded.resize(DISCOVER_MIN_LEN, 0);
        let reply = m.handle_datagram(&padded, peer(), Instant::now()).unwrap().unwrap();
        assert!(reply.len() < padded.len());
    }
}
