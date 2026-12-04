//! Socket UDP y bucle de recepción. Sin lógica de protocolo: delega todo en `SessionManager`.
//!
//! Diseño: **un solo hilo** con `recv_from` bloqueante y timeout corto. Recibir -> verificar ->
//! inyectar ocurre en el mismo hilo, sin colas intermedias (cada cola es latencia oculta). El timeout
//! sirve para ejecutar el watchdog aunque no llegue tráfico.

use std::{
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use log::{debug, info, warn};

use crate::{protocol::MAX_PACKET, session::SessionManager};

const RECV_TIMEOUT: Duration = Duration::from_millis(10);
const TICK_EVERY: Duration = Duration::from_millis(10);

/// Escucha en `bind` hasta que `stop` se active. Un único puerto sirve para descubrimiento,
/// handshake e input.
pub fn run(bind: SocketAddr, mgr: &mut SessionManager, stop: &AtomicBool) -> Result<()> {
    let socket = UdpSocket::bind(bind).with_context(|| {
        format!("no se pudo abrir UDP en {bind} (¿puerto en uso o bloqueado por el firewall?)")
    })?;
    socket
        .set_read_timeout(Some(RECV_TIMEOUT))
        .context("configurar el timeout de lectura")?;
    info!("escuchando en UDP {}", socket.local_addr()?);

    let mut buf = [0u8; 2048];
    let mut last_tick = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        match socket.recv_from(&mut buf) {
            Ok((n, peer)) => {
                // Ningún mensaje válido supera MAX_PACKET: lo demás es ruido.
                if n <= MAX_PACKET {
                    match mgr.handle_datagram(&buf[..n], peer, Instant::now()) {
                        Ok(Some(reply)) => {
                            if let Err(e) = socket.send_to(&reply, peer) {
                                warn!("no se pudo responder a {peer}: {e}");
                            }
                        }
                        Ok(None) => {}
                        Err(e) => debug!("{peer}: paquete descartado: {e:#}"),
                    }
                }
            }
            Err(e) => match e.kind() {
                // Timeout normal (WouldBlock en Unix, TimedOut en Windows).
                ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted => {}
                // Windows devuelve esto en el siguiente recv tras enviar a un puerto cerrado (ICMP
                // "port unreachable"). No es un error del socket de escucha.
                ErrorKind::ConnectionReset => {}
                _ => return Err(e).context("recv_from falló"),
            },
        }

        let now = Instant::now();
        if now.saturating_duration_since(last_tick) >= TICK_EVERY {
            mgr.tick(now);
            last_tick = now;
        }
    }
    info!("cerrando…");
    Ok(())
}
