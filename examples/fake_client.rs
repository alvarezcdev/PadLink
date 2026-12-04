//! Cliente de prueba (sin la app Android): handshake + INPUT a 125 Hz.
//! Dibuja un círculo con el stick izquierdo y alterna el botón A cada segundo.
//!
//!     cargo run --example fake_client -- 127.0.0.1:38400 <token-hex> [segundos]

use std::{
    net::UdpSocket,
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};
use padlink_server::{
    config::decode_hex,
    protocol::{self, btn, msg, Hello, InputFrame, VERSION},
};

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let server = args.next().context("uso: fake_client <ip:puerto> <token-hex> [segundos]")?;
    let token_hex = args.next().context("falta el token (32 caracteres hex)")?;
    let secs = args
        .next()
        .map(|s| s.parse::<u64>())
        .transpose()
        .context("segundos inválidos")?
        .unwrap_or(10);

    let token: [u8; 16] = decode_hex(&token_hex)?
        .try_into()
        .map_err(|_| anyhow!("el token debe tener 16 bytes (32 hex)"))?;

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(&server).with_context(|| format!("conectar con {server}"))?;
    sock.set_read_timeout(Some(Duration::from_millis(1000)))?;

    // --- Handshake ---
    let mut client_nonce = [0u8; 16];
    let mut client_id = [0u8; 16];
    protocol::fill_random(&mut client_nonce)?;
    protocol::fill_random(&mut client_id)?;
    let hello = Hello {
        client_nonce,
        client_id,
        ver_min: VERSION,
        ver_max: VERSION,
        caps: 0,
        transport: 0,
        name: "fake_client".into(),
    };
    let (pkt, hello_tag) = protocol::build_hello(&token, &hello);
    sock.send(&pkt)?;

    let mut buf = [0u8; 512];
    let n = sock
        .recv(&mut buf)
        .context("sin respuesta al HELLO (¿token distinto, firewall o servidor apagado?)")?;
    if n > protocol::HEADER_LEN && buf[3] == msg::REJECT {
        bail!("el servidor rechazó la conexión (motivo {})", buf[protocol::HEADER_LEN]);
    }
    let (hdr, welcome) = protocol::parse_welcome(&buf[..n], &token, &hello_tag)?;
    println!("sesión {:08x}, slot {}", hdr.session_id, welcome.pad_slot);

    let keys = protocol::derive_keys(&token, &client_nonce, &welcome.server_nonce)?;
    let mut seq = 1u32;
    sock.send(&protocol::build_ready(&keys.c2s, hdr.session_id, seq))?;
    seq += 1;

    // --- INPUT a 125 Hz con deadline absoluto (sin acumular deriva) ---
    let start = Instant::now();
    let mut next = start;
    while start.elapsed() < Duration::from_secs(secs) {
        let t = start.elapsed().as_secs_f32();
        let angle = t * std::f32::consts::TAU / 2.0; // una vuelta cada 2 s
        let frame = InputFrame {
            ts_us: start.elapsed().as_micros() as u32,
            buttons: if (t as u64) % 2 == 0 { btn::CROSS } else { 0 },
            lx: (angle.cos() * 20000.0) as i16,
            ly: (angle.sin() * 20000.0) as i16,
            ..Default::default()
        };
        sock.send(&protocol::build_input(&keys.c2s, hdr.session_id, seq, &frame))?;
        seq = seq.wrapping_add(1);

        next += Duration::from_millis(8);
        thread::sleep(next.saturating_duration_since(Instant::now()));
    }

    sock.send(&protocol::build_bye(&keys.c2s, hdr.session_id, seq))?;
    println!("listo: {} paquetes enviados", seq);
    Ok(())
}
