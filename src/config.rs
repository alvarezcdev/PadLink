//! Argumentos de línea de comandos y token de emparejamiento.

use std::{
    io::{ErrorKind, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, ensure, Context, Result};

use crate::protocol;

pub const DEFAULT_PORT: u16 = 38400;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub token_file: PathBuf,
    pub name: String,
    pub dry_run: bool,
}

impl Config {
    /// `Ok(None)` significa que se pidió `--help` y ya se imprimió.
    pub fn from_args(mut args: impl Iterator<Item = String>) -> Result<Option<Config>> {
        let mut cfg = Config {
            bind: SocketAddr::from(([0, 0, 0, 0], DEFAULT_PORT)),
            token_file: PathBuf::from("padlink.token"),
            name: default_name(),
            dry_run: false,
        };

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bind" => {
                    let v = args.next().context("--bind necesita un valor (ej. 0.0.0.0:38400)")?;
                    cfg.bind = v
                        .parse::<SocketAddr>()
                        .with_context(|| format!("--bind: dirección inválida: {v}"))?;
                }
                "--port" => {
                    let v = args.next().context("--port necesita un valor")?;
                    let port = v
                        .parse::<u16>()
                        .with_context(|| format!("--port: puerto inválido: {v}"))?;
                    cfg.bind.set_port(port);
                }
                "--token-file" => {
                    cfg.token_file =
                        PathBuf::from(args.next().context("--token-file necesita una ruta")?);
                }
                "--name" => cfg.name = args.next().context("--name necesita un valor")?,
                "--dry-run" => cfg.dry_run = true,
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                other => bail!("argumento desconocido: {other} (usa --help)"),
            }
        }
        Ok(Some(cfg))
    }
}

fn print_help() {
    println!(
        "padlink-server — celular Android como gamepad virtual

USO:
    padlink-server [OPCIONES]

OPCIONES:
    --bind <ip:puerto>     Dirección UDP donde escuchar        [0.0.0.0:{DEFAULT_PORT}]
    --port <puerto>        Solo cambia el puerto
    --token-file <ruta>    Archivo con el token (hex de 32 chars); se crea si no existe [padlink.token]
    --name <nombre>        Nombre que se anuncia en la LAN      [nombre del equipo]
    --dry-run              No crea mandos virtuales; solo registra el input recibido
    -h, --help             Muestra esta ayuda

Variable RUST_LOG controla el nivel de log (ej. RUST_LOG=debug)."
    );
}

fn default_name() -> String {
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if name.is_empty() {
        "padlink-pc".to_string()
    } else {
        name
    }
}

/// Devuelve `(token, creado)`. Si el archivo no existe se genera un token de 128 bits.
pub fn load_or_create_token(path: &Path) -> Result<([u8; 16], bool)> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let bytes = decode_hex(text.trim())
                .with_context(|| format!("{}: token inválido", path.display()))?;
            let token: [u8; 16] = bytes.try_into().map_err(|_| {
                anyhow!("{}: el token debe tener 32 caracteres hex (16 bytes)", path.display())
            })?;
            Ok((token, false))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut token = [0u8; 16];
            protocol::fill_random(&mut token)?;
            write_secret_file(path, &encode_hex(&token))?;
            Ok((token, true))
        }
        Err(e) => Err(e).with_context(|| format!("leer {}", path.display())),
    }
}

fn write_secret_file(path: &Path, content: &str) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600); // solo el dueño puede leer el token
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("crear {}", path.display()))?;
    file.write_all(content.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}

pub fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.is_ascii() && s.len() % 2 == 0, "hex inválido");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| anyhow!("hex inválido: {e}")))
        .collect()
}
