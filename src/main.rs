use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use anyhow::{Context, Result};
use log::info;

use padlink_server::{
    config::{self, Config},
    input::{NullPad, VirtualPad},
    net, platform, protocol,
    session::{PadFactory, SessionManager},
};

fn null_factory() -> PadFactory {
    Box::new(|slot: u8| -> Result<Box<dyn VirtualPad>> { Ok(Box::new(NullPad::new(slot))) })
}

fn real_factory() -> PadFactory {
    Box::new(platform::create_pad)
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cfg = match Config::from_args(std::env::args().skip(1))? {
        Some(cfg) => cfg,
        None => return Ok(()), // --help
    };

    let (token, created) = config::load_or_create_token(&cfg.token_file)?;
    if created {
        info!(
            "token de emparejamiento nuevo guardado en {} (cópialo a la app): {}",
            cfg.token_file.display(),
            config::encode_hex(&token)
        );
    } else {
        info!("token cargado desde {}", cfg.token_file.display());
    }
    info!("server_id = {}", config::encode_hex(&protocol::server_id(&token)));

    let factory = if cfg.dry_run {
        info!("modo --dry-run: no se crean dispositivos virtuales, solo se registran los cambios");
        null_factory()
    } else {
        real_factory()
    };

    let mut mgr = SessionManager::new(token, cfg.name.clone(), cfg.bind.port(), factory)?;

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        ctrlc::set_handler(move || stop.store(true, Ordering::Relaxed))
            .context("instalar el manejador de Ctrl-C")?;
    }

    let result = net::run(cfg.bind, &mut mgr, &stop);
    mgr.shutdown(); // deja todos los mandos en neutro pase lo que pase
    result
}
