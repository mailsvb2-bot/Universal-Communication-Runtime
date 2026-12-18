#![forbid(unsafe_code)]

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use tokio::sync::oneshot;
use ucr_bridge_telegram_personal::{
    config::TelegramDriverConfig,
    grammers_backend::GrammersTelegramBackend,
    server::run_local_server,
};

#[tokio::main]
async fn main() -> ExitCode {
    let config_path = match resolve_config_path() {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("UCR_TELEGRAM_PERSONAL_CONFIG_ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let config = match TelegramDriverConfig::from_file(&config_path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("UCR_TELEGRAM_PERSONAL_CONFIG_ERROR: {msg}");
            return ExitCode::FAILURE;
        }
    };
    if !config.enabled {
        eprintln!(
            "UCR_TELEGRAM_PERSONAL_DISABLED: set enabled=true in config or UCR_TELEGRAM_PERSONAL_ENABLED=1 to start"
        );
        return ExitCode::FAILURE;
    }

    let backend = Arc::new(GrammersTelegramBackend::new(
        config.api_id,
        config.api_hash.clone(),
    ));
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
    });

    println!(
        "UCR_TELEGRAM_PERSONAL_READY provider_id={} endpoint={:?}",
        config.provider_id, config.listen_endpoint
    );
    match run_local_server(&config, backend, rx).await {
        Ok(()) => {
            println!("UCR_TELEGRAM_PERSONAL_STOPPED");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("UCR_TELEGRAM_PERSONAL_ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_config_path() -> Result<PathBuf, String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            let value = args
                .next()
                .ok_or_else(|| "missing path after --config".to_owned())?;
            return Ok(PathBuf::from(value));
        }
    }
    std::env::var("UCR_TELEGRAM_PERSONAL_CONFIG_FILE")
        .map(PathBuf::from)
        .map_err(|_| {
            "pass --config <path> or set UCR_TELEGRAM_PERSONAL_CONFIG_FILE".to_owned()
        })
}
