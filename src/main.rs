use std::sync::Arc;

use anyhow::Result;
use tracing::info;
use tracing_subscriber::EnvFilter;

use lascito::api::{build_router, AppState};
use lascito::config::{load_or_create_master_key, Config};
use lascito::db::open_and_migrate;
use lascito::scheduler::{spawn_scheduler, spawn_telegram_poller};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("lascito=info,tower_http=warn")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("restore") {
        let mode = lascito::restore::parse_restore_args(&args[1..])?;
        match mode {
            lascito::restore::RestoreMode::Local(local) => {
                lascito::restore::restore_from_local_snapshot(&local).await?;
                info!(out_db = ?local.out_db, "restored local SQLite snapshot cleanly");
            }
            lascito::restore::RestoreMode::S3(s3) => {
                let blobs = lascito::restore::restore_from_s3(&s3).await?;
                info!(data_dir = ?s3.data_dir, blobs_restored = blobs, "restored database and blobs from S3 mirror");
            }
        }
        return Ok(());
    }

    let config = Config::from_env()?;
    config.ensure_dirs()?;

    let master_key = Arc::new(load_or_create_master_key(&config.master_key_file)?);
    let pool = open_and_migrate(&config.db_path).await?;
    let state = AppState::new(pool.clone(), config.clone(), master_key.clone());
    state.store.ensure_root()?;

    let _scheduler = spawn_scheduler(pool.clone(), config.clone(), master_key.clone());
    let _telegram_poller = spawn_telegram_poller(pool, master_key);

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    info!(bind = %config.bind_addr, public_url = %config.public_url, "Lascito server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    info!("Lascito server stopped cleanly");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
