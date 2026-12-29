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

    if args.first().map(String::as_str) == Some("dev-seed") {
        #[cfg(debug_assertions)]
        {
            let do_reset = args.iter().any(|a| a == "--reset");
            let config = Config::from_env()?;
            if do_reset {
                lascito::dev_seed::reset_data_dir(&config).await?;
                info!(data_dir = ?config.data_dir, "reset local dev data directory");
            }
            config.ensure_dirs()?;
            let master_key = load_or_create_master_key(&config.master_key_file)?;
            let pool = open_and_migrate(&config.db_path).await?;
            let store = lascito::storage::LocalEncryptedFsStore::new(config.blobs_dir.clone());
            store.ensure_root()?;
            let summary = lascito::dev_seed::seed_dev_vault(&pool, &store, &master_key).await?;
            println!("Dev seed complete (debug build only):");
            println!("  Username:           {}", summary.username);
            println!("  Password:           {}", summary.password);
            println!("  Owner Email:        {}", summary.email);
            println!("  Simulation Email:   {}", summary.simulation_email);
            println!(
                "  Tier 1 PIN ({}): {}",
                summary.tier1_recipient_name, summary.tier1_pin
            );
            println!(
                "  Tier 2 Part B ({}): {}",
                summary.tier2_recipient_name, summary.tier2_part_b
            );
            println!(
                "  Seeded: {} recipients, {} guardians, {} heartbeats, {} channels",
                summary.recipients_count,
                summary.guardians_count,
                summary.heartbeats_count,
                summary.channels_count
            );
            return Ok(());
        }
        #[cfg(not(debug_assertions))]
        {
            anyhow::bail!("dev-seed is only available in debug/dev builds");
        }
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
