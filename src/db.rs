use std::path::Path;
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::SqlitePool;

pub async fn open_and_migrate(db_path: &Path) -> Result<SqlitePool> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let url = format!("sqlite://{}", db_path.to_string_lossy());

    // Run migrations with foreign_keys = OFF on a dedicated single connection so
    // SQLite table rebuilds (CHECK constraint updates on parent tables referenced
    // with ON DELETE CASCADE) never drop child rows or fail mid-migration.
    let mig_opts = SqliteConnectOptions::from_str(&url)
        .with_context(|| format!("invalid sqlite path {:?}", db_path))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(false)
        .busy_timeout(std::time::Duration::from_secs(5));

    let mig_pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(mig_opts)
        .await
        .context("failed to open SQLite WAL database for migration")?;

    sqlx::migrate!("./migrations")
        .run(&mig_pool)
        .await
        .context("failed to run SQLite migrations")?;

    let fk_violations = sqlx::query("PRAGMA foreign_key_check")
        .fetch_all(&mig_pool)
        .await
        .context("failed to run PRAGMA foreign_key_check")?;
    if !fk_violations.is_empty() {
        bail!(
            "SQLite foreign_key_check reported {} violation(s) after migration",
            fk_violations.len()
        );
    }
    mig_pool.close().await;

    let opts = SqliteConnectOptions::from_str(&url)
        .with_context(|| format!("invalid sqlite path {:?}", db_path))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(std::time::Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await
        .context("failed to open SQLite WAL database")?;

    Ok(pool)
}
