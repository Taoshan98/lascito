//! Disaster recovery CLI (`lascito restore`) for local `LSCT` v1 SQLite snapshots
//! and full off-site S3/R2/B2/MinIO mirror restoration.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::XChaCha20Poly1305;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::Row;
use std::str::FromStr;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::config::load_or_create_master_key;
use crate::crypto::stream::{decrypt_chunk, parse_header, HEADER_LEN, TAG_LEN};
use crate::crypto::{derive_item_key, hkdf_derive, SecretKey};
use crate::storage::s3::{S3BlobStore, S3Settings};
use crate::storage::BlobStore;

#[derive(Debug, Clone)]
pub struct LocalRestoreArgs {
    pub master_key: PathBuf,
    pub snapshot_file: PathBuf,
    pub out_db: PathBuf,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct S3RestoreArgs {
    pub master_key: PathBuf,
    pub data_dir: PathBuf,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub path_style: bool,
    pub access_key: String,
    pub secret_key: String,
    pub snapshot: Option<String>,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub enum RestoreMode {
    Local(LocalRestoreArgs),
    S3(S3RestoreArgs),
}

pub fn parse_restore_args(args: &[String]) -> Result<RestoreMode> {
    let mut master_key: Option<PathBuf> = None;
    let mut snapshot_file: Option<PathBuf> = None;
    let mut out_db: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut s3_endpoint: Option<String> = None;
    let mut s3_region = "us-east-1".to_string();
    let mut s3_bucket: Option<String> = None;
    let mut s3_prefix = String::new();
    let mut s3_path_style = false;
    let mut s3_access_key = std::env::var("S3_ACCESS_KEY").ok();
    let mut s3_secret_key = std::env::var("S3_SECRET_KEY").ok();
    let mut snapshot_key: Option<String> = None;
    let mut force = false;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag {
            "--master-key" => master_key = Some(PathBuf::from(next(&mut i)?)),
            "--snapshot-file" => snapshot_file = Some(PathBuf::from(next(&mut i)?)),
            "--out-db" => out_db = Some(PathBuf::from(next(&mut i)?)),
            "--data-dir" => data_dir = Some(PathBuf::from(next(&mut i)?)),
            "--s3-endpoint" => s3_endpoint = Some(next(&mut i)?),
            "--s3-region" => s3_region = next(&mut i)?,
            "--s3-bucket" => s3_bucket = Some(next(&mut i)?),
            "--s3-prefix" => s3_prefix = next(&mut i)?,
            "--s3-path-style" => s3_path_style = true,
            "--s3-access-key" => s3_access_key = Some(next(&mut i)?),
            "--s3-secret-key" => s3_secret_key = Some(next(&mut i)?),
            "--snapshot" => snapshot_key = Some(next(&mut i)?),
            "--force" => force = true,
            "-h" | "--help" => {
                bail!(
                    "Usage:\n  \
                     lascito restore --master-key <path> --snapshot-file <file.lsct> --out-db <vault.db> [--force]\n  \
                     lascito restore --master-key <path> --data-dir <path> --s3-endpoint <url> --s3-region <reg> --s3-bucket <bkt> [--s3-prefix <pfx>] [--s3-path-style] [--s3-access-key <ak>] [--s3-secret-key <sk>] [--snapshot <key>] [--force]\n\
                     (Env fallback: S3_ACCESS_KEY, S3_SECRET_KEY)"
                );
            }
            other => bail!("unknown restore option: {other}"),
        }
        i += 1;
    }

    let master_key =
        master_key.ok_or_else(|| anyhow::anyhow!("--master-key <path> is required"))?;

    if let Some(sf) = snapshot_file {
        let out_db = out_db.ok_or_else(|| anyhow::anyhow!("--out-db <path> is required"))?;
        return Ok(RestoreMode::Local(LocalRestoreArgs {
            master_key,
            snapshot_file: sf,
            out_db,
            force,
        }));
    }

    let data_dir = data_dir.ok_or_else(|| anyhow::anyhow!("--data-dir <path> is required"))?;
    let endpoint = s3_endpoint.ok_or_else(|| anyhow::anyhow!("--s3-endpoint <url> is required"))?;
    let bucket = s3_bucket.ok_or_else(|| anyhow::anyhow!("--s3-bucket <bkt> is required"))?;
    let access_key = s3_access_key
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--s3-access-key or env S3_ACCESS_KEY is required"))?;
    let secret_key = s3_secret_key
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("--s3-secret-key or env S3_SECRET_KEY is required"))?;

    Ok(RestoreMode::S3(S3RestoreArgs {
        master_key,
        data_dir,
        endpoint,
        region: s3_region,
        bucket,
        prefix: s3_prefix,
        path_style: s3_path_style,
        access_key,
        secret_key,
        snapshot: snapshot_key,
        force,
    }))
}

pub fn derive_snapshot_key(master_key: &SecretKey) -> Result<SecretKey> {
    hkdf_derive(
        master_key.as_bytes(),
        b"lascito-db-snapshot-salt-v1",
        b"lascito:v1:db-snapshot",
    )
}

/// Stream-decrypts an `LSCT` v1 snapshot file (`recipient_id="vault"`, `item_id="snapshot"`)
/// into `out_db`, validates `PRAGMA integrity_check == "ok"`, and atomically moves it into place.
pub async fn decrypt_and_verify_snapshot(
    master_key: &SecretKey,
    snapshot_path: &Path,
    out_db: &Path,
    force: bool,
) -> Result<()> {
    if out_db.exists() && !force {
        bail!(
            "destination database {:?} already exists; pass --force to overwrite",
            out_db
        );
    }

    if let Some(parent) = out_db.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent).await?;
        }
    }

    let tmp_db = out_db.with_file_name(format!(".restore-{}.db.tmp", Uuid::new_v4()));
    let snap_key = derive_snapshot_key(master_key)?;

    let dec_res: Result<()> = async {
        let mut src = File::open(snapshot_path)
            .await
            .with_context(|| format!("failed to open snapshot {:?}", snapshot_path))?;
        let mut hdr_buf = [0u8; HEADER_LEN];
        src.read_exact(&mut hdr_buf)
            .await
            .context("snapshot too short for LSCT header")?;
        let header = parse_header(&hdr_buf)?;
        let meta = src.metadata().await?;
        if meta.len() != header.expected_encrypted_size() {
            bail!(
                "snapshot LSCT size mismatch: expected {}, got {}",
                header.expected_encrypted_size(),
                meta.len()
            );
        }

        let item_key = derive_item_key(&snap_key, &header.nonce_prefix, "vault", "snapshot")?;
        let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());

        let mut dst = File::create(&tmp_db).await?;
        let chunk_count = header.chunk_count();
        for idx in 0..chunk_count {
            let ct_len = header.chunk_plaintext_len(idx) + TAG_LEN;
            let mut ct = vec![0u8; ct_len];
            src.read_exact(&mut ct).await?;
            let is_final = idx + 1 == chunk_count;
            let pt = decrypt_chunk(
                &cipher,
                &header.nonce_prefix,
                "vault",
                "snapshot",
                idx,
                is_final,
                &ct,
            )?;
            dst.write_all(&pt).await?;
        }
        dst.flush().await?;
        dst.sync_all().await?;
        Ok(())
    }
    .await;

    if let Err(e) = dec_res {
        let _ = tokio::fs::remove_file(&tmp_db).await;
        return Err(e);
    }

    // Verify SQLite integrity before replacing target
    let check_res: Result<()> = async {
        let opts =
            SqliteConnectOptions::from_str(&format!("sqlite://{}", tmp_db.to_string_lossy()))?
                .read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let status: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&pool)
            .await?;
        pool.close().await;
        if !status.trim().eq_ignore_ascii_case("ok") {
            bail!("SQLite PRAGMA integrity_check failed: {status}");
        }
        Ok(())
    }
    .await;

    if let Err(e) = check_res {
        let _ = tokio::fs::remove_file(&tmp_db).await;
        return Err(e);
    }

    // Remove stale WAL/SHM files when overwriting with --force
    if force {
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", out_db.to_string_lossy()));
            let _ = tokio::fs::remove_file(&sidecar).await;
        }
    }

    tokio::fs::rename(&tmp_db, out_db).await?;
    Ok(())
}

pub async fn restore_from_local_snapshot(args: &LocalRestoreArgs) -> Result<()> {
    let master_key = load_or_create_master_key_readonly(&args.master_key)?;
    decrypt_and_verify_snapshot(&master_key, &args.snapshot_file, &args.out_db, args.force).await
}

pub async fn restore_from_s3(args: &S3RestoreArgs) -> Result<usize> {
    let master_key = load_or_create_master_key_readonly(&args.master_key)?;
    let out_db = args.data_dir.join("vault.db");
    if out_db.exists() && !args.force {
        bail!(
            "destination database {:?} already exists; pass --force to overwrite",
            out_db
        );
    }

    let settings = S3Settings {
        enabled: true,
        endpoint: args.endpoint.clone(),
        region: args.region.clone(),
        bucket: args.bucket.clone(),
        prefix: args.prefix.trim_matches('/').to_string(),
        force_path_style: args.path_style,
        access_key: Some(args.access_key.clone()),
        secret_key: Some(args.secret_key.clone()),
        sync_blobs: true,
        sync_db_snapshots: true,
        last_sync_at: None,
        last_error: None,
    };
    let s3 = S3BlobStore::from_settings(&settings)?;

    let snap_key = if let Some(ref explicit) = args.snapshot {
        explicit.clone()
    } else {
        let snap_prefix = if settings.prefix.is_empty() {
            "snapshots/vault-".to_string()
        } else {
            format!("{}/snapshots/vault-", settings.prefix)
        };
        let mut keys: Vec<String> = s3
            .list_keys(&snap_prefix)
            .await?
            .into_iter()
            .filter(|k| k.ends_with(".lsct"))
            .collect();
        keys.sort();
        keys.pop()
            .ok_or_else(|| anyhow::anyhow!("no snapshots found under prefix '{snap_prefix}'"))?
    };

    let tmp_dir = args.data_dir.join(".tmp-restore");
    tokio::fs::create_dir_all(&tmp_dir).await?;
    let tmp_snap = tmp_dir.join(format!("snap-{}.lsct", Uuid::new_v4()));

    let res: Result<usize> = async {
        s3.get_object_to_file(&snap_key, &tmp_snap).await?;
        decrypt_and_verify_snapshot(&master_key, &tmp_snap, &out_db, args.force).await?;

        // Open restored DB to download & SHA-256 verify every referenced blob
        let blobs_dir = args.data_dir.join("blobs");
        tokio::fs::create_dir_all(&blobs_dir).await?;

        let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", out_db.to_string_lossy()))?
            .read_only(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        let rows = sqlx::query("SELECT storage_key, sha256_cipher FROM blobs")
            .fetch_all(&pool)
            .await?;
        pool.close().await;

        let mut restored_blobs = 0usize;
        for row in rows {
            let sk: String = row.get("storage_key");
            let expected_sha: String = row.get("sha256_cipher");
            let remote_key = settings.blob_object_key(&sk);
            let local_dest = blobs_dir.join(&sk);
            let (_size, actual_sha) = s3.get_object_to_file(&remote_key, &local_dest).await?;
            if !expected_sha.is_empty() && !actual_sha.eq_ignore_ascii_case(&expected_sha) {
                let _ = tokio::fs::remove_file(&local_dest).await;
                bail!(
                    "blob integrity mismatch for '{sk}': expected sha256 {expected_sha}, got {actual_sha}"
                );
            }
            restored_blobs += 1;
        }
        Ok(restored_blobs)
    }
    .await;

    let _ = tokio::fs::remove_file(&tmp_snap).await;
    let _ = tokio::fs::remove_dir(&tmp_dir).await;
    res
}

fn load_or_create_master_key_readonly(path: &Path) -> Result<SecretKey> {
    if !path.exists() {
        bail!(
            "master key file {:?} does not exist (restore refuses to generate a new key)",
            path
        );
    }
    load_or_create_master_key(path)
}
