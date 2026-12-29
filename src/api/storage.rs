use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{now_utc, require_session, require_session_csrf, AppState};
use crate::error::{AppError, AppResult};
use crate::state_machine::append_audit;
use crate::storage::s3::{
    load_s3_config, reconcile_s3, save_s3_config, S3BlobStore, S3Settings, S3Update,
};
use crate::storage::BlobStore;

pub async fn get_s3(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let cfg = load_s3_config(&state.pool, &state.master_key).await?;
    Ok(Json(json!({
        "enabled": cfg.enabled,
        "endpoint": cfg.endpoint,
        "region": cfg.region,
        "bucket": cfg.bucket,
        "prefix": cfg.prefix,
        "force_path_style": cfg.force_path_style,
        "has_access_key": cfg.access_key.is_some(),
        "has_secret_key": cfg.secret_key.is_some(),
        "sync_blobs": cfg.sync_blobs,
        "sync_db_snapshots": cfg.sync_db_snapshots,
        "last_sync_at": cfg.last_sync_at,
        "last_error": cfg.last_error,
    })))
}

#[derive(Deserialize)]
pub struct PutS3Req {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    /// `None` preserves existing secret; `Some("")` clears it; `Some(v)` replaces it.
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    #[serde(default = "default_true")]
    pub sync_blobs: bool,
    #[serde(default)]
    pub sync_db_snapshots: bool,
}

fn default_true() -> bool {
    true
}

pub async fn put_s3(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<PutS3Req>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    save_s3_config(
        &state.pool,
        &state.master_key,
        S3Update {
            enabled: req.enabled,
            endpoint: &req.endpoint,
            region: &req.region,
            bucket: &req.bucket,
            prefix: &req.prefix,
            force_path_style: req.force_path_style,
            access_key: req.access_key.as_deref(),
            secret_key: req.secret_key.as_deref(),
            sync_blobs: req.sync_blobs,
            sync_db_snapshots: req.sync_db_snapshots,
        },
        now,
    )
    .await?;
    append_audit(&state.pool, "storage", "s3_updated", "owner", None, now).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Default, Deserialize)]
pub struct TestS3Override {
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub bucket: Option<String>,
    pub prefix: Option<String>,
    pub force_path_style: Option<bool>,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
}

/// Tests S3 bucket connectivity + SigV4 credentials even when `enabled = false`
/// and supports testing unsaved form overrides (preserving stored secrets when empty).
pub async fn test_s3(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    if body.len() > 64 * 1024 {
        return Err(AppError::bad_request("JSON body too large"));
    }
    let ov: Option<TestS3Override> = if body.iter().all(|b| b.is_ascii_whitespace()) {
        None
    } else {
        Some(
            serde_json::from_slice(&body)
                .map_err(|e| AppError::bad_request(format!("invalid JSON body: {e}")))?,
        )
    };
    let stored = load_s3_config(&state.pool, &state.master_key).await?;
    let eff = S3Settings {
        enabled: true,
        endpoint: ov
            .as_ref()
            .and_then(|o| o.endpoint.clone())
            .unwrap_or(stored.endpoint),
        region: ov
            .as_ref()
            .and_then(|o| o.region.clone())
            .unwrap_or(stored.region),
        bucket: ov
            .as_ref()
            .and_then(|o| o.bucket.clone())
            .unwrap_or(stored.bucket),
        prefix: ov
            .as_ref()
            .and_then(|o| o.prefix.clone())
            .unwrap_or(stored.prefix),
        force_path_style: ov
            .as_ref()
            .and_then(|o| o.force_path_style)
            .unwrap_or(stored.force_path_style),
        access_key: ov
            .as_ref()
            .and_then(|o| o.access_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or(stored.access_key),
        secret_key: ov
            .as_ref()
            .and_then(|o| o.secret_key.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or(stored.secret_key),
        sync_blobs: stored.sync_blobs,
        sync_db_snapshots: stored.sync_db_snapshots,
        last_sync_at: stored.last_sync_at,
        last_error: stored.last_error,
    };

    let s3 = S3BlobStore::from_settings(&eff).map_err(|e| AppError::bad_request(e.to_string()))?;
    let prefix = eff.blobs_prefix();
    let keys = s3
        .list_keys(&prefix)
        .await
        .map_err(|e| AppError::bad_request(format!("S3 connection failed: {e}")))?;
    Ok(Json(json!({ "ok": true, "object_count": keys.len() })))
}

pub async fn sync_s3(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    let summary = reconcile_s3(
        &state.pool,
        &state.master_key,
        &state.store,
        &state.config.data_dir,
        now,
    )
    .await
    .map_err(|e| AppError::bad_request(format!("S3 sync failed: {e}")))?;
    append_audit(
        &state.pool,
        "storage",
        "s3_synced",
        "owner",
        Some(json!({
            "uploaded_blobs": summary.uploaded_blobs,
            "skipped_blobs": summary.skipped_blobs,
            "snapshot": summary.snapshot_key.is_some(),
        })),
        now,
    )
    .await?;
    Ok(Json(json!({
        "ok": true,
        "uploaded_blobs": summary.uploaded_blobs,
        "skipped_blobs": summary.skipped_blobs,
        "snapshot_key": summary.snapshot_key,
    })))
}
