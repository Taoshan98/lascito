use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{
    client_ip, now_utc, require_not_locked, require_session, require_session_csrf, AppState,
};
use crate::crypto::{random_token_b64url, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::state_machine::{
    append_audit, record_active_checkin, record_passive_heartbeat, HeartbeatOutcome,
};

pub async fn list(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let rows = sqlx::query(
        "SELECT id, name, kind, enabled, last_seen_at, last_seen_ip, created_at, revoked_at
         FROM heartbeat_clients ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    let clients: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "kind": r.get::<String, _>("kind"),
                "enabled": r.get::<i64, _>("enabled") != 0,
                "last_seen_at": r.get::<Option<i64>, _>("last_seen_at"),
                "last_seen_ip": r.get::<Option<String>, _>("last_seen_ip"),
                "created_at": r.get::<i64, _>("created_at"),
                "revoked_at": r.get::<Option<i64>, _>("revoked_at"),
            })
        })
        .collect();

    let events_rows = sqlx::query(
        "SELECT id, client_id, source, kind, ip_addr, applied_action, created_at
         FROM heartbeat_events ORDER BY id DESC LIMIT 30",
    )
    .fetch_all(&state.pool)
    .await?;
    let events: Vec<Value> = events_rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "client_id": r.get::<Option<String>, _>("client_id"),
                "source": r.get::<String, _>("source"),
                "kind": r.get::<String, _>("kind"),
                "ip_addr": r.get::<Option<String>, _>("ip_addr"),
                "applied_action": r.get::<String, _>("applied_action"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "clients": clients, "events": events })))
}

#[derive(Deserialize)]
pub struct CreateClientReq {
    pub name: String,
    pub kind: String,
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<CreateClientReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let name = req.name.trim();
    if name.is_empty() || !matches!(req.kind.as_str(), "active_human" | "passive_automation") {
        return Err(AppError::bad_request(
            "name and kind (active_human | passive_automation) are required",
        ));
    }

    let id = Uuid::new_v4().to_string();
    let raw_token = format!("lsc_{}", random_token_b64url());
    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = now_utc();

    sqlx::query(
        "INSERT INTO heartbeat_clients (id, name, kind, token_hash, enabled, created_at)
         VALUES (?, ?, ?, ?, 1, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(&req.kind)
    .bind(token_hash)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "heartbeat",
        "client_created",
        "owner",
        Some(json!({ "client_id": id, "kind": req.kind })),
        now,
    )
    .await?;

    // Raw token returned ONCE; only SHA-256 hash is stored in SQLite.
    Ok(Json(json!({
        "id": id,
        "name": name,
        "kind": req.kind,
        "token": raw_token,
        "enabled": true,
    })))
}

#[derive(Deserialize)]
pub struct UpdateClientReq {
    pub name: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateClientReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    if let Some(name) = req.name {
        sqlx::query("UPDATE heartbeat_clients SET name = ? WHERE id = ?")
            .bind(name.trim())
            .bind(&id)
            .execute(&state.pool)
            .await?;
    }
    if let Some(enabled) = req.enabled {
        let revoked_at = if enabled { None } else { Some(now) };
        sqlx::query("UPDATE heartbeat_clients SET enabled = ?, revoked_at = ? WHERE id = ?")
            .bind(if enabled { 1 } else { 0 })
            .bind(revoked_at)
            .bind(&id)
            .execute(&state.pool)
            .await?;
        append_audit(
            &state.pool,
            "heartbeat",
            if enabled {
                "client_enabled"
            } else {
                "client_revoked"
            },
            "owner",
            Some(json!({ "client_id": id })),
            now,
        )
        .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    sqlx::query("DELETE FROM heartbeat_clients WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    append_audit(
        &state.pool,
        "heartbeat",
        "client_deleted",
        "owner",
        Some(json!({ "client_id": id })),
        now_utc(),
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

/// Public Bearer-authenticated heartbeat ingestion endpoint (`POST /api/v1/heartbeat`).
pub async fn ingest_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state.rate_limiter.allow(&format!("hb:{}", ip), 60, 60, now) {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| AppError::unauthorized("missing Bearer token"))?;

    let token_hash = sha256_hex(bearer.as_bytes());
    let row =
        sqlx::query("SELECT id, name, kind, enabled FROM heartbeat_clients WHERE token_hash = ?")
            .bind(token_hash)
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::unauthorized("invalid heartbeat token"))?;

    let enabled: i64 = row.get("enabled");
    if enabled == 0 {
        return Err(AppError::forbidden("heartbeat client is revoked"));
    }

    let client_id: String = row.get("id");
    let name: String = row.get("name");
    let kind: String = row.get("kind");

    sqlx::query("UPDATE heartbeat_clients SET last_seen_at = ?, last_seen_ip = ? WHERE id = ?")
        .bind(now)
        .bind(&ip)
        .bind(&client_id)
        .execute(&state.pool)
        .await?;

    let outcome = if kind == "active_human" {
        record_active_checkin(&state.pool, now, &format!("hb:{}", name)).await?
    } else {
        record_passive_heartbeat(&state.pool, now, &format!("hb:{}", name)).await?
    };

    let action_label = match &outcome {
        HeartbeatOutcome::ResetToArmed => "reset_to_armed",
        HeartbeatOutcome::PassiveExtended { .. } => "passive_extended",
        HeartbeatOutcome::PassiveCapReached { .. } => "passive_cap_reached",
        HeartbeatOutcome::Ignored { reason } => reason,
    };

    sqlx::query(
        "INSERT INTO heartbeat_events (client_id, source, kind, ip_addr, applied_action, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&client_id)
    .bind(&name)
    .bind(&kind)
    .bind(&ip)
    .bind(action_label)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "ok": true,
        "client": name,
        "kind": kind,
        "action": action_label,
    })))
}
