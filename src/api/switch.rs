use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{
    client_ip, now_utc, require_not_locked, require_session, require_session_csrf, AppState,
};
use crate::crypto::sha256_hex;
use crate::error::{AppError, AppResult};
use crate::state_machine::{
    append_audit, arm_switch, cancel_snooze, disarm_switch, load_config, load_state,
    record_active_checkin, snooze_switch,
};

pub async fn get_switch(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let cfg = load_config(&state.pool).await?;
    let snap = load_state(&state.pool).await?;

    let recipient_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recipients")
        .fetch_one(&state.pool)
        .await?;
    let guardian_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM guardians WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await?;
    let hb_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM heartbeat_clients WHERE enabled = 1")
            .fetch_one(&state.pool)
            .await?;
    let smtp_enabled: i64 = sqlx::query_scalar("SELECT enabled FROM smtp_config WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    let tg_enabled: i64 = sqlx::query_scalar("SELECT enabled FROM telegram_config WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    let pending_shared_updates: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM shared_group_assignments a
         JOIN shared_groups g ON g.id = a.shared_group_id
         JOIN recipients r ON r.id = a.recipient_id
         WHERE r.status NOT IN ('delivered', 'disabled')
           AND (a.synced_revision < g.current_revision OR a.item_id IS NULL)",
    )
    .fetch_one(&state.pool)
    .await?;
    let last_health = sqlx::query(
        "SELECT ok, latency_ms, error_message, checked_at FROM smtp_health_log ORDER BY id DESC LIMIT 1",
    )
    .fetch_optional(&state.pool)
    .await?
    .map(|r| {
        json!({
            "ok": r.get::<i64, _>("ok") != 0,
            "latency_ms": r.get::<Option<i64>, _>("latency_ms"),
            "error_message": r.get::<Option<String>, _>("error_message"),
            "checked_at": r.get::<i64, _>("checked_at"),
        })
    });

    Ok(Json(json!({
        "config": cfg,
        "state": snap,
        "summary": {
            "recipients": recipient_count,
            "guardians_enabled": guardian_count,
            "heartbeat_clients_enabled": hb_count,
            "smtp_enabled": smtp_enabled != 0,
            "telegram_enabled": tg_enabled != 0,
            "pending_shared_updates": pending_shared_updates,
            "smtp_last_health": last_health,
        },
        "server_time_utc": now_utc(),
    })))
}

#[derive(Deserialize)]
pub struct UpdateSwitchConfigReq {
    pub check_in_interval_days: i64,
    pub reminder_count: i64,
    pub reminder_interval_days: i64,
    pub grace_days: i64,
    pub guardian_wait_days: i64,
    pub guardian_pause_days: i64,
    pub guardian_max_pauses: i64,
    pub max_passive_ext_days: i64,
    pub guardian_ping_enabled: Option<bool>,
    pub guardian_ping_interval_days: Option<i64>,
}

pub async fn update_config(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<UpdateSwitchConfigReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let existing = load_config(&state.pool).await?;
    let ping_enabled = req
        .guardian_ping_enabled
        .unwrap_or(existing.guardian_ping_enabled);
    let ping_interval = req
        .guardian_ping_interval_days
        .unwrap_or(existing.guardian_ping_interval_days);

    if req.check_in_interval_days < 1
        || req.reminder_count < 0
        || req.reminder_interval_days < 1
        || req.grace_days < 1
        || req.guardian_wait_days < 1
        || !matches!(req.guardian_pause_days, 15 | 30)
        || req.guardian_max_pauses < 1
        || req.max_passive_ext_days < 0
        || !(30..=730).contains(&ping_interval)
    {
        return Err(AppError::bad_request("invalid switch timing configuration"));
    }

    let now = now_utc();
    sqlx::query(
        "UPDATE switch_config
         SET check_in_interval_days = ?, reminder_count = ?, reminder_interval_days = ?,
             grace_days = ?, guardian_wait_days = ?, guardian_pause_days = ?,
             guardian_max_pauses = ?, max_passive_ext_days = ?,
             guardian_ping_enabled = ?, guardian_ping_interval_days = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(req.check_in_interval_days)
    .bind(req.reminder_count)
    .bind(req.reminder_interval_days)
    .bind(req.grace_days)
    .bind(req.guardian_wait_days)
    .bind(req.guardian_pause_days)
    .bind(req.guardian_max_pauses)
    .bind(req.max_passive_ext_days)
    .bind(if ping_enabled { 1 } else { 0 })
    .bind(ping_interval)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(&state.pool, "switch", "config_updated", "owner", None, now).await?;
    Ok(Json(
        json!({ "ok": true, "config": load_config(&state.pool).await? }),
    ))
}

pub async fn arm(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let snap = arm_switch(&state.pool, now_utc(), "owner")
        .await
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true, "state": snap })))
}

pub async fn disarm(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let snap = disarm_switch(&state.pool, now_utc(), "owner")
        .await
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true, "state": snap })))
}

#[derive(Deserialize)]
pub struct SnoozeReq {
    pub days: i64,
    pub reason: Option<String>,
}

pub async fn snooze(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<SnoozeReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let snap = snooze_switch(
        &state.pool,
        now_utc(),
        req.days,
        req.reason.as_deref(),
        "owner",
    )
    .await
    .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true, "state": snap })))
}

pub async fn snooze_cancel(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let snap = cancel_snooze(&state.pool, now_utc(), "owner")
        .await
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true, "state": snap })))
}

pub async fn admin_checkin(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    let now = now_utc();
    let outcome = record_active_checkin(&state.pool, now, "admin_ui").await?;
    let snap = load_state(&state.pool).await?;
    Ok(Json(json!({
        "ok": true,
        "outcome": format!("{:?}", outcome),
        "state": snap,
    })))
}

/// Safe read-only GET inspection for email check-in link (never mutates state!).
pub async fn inspect_checkin_token(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let hash = sha256_hex(token.as_bytes());
    let now = now_utc();
    let row = sqlx::query(
        "SELECT id, expires_at, used_at, revoked_at FROM delivery_tokens
         WHERE token_hash = ? AND purpose = 'quick_checkin'",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid check-in link"))?;

    let expires: Option<i64> = row.get("expires_at");
    let used: Option<i64> = row.get("used_at");
    let revoked: Option<i64> = row.get("revoked_at");
    let valid = used.is_none() && revoked.is_none() && expires.map(|e| e > now).unwrap_or(true);
    let snap = load_state(&state.pool).await?;
    let owner_locale: String = sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| "en".to_string());
    Ok(Json(json!({
        "valid": valid,
        "switch_state": snap.state.as_str(),
        "locale": owner_locale,
    })))
}

/// Explicit POST confirmation for email check-in link.
pub async fn confirm_checkin_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("checkin:{}", ip), 15, 300, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let hash = sha256_hex(token.as_bytes());
    let row = sqlx::query(
        "SELECT id, expires_at, used_at, revoked_at FROM delivery_tokens
         WHERE token_hash = ? AND purpose = 'quick_checkin'",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid check-in link"))?;

    let id: String = row.get("id");
    let expires: Option<i64> = row.get("expires_at");
    let used: Option<i64> = row.get("used_at");
    let revoked: Option<i64> = row.get("revoked_at");
    if used.is_some() || revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::bad_request(
            "check-in link expired or already used",
        ));
    }

    require_not_locked(&state).await?;
    sqlx::query("UPDATE delivery_tokens SET used_at = ? WHERE id = ?")
        .bind(now)
        .bind(id)
        .execute(&state.pool)
        .await?;

    let outcome = record_active_checkin(&state.pool, now, "email_link").await?;
    Ok(Json(json!({
        "ok": true,
        "outcome": format!("{:?}", outcome),
    })))
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
}

pub async fn get_audit(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(q): Query<AuditQuery>,
) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT id, category, action, actor, details_json, created_at
         FROM audit_log ORDER BY id DESC LIMIT ?",
    )
    .bind(limit)
    .fetch_all(&state.pool)
    .await?;

    let entries: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let details_str: Option<String> = r.get("details_json");
            let details: Option<Value> = details_str.and_then(|s| serde_json::from_str(&s).ok());
            json!({
                "id": r.get::<i64, _>("id"),
                "category": r.get::<String, _>("category"),
                "action": r.get::<String, _>("action"),
                "actor": r.get::<String, _>("actor"),
                "details": details,
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "entries": entries })))
}
