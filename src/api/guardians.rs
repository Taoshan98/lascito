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
use crate::crypto::sha256_hex;
use crate::error::{AppError, AppResult};
use crate::i18n::SupportedLocale;
use crate::notify::templates::{guardian_confirm_telegram_message, render_guardian_confirm_email};
use crate::notify::{enqueue_email, send_telegram_to_chat, DeliveryTarget};
use crate::state_machine::{
    append_audit, guardian_pause, load_config, load_state, mint_delivery_token,
    SwitchLifecycleState, SECS_PER_DAY,
};

pub async fn list(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let rows = sqlx::query(
        "SELECT id, name, email, telegram_chat_id, locale, enabled,
                last_ping_sent_at, last_confirmed_at, created_at, updated_at
         FROM guardians ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    let guardians: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "email": r.get::<String, _>("email"),
                "telegram_chat_id": r.get::<Option<String>, _>("telegram_chat_id"),
                "locale": r.get::<String, _>("locale"),
                "enabled": r.get::<i64, _>("enabled") != 0,
                "last_ping_sent_at": r.get::<Option<i64>, _>("last_ping_sent_at"),
                "last_confirmed_at": r.get::<Option<i64>, _>("last_confirmed_at"),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "guardians": guardians })))
}

#[derive(Deserialize)]
pub struct GuardianReq {
    pub name: String,
    pub email: String,
    pub telegram_chat_id: Option<String>,
    pub locale: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<GuardianReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let name = req.name.trim();
    let email = req.email.trim();
    if name.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("valid name and email required"));
    }
    let locale = req
        .locale
        .as_deref()
        .and_then(SupportedLocale::parse)
        .unwrap_or(SupportedLocale::It)
        .as_str();
    let id = Uuid::new_v4().to_string();
    let now = now_utc();

    sqlx::query(
        "INSERT INTO guardians (id, name, email, telegram_chat_id, locale, enabled, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(email)
    .bind(req.telegram_chat_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(locale)
    .bind(if req.enabled.unwrap_or(true) { 1 } else { 0 })
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "guardian",
        "created",
        "owner",
        Some(json!({ "id": id })),
        now,
    )
    .await?;
    Ok(Json(json!({ "id": id, "ok": true })))
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<GuardianReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let locale = match req.locale.as_deref() {
        Some(raw) => SupportedLocale::parse(raw)
            .ok_or_else(|| AppError::bad_request(format!("unsupported locale: {}", raw)))?
            .as_str(),
        None => "it",
    };
    let now = now_utc();
    sqlx::query(
        "UPDATE guardians SET name = ?, email = ?, telegram_chat_id = ?, locale = ?, enabled = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(req.name.trim())
    .bind(req.email.trim())
    .bind(req.telegram_chat_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
    .bind(locale)
    .bind(if req.enabled.unwrap_or(true) { 1 } else { 0 })
    .bind(now)
    .bind(&id)
    .execute(&state.pool)
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;
    sqlx::query("DELETE FROM guardians WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    append_audit(
        &state.pool,
        "guardian",
        "deleted",
        "owner",
        Some(json!({ "id": id })),
        now_utc(),
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

/// Sends a periodic reachability confirmation ping (email + optional Telegram) to one guardian.
pub async fn send_guardian_confirm_ping(
    pool: &sqlx::SqlitePool,
    master_key: &crate::crypto::SecretKey,
    public_url: &str,
    guardian_id: &str,
    now: i64,
) -> anyhow::Result<String> {
    let g_row =
        sqlx::query("SELECT name, email, telegram_chat_id, locale FROM guardians WHERE id = ?")
            .bind(guardian_id)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| anyhow::anyhow!("guardian not found"))?;
    let owner_name: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_optional(pool)
        .await?
        .unwrap_or_else(|| "Owner".to_string());

    let g_name: String = g_row.get("name");
    let g_email: String = g_row.get("email");
    let g_tg: Option<String> = g_row.get("telegram_chat_id");
    let g_locale: String = g_row.get("locale");

    let token = mint_delivery_token(
        pool,
        "guardian_confirm",
        None,
        Some(guardian_id),
        None,
        now,
        Some(now + 30 * SECS_PER_DAY),
    )
    .await?;
    let link = format!("{}/g/{token}", public_url.trim_end_matches('/'));
    let email_tpl = render_guardian_confirm_email(&g_locale, &g_name, &owner_name, &link);

    enqueue_email(
        pool,
        &format!("guardian-confirm-{guardian_id}-{now}"),
        DeliveryTarget::Live(g_email),
        &email_tpl.subject,
        &email_tpl.text,
        Some(&email_tpl.html),
        now,
    )
    .await?;

    if let Some(chat_id) = g_tg.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let tg_msg = guardian_confirm_telegram_message(&g_locale, &g_name, &owner_name, &link);
        let _ = send_telegram_to_chat(pool, master_key, chat_id, &tg_msg, false, None).await;
    }

    sqlx::query(
        "UPDATE guardians SET last_ping_sent_at = ?, unconfirmed_alerted_at = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(guardian_id)
    .execute(pool)
    .await?;

    append_audit(
        pool,
        "guardian",
        "confirm_ping_sent",
        "owner",
        Some(json!({ "id": guardian_id })),
        now,
    )
    .await?;
    Ok(token)
}

pub async fn ping_manual(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    send_guardian_confirm_ping(
        &state.pool,
        &state.master_key,
        &state.config.public_url,
        &id,
        now,
    )
    .await
    .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn inspect_token(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let hash = sha256_hex(token.as_bytes());
    let now = now_utc();
    let row = sqlx::query(
        "SELECT id, purpose, guardian_id, simulation_run_id, expires_at, used_at, revoked_at
         FROM delivery_tokens
         WHERE token_hash = ? AND purpose IN ('guardian_live', 'guardian_simulation', 'guardian_confirm')",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid guardian link"))?;

    let purpose: String = row.get("purpose");
    let expires: Option<i64> = row.get("expires_at");
    let used: Option<i64> = row.get("used_at");
    let revoked: Option<i64> = row.get("revoked_at");
    if revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::bad_request("guardian link expired"));
    }

    let owner_name: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| "Owner".to_string());
    let cfg = load_config(&state.pool).await?;

    if purpose == "guardian_confirm" {
        let gid: String = row.get("guardian_id");
        let g_row = sqlx::query("SELECT name, locale FROM guardians WHERE id = ?")
            .bind(&gid)
            .fetch_one(&state.pool)
            .await?;
        return Ok(Json(json!({
            "mode": "confirm",
            "simulation": false,
            "owner_name": owner_name,
            "guardian_name": g_row.get::<String, _>("name"),
            "locale": g_row.get::<String, _>("locale"),
            "already_confirmed": used.is_some(),
            "can_pause": false,
            "pauses_remaining": 0,
            "default_pause_days": cfg.guardian_pause_days,
        })));
    }

    if purpose == "guardian_simulation" {
        let run_id: Option<String> = row.get("simulation_run_id");
        let sim_row = if let Some(rid) = run_id {
            sqlx::query("SELECT state, guardian_pause_count FROM simulation_runs WHERE id = ?")
                .bind(rid)
                .fetch_optional(&state.pool)
                .await?
        } else {
            None
        };
        let (st, pc) = sim_row
            .map(|r| {
                (
                    r.get::<String, _>("state"),
                    r.get::<i64, _>("guardian_pause_count"),
                )
            })
            .unwrap_or_else(|| ("GUARDIAN_PINGED".to_string(), 0));
        let owner_locale: String =
            sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
                .fetch_optional(&state.pool)
                .await?
                .unwrap_or_else(|| "en".to_string());
        return Ok(Json(json!({
            "mode": "pause",
            "simulation": true,
            "owner_name": owner_name,
            "guardian_name": "Simulated Guardian",
            "locale": owner_locale,
            "switch_state": st,
            "can_pause": st == "GUARDIAN_PINGED" && pc < cfg.guardian_max_pauses,
            "pauses_remaining": (cfg.guardian_max_pauses - pc).max(0),
            "default_pause_days": cfg.guardian_pause_days,
        })));
    }

    let gid: String = row.get("guardian_id");
    let g_row = sqlx::query("SELECT name, locale FROM guardians WHERE id = ?")
        .bind(&gid)
        .fetch_one(&state.pool)
        .await?;
    let snap = load_state(&state.pool).await?;
    Ok(Json(json!({
        "mode": "pause",
        "simulation": false,
        "owner_name": owner_name,
        "guardian_name": g_row.get::<String, _>("name"),
        "locale": g_row.get::<String, _>("locale"),
        "switch_state": snap.state.as_str(),
        "can_pause": snap.state == SwitchLifecycleState::GuardianPinged
            && snap.guardian_pause_count < cfg.guardian_max_pauses,
        "pauses_remaining": (cfg.guardian_max_pauses - snap.guardian_pause_count).max(0),
        "default_pause_days": cfg.guardian_pause_days,
    })))
}

pub async fn confirm_by_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("guardian_confirm:{ip}"), 20, 300, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let hash = sha256_hex(token.as_bytes());
    let row = sqlx::query(
        "SELECT id, guardian_id, expires_at, used_at, revoked_at
         FROM delivery_tokens
         WHERE token_hash = ? AND purpose = 'guardian_confirm'",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid guardian link"))?;

    let expires: Option<i64> = row.get("expires_at");
    let revoked: Option<i64> = row.get("revoked_at");
    if revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::bad_request("guardian link expired"));
    }
    let tid: String = row.get("id");
    let gid: String = row.get("guardian_id");

    sqlx::query("UPDATE delivery_tokens SET used_at = COALESCE(used_at, ?) WHERE id = ?")
        .bind(now)
        .bind(&tid)
        .execute(&state.pool)
        .await?;
    sqlx::query(
        "UPDATE guardians SET last_confirmed_at = ?, unconfirmed_alerted_at = NULL, updated_at = ? WHERE id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(&gid)
    .execute(&state.pool)
    .await?;
    append_audit(
        &state.pool,
        "guardian",
        "contact_confirmed",
        &gid,
        None,
        now,
    )
    .await?;

    Ok(Json(json!({ "ok": true, "confirmed_at": now })))
}

#[derive(Deserialize)]
pub struct PauseReq {
    pub days: Option<i64>,
}

pub async fn pause_by_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Json(req): Json<PauseReq>,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("guardian:{}", ip), 15, 300, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let hash = sha256_hex(token.as_bytes());
    let row = sqlx::query(
        "SELECT purpose, guardian_id, simulation_run_id, expires_at, revoked_at
         FROM delivery_tokens
         WHERE token_hash = ? AND purpose IN ('guardian_live', 'guardian_simulation')",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid guardian link"))?;

    let purpose: String = row.get("purpose");
    let expires: Option<i64> = row.get("expires_at");
    let revoked: Option<i64> = row.get("revoked_at");
    if revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::bad_request("guardian link expired"));
    }

    let days = match req.days {
        Some(15) => 15,
        Some(30) => 30,
        _ => 30,
    };

    if purpose == "guardian_simulation" {
        if let Some(run_id) = row.get::<Option<String>, _>("simulation_run_id") {
            sqlx::query(
                "UPDATE simulation_runs SET state = 'PAUSED_BY_GUARDIAN', guardian_pause_count = guardian_pause_count + 1, updated_at = ? WHERE id = ?",
            )
            .bind(now)
            .bind(run_id)
            .execute(&state.pool)
            .await?;
        }
        return Ok(Json(json!({
            "ok": true,
            "simulation": true,
            "state": "PAUSED_BY_GUARDIAN",
            "days": days,
        })));
    }

    let gid: String = row.get("guardian_id");
    let snap = guardian_pause(&state.pool, &gid, Some(days), now)
        .await
        .map_err(|e| AppError::conflict(e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "simulation": false,
        "state": snap.state.as_str(),
        "next_transition_at": snap.next_transition_at,
        "days": days,
    })))
}
