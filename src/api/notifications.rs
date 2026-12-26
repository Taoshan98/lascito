use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{now_utc, require_session, require_session_csrf, AppState};
use crate::error::{AppError, AppResult};
use crate::notify::{
    check_smtp_health, load_smtp_config, load_telegram_config, save_smtp_config,
    save_telegram_config, send_email_now, send_telegram_message, DeliveryTarget, SmtpUpdate,
};
use crate::state_machine::append_audit;

pub async fn get_smtp(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let cfg = load_smtp_config(&state.pool, &state.master_key).await?;
    Ok(Json(json!({
        "enabled": cfg.enabled,
        "host": cfg.host,
        "port": cfg.port,
        "username": cfg.username,
        "has_password": cfg.password.is_some(),
        "from_email": cfg.from_email,
        "from_name": cfg.from_name,
        "tls_mode": cfg.tls_mode,
    })))
}

#[derive(Deserialize)]
pub struct PutSmtpReq {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    /// `None` preserves existing password; `Some("")` clears it; `Some(pw)` replaces it.
    pub password: Option<String>,
    pub from_email: String,
    pub from_name: String,
    pub tls_mode: String,
}

pub async fn put_smtp(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<PutSmtpReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    save_smtp_config(
        &state.pool,
        &state.master_key,
        SmtpUpdate {
            enabled: req.enabled,
            host: &req.host,
            port: req.port,
            username: &req.username,
            new_password: req.password.as_deref(),
            from_email: &req.from_email,
            from_name: &req.from_name,
            tls_mode: &req.tls_mode,
        },
        now,
    )
    .await
    .map_err(|e| AppError::bad_request(e.to_string()))?;
    append_audit(
        &state.pool,
        "notifications",
        "smtp_updated",
        "owner",
        None,
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn test_smtp(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let cfg = load_smtp_config(&state.pool, &state.master_key).await?;
    if !cfg.enabled {
        return Err(AppError::bad_request("SMTP is disabled"));
    }
    let (sim_email, owner_locale): (String, String) = {
        let row = sqlx::query("SELECT simulation_email, locale FROM owner_account WHERE id = 1")
            .fetch_one(&state.pool)
            .await?;
        (row.get("simulation_email"), row.get("locale"))
    };
    let tpl = crate::notify::templates::render_smtp_test_email(&owner_locale);

    send_email_now(
        &cfg,
        &DeliveryTarget::SimulationOnly(sim_email.clone()),
        &tpl.subject,
        &tpl.text,
        Some(&tpl.html),
    )
    .await
    .map_err(|e| AppError::bad_request(format!("SMTP send failed: {}", e)))?;

    Ok(Json(json!({ "ok": true, "sent_to": sim_email })))
}

pub async fn run_smtp_health(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let (ok, latency_ms, error_message) =
        check_smtp_health(&state.pool, &state.master_key, now_utc()).await?;
    Ok(Json(json!({
        "ok": ok,
        "latency_ms": latency_ms,
        "error_message": error_message,
    })))
}

pub async fn get_smtp_health_log(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let rows = sqlx::query(
        "SELECT id, ok, latency_ms, error_message, checked_at
         FROM smtp_health_log ORDER BY id DESC LIMIT 30",
    )
    .fetch_all(&state.pool)
    .await?;

    let entries: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "ok": r.get::<i64, _>("ok") != 0,
                "latency_ms": r.get::<Option<i64>, _>("latency_ms"),
                "error_message": r.get::<Option<String>, _>("error_message"),
                "checked_at": r.get::<i64, _>("checked_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "entries": entries })))
}

pub async fn get_telegram(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let cfg = load_telegram_config(&state.pool, &state.master_key).await?;
    Ok(Json(json!({
        "enabled": cfg.enabled,
        "has_bot_token": cfg.bot_token.is_some(),
        "owner_chat_id": cfg.owner_chat_id,
    })))
}

#[derive(Deserialize)]
pub struct PutTelegramReq {
    pub enabled: bool,
    pub bot_token: Option<String>,
    pub owner_chat_id: String,
}

pub async fn put_telegram(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<PutTelegramReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    save_telegram_config(
        &state.pool,
        &state.master_key,
        req.enabled,
        req.bot_token.as_deref(),
        &req.owner_chat_id,
        now,
    )
    .await?;
    append_audit(
        &state.pool,
        "notifications",
        "telegram_updated",
        "owner",
        None,
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn test_telegram(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let sent = send_telegram_message(
        &state.pool,
        &state.master_key,
        "🔔 Lascito — test notification. Tap below to verify 1-tap check-in.",
        true,
    )
    .await
    .map_err(|e| AppError::bad_request(format!("Telegram send failed: {}", e)))?;
    if !sent {
        return Err(AppError::bad_request(
            "Telegram is disabled, missing token/chat_id, or rejected the request",
        ));
    }
    Ok(Json(json!({ "ok": true })))
}
