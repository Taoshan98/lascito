use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{now_utc, require_session, require_session_csrf, AppState};
use crate::error::{AppError, AppResult};
use crate::notify::channels::{
    create_channel, delete_channel, list_channels, load_channel_raw, record_channel_test_result,
    send_channel_notification, update_channel, ChannelKind, ChannelParams, ChannelSecretConfig,
    NotificationPayload, NotifyEventKind, ALL_EVENTS,
};
use crate::notify::templates::{
    checkin_button_label, render_smtp_test_email, telegram_test_message,
};
use crate::notify::{
    check_smtp_health_with_config, load_smtp_config, load_telegram_config, save_smtp_config,
    save_telegram_config, send_email_now, send_telegram_direct, DeliveryTarget, SmtpCredentials,
    SmtpUpdate,
};
use crate::state_machine::append_audit;

const MAX_OPTIONAL_JSON_BYTES: usize = 64 * 1024;

fn parse_optional_json<T: for<'de> Deserialize<'de>>(bytes: &Bytes) -> AppResult<Option<T>> {
    if bytes.len() > MAX_OPTIONAL_JSON_BYTES {
        return Err(AppError::bad_request("JSON body too large"));
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let val = serde_json::from_slice::<T>(bytes)
        .map_err(|e| AppError::bad_request(format!("invalid JSON body: {e}")))?;
    Ok(Some(val))
}

async fn owner_locale_and_sim(state: &AppState) -> AppResult<(String, String)> {
    let row = sqlx::query("SELECT simulation_email, locale FROM owner_account WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    Ok((row.get("simulation_email"), row.get("locale")))
}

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

#[derive(Default, Deserialize)]
pub struct TestSmtpOverride {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from_email: Option<String>,
    pub from_name: Option<String>,
    pub tls_mode: Option<String>,
}

fn merge_smtp_override(mut cfg: SmtpCredentials, ov: Option<TestSmtpOverride>) -> SmtpCredentials {
    if let Some(o) = ov {
        if let Some(h) = o.host {
            cfg.host = h.trim().to_string();
        }
        if let Some(p) = o.port {
            cfg.port = p;
        }
        if let Some(u) = o.username {
            cfg.username = u.trim().to_string();
        }
        if let Some(pw) = o.password {
            if !pw.is_empty() {
                cfg.password = Some(pw);
            }
        }
        if let Some(fe) = o.from_email {
            cfg.from_email = fe.trim().to_string();
        }
        if let Some(fnm) = o.from_name {
            cfg.from_name = fnm.trim().to_string();
        }
        if let Some(tls) = o.tls_mode {
            let t = tls.trim();
            if !t.is_empty() {
                cfg.tls_mode = t.to_string();
            }
        }
    }
    cfg
}

pub async fn test_smtp(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let ov: Option<TestSmtpOverride> = parse_optional_json(&body)?;
    let cfg = merge_smtp_override(load_smtp_config(&state.pool, &state.master_key).await?, ov);

    if cfg.host.trim().is_empty() {
        return Err(AppError::bad_request("SMTP host is required"));
    }
    if cfg.from_email.trim().is_empty() || !cfg.from_email.contains('@') {
        return Err(AppError::bad_request("valid from_email is required"));
    }
    if !matches!(cfg.tls_mode.as_str(), "starttls" | "smtps" | "none") {
        return Err(AppError::bad_request("invalid tls_mode"));
    }

    let (sim_email, owner_locale) = owner_locale_and_sim(&state).await?;
    let tpl = render_smtp_test_email(&owner_locale);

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
    body: Bytes,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let ov: Option<TestSmtpOverride> = parse_optional_json(&body)?;
    let cfg = merge_smtp_override(load_smtp_config(&state.pool, &state.master_key).await?, ov);
    if cfg.host.trim().is_empty() {
        return Err(AppError::bad_request("SMTP host is required"));
    }
    if !matches!(cfg.tls_mode.as_str(), "starttls" | "smtps" | "none") {
        return Err(AppError::bad_request("invalid tls_mode"));
    }

    let (ok, latency_ms, error_message) =
        check_smtp_health_with_config(&state.pool, &state.master_key, &cfg, now_utc(), false)
            .await?;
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

#[derive(Default, Deserialize)]
pub struct TestTelegramOverride {
    pub bot_token: Option<String>,
    pub owner_chat_id: Option<String>,
}

pub async fn test_telegram(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    body: Bytes,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let ov: Option<TestTelegramOverride> = parse_optional_json(&body)?;
    let stored = load_telegram_config(&state.pool, &state.master_key).await?;

    let token = ov
        .as_ref()
        .and_then(|o| o.bot_token.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or(stored.bot_token)
        .ok_or_else(|| AppError::bad_request("Telegram bot token is required"))?;
    let chat_id = ov
        .as_ref()
        .and_then(|o| o.owner_chat_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&stored.owner_chat_id);
    if chat_id.trim().is_empty() {
        return Err(AppError::bad_request("Telegram chat ID is required"));
    }

    let (_, owner_locale) = owner_locale_and_sim(&state).await?;
    let text = format!("🔔 {}", telegram_test_message(&owner_locale));
    let btn = checkin_button_label(&owner_locale);

    send_telegram_direct(&token, chat_id, &text, Some(btn))
        .await
        .map_err(|e| AppError::bad_request(format!("Telegram send failed: {}", e)))?;

    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Universal multi-channel notifications + Apprise API
// ---------------------------------------------------------------------------

pub async fn list_notification_channels(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let channels = list_channels(&state.pool, &state.master_key).await?;
    Ok(Json(
        json!({ "channels": channels, "all_events": ALL_EVENTS }),
    ))
}

#[derive(Deserialize)]
pub struct ChannelUpsertReq {
    pub name: String,
    pub kind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub config: ChannelSecretConfig,
    #[serde(default)]
    pub events: Vec<String>,
}

fn default_true() -> bool {
    true
}

pub async fn create_notification_channel(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<ChannelUpsertReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("channel name is required"));
    }
    let kind = ChannelKind::parse(&req.kind)
        .ok_or_else(|| AppError::bad_request(format!("unsupported channel kind: {}", req.kind)))?;
    let now = now_utc();
    let id = create_channel(
        &state.pool,
        &state.master_key,
        ChannelParams {
            name,
            kind,
            enabled: req.enabled,
            cfg: &req.config,
            events: &req.events,
        },
        now,
    )
    .await?;
    append_audit(
        &state.pool,
        "notifications",
        "channel_created",
        "owner",
        Some(json!({ "id": id, "kind": kind.as_str() })),
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true, "id": id })))
}

pub async fn update_notification_channel(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ChannelUpsertReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("channel name is required"));
    }
    let kind = ChannelKind::parse(&req.kind)
        .ok_or_else(|| AppError::bad_request(format!("unsupported channel kind: {}", req.kind)))?;
    let now = now_utc();
    let updated = update_channel(
        &state.pool,
        &state.master_key,
        &id,
        ChannelParams {
            name,
            kind,
            enabled: req.enabled,
            cfg: &req.config,
            events: &req.events,
        },
        now,
    )
    .await?;
    if !updated {
        return Err(AppError::not_found("notification channel not found"));
    }
    append_audit(
        &state.pool,
        "notifications",
        "channel_updated",
        "owner",
        Some(json!({ "id": id, "kind": kind.as_str() })),
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_notification_channel(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let deleted = delete_channel(&state.pool, &id).await?;
    if !deleted {
        return Err(AppError::not_found("notification channel not found"));
    }
    append_audit(
        &state.pool,
        "notifications",
        "channel_deleted",
        "owner",
        Some(json!({ "id": id })),
        now_utc(),
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct TestChannelReq {
    pub id: Option<String>,
    pub kind: Option<String>,
    pub name: Option<String>,
    #[serde(default)]
    pub config: Option<ChannelSecretConfig>,
}

pub async fn test_notification_channel(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<TestChannelReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    let (maybe_id, kind, _name, cfg) = if let Some(id) = req.id.as_deref().filter(|s| !s.is_empty())
    {
        let (stored_kind, stored_name, stored_cfg) =
            load_channel_raw(&state.pool, &state.master_key, id)
                .await?
                .ok_or_else(|| AppError::not_found("notification channel not found"))?;
        let eff_kind = req
            .kind
            .as_deref()
            .and_then(ChannelKind::parse)
            .unwrap_or(stored_kind);
        let eff_cfg = match req.config.as_ref() {
            Some(ov) => stored_cfg.merge_preserving_secrets(ov),
            None => stored_cfg,
        };
        (Some(id.to_string()), eff_kind, stored_name, eff_cfg)
    } else {
        let kind_s = req
            .kind
            .as_deref()
            .ok_or_else(|| AppError::bad_request("channel id or kind is required"))?;
        let k = ChannelKind::parse(kind_s)
            .ok_or_else(|| AppError::bad_request(format!("unsupported channel kind: {kind_s}")))?;
        (
            None,
            k,
            req.name.unwrap_or_else(|| kind_s.to_string()),
            req.config.unwrap_or_default(),
        )
    };

    let (_, owner_locale) = owner_locale_and_sim(&state).await?;
    let payload = NotificationPayload {
        event: NotifyEventKind::CheckinReminder,
        severity: "info",
        title: "Lascito — Test".to_string(),
        message: telegram_test_message(&owner_locale).to_string(),
        checkin_url: Some(format!("{}/", state.config.public_url)),
        checkin_label: Some(checkin_button_label(&owner_locale).to_string()),
        timestamp: now,
    };

    match send_channel_notification(kind, &cfg, &payload).await {
        Ok(()) => {
            if let Some(id) = maybe_id {
                let _ = record_channel_test_result(&state.pool, &id, true, None, now).await;
            }
            Ok(Json(json!({ "ok": true })))
        }
        Err(e) => {
            let msg = e.to_string();
            if let Some(id) = maybe_id {
                let _ = record_channel_test_result(&state.pool, &id, false, Some(&msg), now).await;
            }
            Err(AppError::bad_request(format!(
                "Notification test failed: {msg}"
            )))
        }
    }
}
