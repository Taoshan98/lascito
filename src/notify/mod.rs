//! Notifications: type-enforced simulation isolation, persistent SMTP outbox,
//! periodic SMTP health monitor, multilingual HTML/text templates,
//! Telegram Bot alerts + 1-tap check-in, and universal multi-channel + Apprise API dispatch.

pub mod channels;
pub mod templates;

use std::time::Instant;

use anyhow::{bail, Result};
use lettre::message::{header::ContentType, Mailbox, MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use tracing::{info, warn};
use uuid::Uuid;

use crate::crypto::{decrypt_db_field, encrypt_db_field, SecretKey};

pub const BACKOFF_SCHEDULE_SECS: &[i64] = &[300, 1_800, 7_200, 21_600, 86_400];

/// Type-level boundary enforcing strict isolation between simulation emails
/// and live recipient/guardian emails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryTarget {
    SimulationOnly(String),
    Live(String),
}

impl DeliveryTarget {
    pub fn as_kind(&self) -> &'static str {
        match self {
            Self::SimulationOnly(_) => "simulation_only",
            Self::Live(_) => "live",
        }
    }

    pub fn address(&self) -> &str {
        match self {
            Self::SimulationOnly(s) | Self::Live(s) => s,
        }
    }

    pub fn format_subject(&self, subject: &str) -> String {
        match self {
            Self::SimulationOnly(_) => {
                if subject.starts_with("[SIMULATION]") {
                    subject.to_string()
                } else {
                    format!("[SIMULATION] {}", subject)
                }
            }
            Self::Live(_) => subject.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfigView {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub has_password: bool,
    pub from_email: String,
    pub from_name: String,
    pub tls_mode: String,
}

#[derive(Debug, Clone)]
pub struct SmtpCredentials {
    pub enabled: bool,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub from_email: String,
    pub from_name: String,
    pub tls_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramConfigView {
    pub enabled: bool,
    pub has_bot_token: bool,
    pub owner_chat_id: String,
}

#[derive(Debug, Clone)]
pub struct TelegramCredentials {
    pub enabled: bool,
    pub bot_token: Option<String>,
    pub owner_chat_id: String,
    pub last_update_id: i64,
}

pub async fn load_smtp_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
) -> Result<SmtpCredentials> {
    let row = sqlx::query(
        "SELECT enabled, host, port, username, password_enc, from_email, from_name, tls_mode
         FROM smtp_config WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    let pass_enc: Option<String> = row.get("password_enc");
    let password = match pass_enc {
        Some(enc) if !enc.is_empty() => {
            let bytes = decrypt_db_field(master_key, "smtp:password", &enc)?;
            Some(String::from_utf8(bytes)?)
        }
        _ => None,
    };
    Ok(SmtpCredentials {
        enabled: row.get::<i64, _>("enabled") != 0,
        host: row.get("host"),
        port: row.get::<i64, _>("port") as u16,
        username: row.get("username"),
        password,
        from_email: row.get("from_email"),
        from_name: row.get("from_name"),
        tls_mode: row.get("tls_mode"),
    })
}

pub struct SmtpUpdate<'a> {
    pub enabled: bool,
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub new_password: Option<&'a str>,
    pub from_email: &'a str,
    pub from_name: &'a str,
    pub tls_mode: &'a str,
}

pub async fn save_smtp_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
    upd: SmtpUpdate<'_>,
    now: i64,
) -> Result<()> {
    if !matches!(upd.tls_mode, "starttls" | "smtps" | "none") {
        bail!("invalid tls_mode");
    }
    let password_enc: Option<String> = match upd.new_password {
        Some(pw) if !pw.is_empty() => Some(encrypt_db_field(
            master_key,
            "smtp:password",
            pw.as_bytes(),
        )?),
        Some(_) => None, // explicit clear
        None => {
            sqlx::query_scalar("SELECT password_enc FROM smtp_config WHERE id = 1")
                .fetch_one(pool)
                .await?
        }
    };
    sqlx::query(
        "UPDATE smtp_config
         SET enabled = ?, host = ?, port = ?, username = ?, password_enc = ?,
             from_email = ?, from_name = ?, tls_mode = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(if upd.enabled { 1 } else { 0 })
    .bind(upd.host.trim())
    .bind(upd.port as i64)
    .bind(upd.username.trim())
    .bind(password_enc)
    .bind(upd.from_email.trim())
    .bind(upd.from_name.trim())
    .bind(upd.tls_mode)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn load_telegram_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
) -> Result<TelegramCredentials> {
    let row = sqlx::query(
        "SELECT enabled, bot_token_enc, owner_chat_id, last_update_id FROM telegram_config WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    let tok_enc: Option<String> = row.get("bot_token_enc");
    let bot_token = match tok_enc {
        Some(enc) if !enc.is_empty() => {
            let bytes = decrypt_db_field(master_key, "telegram:bot_token", &enc)?;
            Some(String::from_utf8(bytes)?)
        }
        _ => None,
    };
    Ok(TelegramCredentials {
        enabled: row.get::<i64, _>("enabled") != 0,
        bot_token,
        owner_chat_id: row.get("owner_chat_id"),
        last_update_id: row.get("last_update_id"),
    })
}

pub async fn save_telegram_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
    enabled: bool,
    new_bot_token: Option<&str>,
    owner_chat_id: &str,
    now: i64,
) -> Result<()> {
    let tok_enc: Option<String> = match new_bot_token {
        Some(tok) if !tok.is_empty() => Some(encrypt_db_field(
            master_key,
            "telegram:bot_token",
            tok.as_bytes(),
        )?),
        Some(_) => None,
        None => {
            sqlx::query_scalar("SELECT bot_token_enc FROM telegram_config WHERE id = 1")
                .fetch_one(pool)
                .await?
        }
    };
    sqlx::query(
        "UPDATE telegram_config
         SET enabled = ?, bot_token_enc = ?, owner_chat_id = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(if enabled { 1 } else { 0 })
    .bind(tok_enc)
    .bind(owner_chat_id.trim())
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Enqueues an email in the persistent SQLite outbox (idempotent via `idempotency_key`).
pub async fn enqueue_email(
    pool: &SqlitePool,
    idempotency_key: &str,
    target: DeliveryTarget,
    subject: &str,
    body_text: &str,
    body_html: Option<&str>,
    now: i64,
) -> Result<()> {
    let id = Uuid::new_v4().to_string();
    let final_subject = target.format_subject(subject);
    sqlx::query(
        "INSERT OR IGNORE INTO email_outbox
         (id, idempotency_key, target_kind, to_email, subject, body_text, body_html, status, attempts, next_retry_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)",
    )
    .bind(id)
    .bind(idempotency_key)
    .bind(target.as_kind())
    .bind(target.address())
    .bind(final_subject)
    .bind(body_text)
    .bind(body_html)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

fn build_mailer(cfg: &SmtpCredentials) -> Result<AsyncSmtpTransport<Tokio1Executor>> {
    if cfg.host.trim().is_empty() {
        bail!("SMTP host is empty");
    }
    let mut builder = match cfg.tls_mode.as_str() {
        "smtps" => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host)?,
        "starttls" => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host)?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host),
        other => bail!("unsupported tls_mode: {}", other),
    };
    builder = builder.port(cfg.port);
    if !cfg.username.is_empty() {
        if let Some(pw) = &cfg.password {
            builder = builder.credentials(Credentials::new(cfg.username.clone(), pw.clone()));
        }
    }
    Ok(builder.build())
}

pub async fn send_email_now(
    cfg: &SmtpCredentials,
    target: &DeliveryTarget,
    subject: &str,
    body_text: &str,
    body_html: Option<&str>,
) -> Result<()> {
    let mailer = build_mailer(cfg)?;
    let from = Mailbox::new(
        if cfg.from_name.is_empty() {
            None
        } else {
            Some(cfg.from_name.clone())
        },
        cfg.from_email.parse()?,
    );
    let to: Mailbox = target.address().parse()?;
    let subj = target.format_subject(subject);

    let builder = Message::builder().from(from).to(to).subject(subj);
    let msg = if let Some(html) = body_html {
        builder.multipart(
            MultiPart::alternative()
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_PLAIN)
                        .body(body_text.to_string()),
                )
                .singlepart(
                    SinglePart::builder()
                        .header(ContentType::TEXT_HTML)
                        .body(html.to_string()),
                ),
        )?
    } else {
        builder
            .header(ContentType::TEXT_PLAIN)
            .body(body_text.to_string())?
    };

    mailer.send(msg).await?;
    Ok(())
}

/// Drains pending emails whose `next_retry_at <= now`.
pub async fn drain_outbox(pool: &SqlitePool, master_key: &SecretKey, now: i64) -> Result<usize> {
    let cfg = load_smtp_config(pool, master_key).await?;
    if !cfg.enabled {
        return Ok(0);
    }

    let owner_sim_email: Option<String> =
        sqlx::query_scalar("SELECT simulation_email FROM owner_account WHERE id = 1")
            .fetch_optional(pool)
            .await?;

    let rows = sqlx::query(
        "SELECT id, target_kind, to_email, subject, body_text, body_html, attempts
         FROM email_outbox
         WHERE status = 'pending' AND next_retry_at <= ?
         ORDER BY created_at ASC
         LIMIT 20",
    )
    .bind(now)
    .fetch_all(pool)
    .await?;

    let mut sent = 0usize;
    for r in rows {
        let id: String = r.get("id");
        let kind: String = r.get("target_kind");
        let to: String = r.get("to_email");
        let subject: String = r.get("subject");
        let body_text: String = r.get("body_text");
        let body_html: Option<String> = r.get("body_html");
        let attempts: i64 = r.get("attempts");

        // Defense-in-depth runtime verification of simulation target!
        let target = if kind == "simulation_only" {
            match owner_sim_email.as_deref() {
                Some(sim) if sim.eq_ignore_ascii_case(&to) => DeliveryTarget::SimulationOnly(to),
                _ => {
                    warn!(outbox_id = %id, "blocked simulation outbox row targeting non-simulation email");
                    sqlx::query("UPDATE email_outbox SET status = 'failed', last_error = 'simulation isolation guard' WHERE id = ?")
                        .bind(&id)
                        .execute(pool)
                        .await?;
                    continue;
                }
            }
        } else {
            DeliveryTarget::Live(to)
        };

        match send_email_now(&cfg, &target, &subject, &body_text, body_html.as_deref()).await {
            Ok(()) => {
                sqlx::query(
                    "UPDATE email_outbox SET status = 'sent', sent_at = ?, attempts = ?, last_error = NULL WHERE id = ?",
                )
                .bind(now)
                .bind(attempts + 1)
                .bind(&id)
                .execute(pool)
                .await?;
                sent += 1;
            }
            Err(e) => {
                let err_msg = e.to_string();
                let next_attempts = attempts + 1;
                let idx = (attempts as usize).min(BACKOFF_SCHEDULE_SECS.len() - 1);
                let next_retry = now + BACKOFF_SCHEDULE_SECS[idx];
                let status = if next_attempts >= 8 {
                    "failed"
                } else {
                    "pending"
                };
                warn!(outbox_id = %id, attempts = next_attempts, status, "SMTP delivery attempt failed");
                sqlx::query(
                    "UPDATE email_outbox SET status = ?, attempts = ?, last_error = ?, next_retry_at = ? WHERE id = ?",
                )
                .bind(status)
                .bind(next_attempts)
                .bind(err_msg)
                .bind(next_retry)
                .bind(&id)
                .execute(pool)
                .await?;
            }
        }
    }
    Ok(sent)
}

/// Checks SMTP connectivity + auth using an explicit config (supports pre-save tests even when disabled),
/// records the result in `smtp_health_log`, and optionally sends Telegram + multi-channel alerts on failure.
pub async fn check_smtp_health_with_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
    cfg: &SmtpCredentials,
    now: i64,
    notify_on_failure: bool,
) -> Result<(bool, Option<i64>, Option<String>)> {
    let started = Instant::now();
    let res = match build_mailer(cfg) {
        Ok(mailer) => mailer.test_connection().await.map_err(anyhow::Error::new),
        Err(e) => Err(e),
    };
    let latency_ms = started.elapsed().as_millis() as i64;

    let (ok, err_opt) = match res {
        Ok(true) => (true, None),
        Ok(false) => (
            false,
            Some("SMTP test_connection returned false".to_string()),
        ),
        Err(e) => (false, Some(e.to_string())),
    };

    sqlx::query(
        "INSERT INTO smtp_health_log (ok, latency_ms, error_message, checked_at) VALUES (?, ?, ?, ?)",
    )
    .bind(if ok { 1 } else { 0 })
    .bind(latency_ms)
    .bind(&err_opt)
    .bind(now)
    .execute(pool)
    .await?;

    if !ok && notify_on_failure {
        if let Some(ref msg) = err_opt {
            let owner_locale: String =
                sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
                    .fetch_optional(pool)
                    .await?
                    .unwrap_or_else(|| "it".to_string());
            let (title, body) = templates::smtp_unhealthy_alert(&owner_locale, msg);
            let _ = send_telegram_message(
                pool,
                master_key,
                &format!("⚠️ {title}\n{body}"),
                false,
                None,
            )
            .await;
            let _ = channels::dispatch_channels(
                pool,
                master_key,
                &channels::NotificationPayload {
                    event: channels::NotifyEventKind::SmtpUnhealthy,
                    severity: "failure",
                    title,
                    message: body,
                    checkin_url: None,
                    checkin_label: None,
                    timestamp: now,
                },
            )
            .await;
        }
    }
    Ok((ok, Some(latency_ms), err_opt))
}

/// Periodic SMTP health check (respects `cfg.enabled`).
pub async fn check_smtp_health(
    pool: &SqlitePool,
    master_key: &SecretKey,
    now: i64,
) -> Result<(bool, Option<i64>, Option<String>)> {
    let cfg = load_smtp_config(pool, master_key).await?;
    if !cfg.enabled {
        return Ok((false, None, Some("SMTP disabled".to_string())));
    }
    check_smtp_health_with_config(pool, master_key, &cfg, now, true).await
}

/// Sends a Telegram message directly using explicit credentials (ignores `enabled`,
/// used for pre-save/manual tests as well as the gated scheduler helpers).
pub async fn send_telegram_direct(
    bot_token: &str,
    chat_id: &str,
    text: &str,
    checkin_btn_label: Option<&str>,
) -> Result<bool> {
    let token = bot_token.trim();
    let target_chat = chat_id.trim();
    if token.is_empty() || target_chat.is_empty() {
        bail!("Telegram bot token and chat ID are required");
    }

    let url = format!("https://api.telegram.org/bot{token}/sendMessage");
    let mut payload = serde_json::json!({
        "chat_id": target_chat,
        "text": text,
    });
    if let Some(label) = checkin_btn_label {
        payload["reply_markup"] = serde_json::json!({
            "inline_keyboard": [[{ "text": format!("✅ {label}"), "callback_data": "lascito:checkin" }]]
        });
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let resp = client.post(url).json(&payload).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        bail!("Telegram API returned HTTP {status}");
    }
    Ok(true)
}

pub async fn send_telegram_to_chat(
    pool: &SqlitePool,
    master_key: &SecretKey,
    chat_id: &str,
    text: &str,
    with_checkin_button: bool,
    checkin_btn_label: Option<&str>,
) -> Result<bool> {
    let tg = load_telegram_config(pool, master_key).await?;
    if !tg.enabled {
        return Ok(false);
    }
    let Some(token) = tg.bot_token else {
        return Ok(false);
    };
    let target_chat = chat_id.trim();
    if target_chat.is_empty() {
        return Ok(false);
    }
    let label = if with_checkin_button {
        Some(checkin_btn_label.unwrap_or("Check in (I am ok)"))
    } else {
        None
    };
    send_telegram_direct(&token, target_chat, text, label).await
}

pub async fn send_telegram_message(
    pool: &SqlitePool,
    master_key: &SecretKey,
    text: &str,
    with_checkin_button: bool,
    checkin_btn_label: Option<&str>,
) -> Result<bool> {
    let tg = load_telegram_config(pool, master_key).await?;
    send_telegram_to_chat(
        pool,
        master_key,
        &tg.owner_chat_id,
        text,
        with_checkin_button,
        checkin_btn_label,
    )
    .await
}

fn format_utc_short(epoch: i64) -> String {
    chrono::DateTime::from_timestamp(epoch, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| epoch.to_string())
}

async fn telegram_post_json(
    client: &reqwest::Client,
    api_base: &str,
    token: &str,
    method: &str,
    payload: &serde_json::Value,
) -> Result<bool> {
    let url = format!("{}/bot{token}/{method}", api_base.trim_end_matches('/'));
    let resp = client.post(url).json(payload).send().await?;
    Ok(resp.status().is_success())
}

/// Polls Telegram `getUpdates` once using configurable `api_base` and long-polling `timeout_secs`.
/// Strictly accepts messages/callbacks ONLY from the configured `owner_chat_id`.
/// Never logs `bot_token`.
pub async fn poll_telegram_updates_once_with_base(
    client: &reqwest::Client,
    pool: &SqlitePool,
    master_key: &SecretKey,
    api_base: &str,
    timeout_secs: u64,
    now: i64,
) -> Result<usize> {
    let tg = load_telegram_config(pool, master_key).await?;
    if !tg.enabled || tg.owner_chat_id.trim().is_empty() {
        return Ok(0);
    }
    let Some(token) = tg.bot_token.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(0);
    };
    let owner_chat = tg.owner_chat_id.trim();

    let url = format!(
        "{}/bot{token}/getUpdates?timeout={timeout_secs}&offset={}&allowed_updates=%5B%22message%22%2C%22callback_query%22%5D",
        api_base.trim_end_matches('/'),
        tg.last_update_id + 1
    );
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        anyhow::bail!("Telegram getUpdates returned HTTP {status}");
    }
    let body: serde_json::Value = resp.json().await?;
    let Some(updates) = body.get("result").and_then(|v| v.as_array()) else {
        return Ok(0);
    };

    let owner_locale: String = sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
        .fetch_optional(pool)
        .await?
        .unwrap_or_else(|| "it".to_string());

    let mut max_id = tg.last_update_id;
    let mut handled = 0usize;

    for u in updates {
        let uid = u.get("update_id").and_then(|v| v.as_i64()).unwrap_or(0);
        if uid > max_id {
            max_id = uid;
        }

        // Handle inline button callback_query
        if let Some(cb) = u.get("callback_query") {
            let cid = cb
                .get("message")
                .and_then(|m| m.get("chat"))
                .and_then(|c| c.get("id"))
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_default();
            let data = cb.get("data").and_then(|v| v.as_str()).unwrap_or("");
            if cid == owner_chat && data == "lascito:checkin" {
                let outcome =
                    crate::state_machine::record_active_checkin(pool, now, "telegram").await?;
                info!(?outcome, "processed Telegram 1-tap owner check-in");
                handled += 1;

                // 1) Immediately stop the Telegram button spinner
                if let Some(cb_id) = cb.get("id").and_then(|v| v.as_str()) {
                    let _ = telegram_post_json(
                        client,
                        api_base,
                        token,
                        "answerCallbackQuery",
                        &serde_json::json!({
                            "callback_query_id": cb_id,
                            "text": templates::telegram_checkin_toast(&owner_locale),
                        }),
                    )
                    .await;
                }

                // 2) Clear inline keyboard so button cannot be clicked again
                if let Some(msg_id) = cb
                    .get("message")
                    .and_then(|m| m.get("message_id"))
                    .and_then(|v| v.as_i64())
                {
                    let _ = telegram_post_json(
                        client,
                        api_base,
                        token,
                        "editMessageReplyMarkup",
                        &serde_json::json!({
                            "chat_id": owner_chat,
                            "message_id": msg_id,
                            "reply_markup": { "inline_keyboard": [] },
                        }),
                    )
                    .await;
                }

                // 3) Send confirmation with updated next deadline
                let next_s = crate::state_machine::load_state(pool)
                    .await
                    .ok()
                    .and_then(|s| s.next_transition_at)
                    .map(format_utc_short);
                let confirm = templates::telegram_checkin_confirmed_with_next(
                    &owner_locale,
                    next_s.as_deref(),
                );
                let _ = telegram_post_json(
                    client,
                    api_base,
                    token,
                    "sendMessage",
                    &serde_json::json!({ "chat_id": owner_chat, "text": confirm }),
                )
                .await;
            }
            continue;
        }

        // Handle authorized text commands (/checkin, /ok, /status, /start)
        if let Some(msg) = u.get("message") {
            let cid = msg
                .get("chat")
                .and_then(|c| c.get("id"))
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_default();
            if cid != owner_chat {
                continue;
            }
            let raw_txt = msg
                .get("text")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let first_tok = raw_txt.split_whitespace().next().unwrap_or("");
            let cmd = first_tok.split('@').next().unwrap_or("");

            match cmd {
                "/checkin" | "/ok" => {
                    let outcome =
                        crate::state_machine::record_active_checkin(pool, now, "telegram").await?;
                    info!(?outcome, "processed Telegram command owner check-in");
                    handled += 1;
                    let next_s = crate::state_machine::load_state(pool)
                        .await
                        .ok()
                        .and_then(|s| s.next_transition_at)
                        .map(format_utc_short);
                    let confirm = templates::telegram_checkin_confirmed_with_next(
                        &owner_locale,
                        next_s.as_deref(),
                    );
                    let _ = telegram_post_json(
                        client,
                        api_base,
                        token,
                        "sendMessage",
                        &serde_json::json!({ "chat_id": owner_chat, "text": confirm }),
                    )
                    .await;
                }
                "/status" => {
                    if let Ok(snap) = crate::state_machine::load_state(pool).await {
                        let last_s = snap.last_active_checkin_at.map(format_utc_short);
                        let next_s = snap.next_transition_at.map(format_utc_short);
                        let snz_s = snap
                            .snoozed_until
                            .filter(|&u| u > now)
                            .map(format_utc_short);
                        let reply = templates::telegram_status_message(
                            &owner_locale,
                            snap.state.as_str(),
                            last_s.as_deref(),
                            next_s.as_deref(),
                            snz_s.as_deref(),
                        );
                        let _ = telegram_post_json(
                            client,
                            api_base,
                            token,
                            "sendMessage",
                            &serde_json::json!({ "chat_id": owner_chat, "text": reply }),
                        )
                        .await;
                        handled += 1;
                    }
                }
                "/start" => {
                    let summary = if let Ok(snap) = crate::state_machine::load_state(pool).await {
                        let last_s = snap.last_active_checkin_at.map(format_utc_short);
                        let next_s = snap.next_transition_at.map(format_utc_short);
                        let snz_s = snap
                            .snoozed_until
                            .filter(|&u| u > now)
                            .map(format_utc_short);
                        templates::telegram_status_message(
                            &owner_locale,
                            snap.state.as_str(),
                            last_s.as_deref(),
                            next_s.as_deref(),
                            snz_s.as_deref(),
                        )
                    } else {
                        String::new()
                    };
                    let reply = templates::telegram_start_message(&owner_locale, &summary);
                    let _ = telegram_post_json(
                        client,
                        api_base,
                        token,
                        "sendMessage",
                        &serde_json::json!({ "chat_id": owner_chat, "text": reply }),
                    )
                    .await;
                    handled += 1;
                }
                _ => {}
            }
        }
    }

    if max_id > tg.last_update_id {
        sqlx::query("UPDATE telegram_config SET last_update_id = ? WHERE id = 1")
            .bind(max_id)
            .execute(pool)
            .await?;
    }
    Ok(handled)
}

/// Convenience short-poll helper against Telegram's public API.
pub async fn poll_telegram_checkins(
    pool: &SqlitePool,
    master_key: &SecretKey,
    now: i64,
) -> Result<usize> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    poll_telegram_updates_once_with_base(
        &client,
        pool,
        master_key,
        "https://api.telegram.org",
        0,
        now,
    )
    .await
}
