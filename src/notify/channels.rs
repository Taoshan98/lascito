//! Universal multi-channel notification drivers (pure Rust via `reqwest` + `rustls`).
//!
//! Supports `ntfy`, `gotify`, `discord`, `slack`, `pushover`, generic `webhook`
//! (with optional HMAC-SHA256 `X-Lascito-Signature`), and `apprise_api`.
//! All channel configs are encrypted at rest with the server master key using
//! per-channel AAD `notify_channel:<id>`. Secrets are never logged or returned in GET responses.

use std::time::Duration;

use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use chacha20poly1305::aead::KeyInit;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use sqlx::{Row, SqlitePool};
use tracing::warn;
use uuid::Uuid;

use crate::crypto::{decrypt_db_field, encrypt_db_field, SecretKey};

type HmacSha256 = Hmac<Sha256>;

pub const ALL_EVENTS: &[&str] = &[
    "checkin_reminder",
    "grace_urgent",
    "smtp_unhealthy",
    "guardian_alert",
    "delivery_started",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Ntfy,
    Gotify,
    Discord,
    Slack,
    Pushover,
    Webhook,
    AppriseApi,
}

impl ChannelKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ntfy => "ntfy",
            Self::Gotify => "gotify",
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Pushover => "pushover",
            Self::Webhook => "webhook",
            Self::AppriseApi => "apprise_api",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ntfy" => Some(Self::Ntfy),
            "gotify" => Some(Self::Gotify),
            "discord" => Some(Self::Discord),
            "slack" => Some(Self::Slack),
            "pushover" => Some(Self::Pushover),
            "webhook" => Some(Self::Webhook),
            "apprise_api" => Some(Self::AppriseApi),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyEventKind {
    CheckinReminder,
    GraceUrgent,
    SmtpUnhealthy,
    GuardianAlert,
    DeliveryStarted,
}

impl NotifyEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CheckinReminder => "checkin_reminder",
            Self::GraceUrgent => "grace_urgent",
            Self::SmtpUnhealthy => "smtp_unhealthy",
            Self::GuardianAlert => "guardian_alert",
            Self::DeliveryStarted => "delivery_started",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NotificationPayload {
    pub event: NotifyEventKind,
    /// `"info"` | `"warning"` | `"failure"`
    pub severity: &'static str,
    pub title: String,
    pub message: String,
    pub checkin_url: Option<String>,
    pub checkin_label: Option<String>,
    pub timestamp: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChannelSecretConfig {
    // ntfy / gotify
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i32>,
    // gotify / pushover
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_key: Option<String>,
    // discord / slack
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    // generic webhook
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_secret: Option<String>,
    // apprise_api
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify_type: Option<String>,
}

impl ChannelSecretConfig {
    /// Masks secret fields for safe API GET responses while keeping non-secret routing fields.
    pub fn to_public_view(&self) -> Value {
        json!({
            "server_url": self.server_url,
            "topic": self.topic,
            "username": self.username,
            "priority": self.priority,
            "endpoint_url": self.endpoint_url,
            "tag": self.tag,
            "notify_type": self.notify_type,
            "url": self.url,
            "has_bearer_token": non_empty(self.bearer_token.as_deref()),
            "has_password": non_empty(self.password.as_deref()),
            "has_app_token": non_empty(self.app_token.as_deref()),
            "has_user_key": non_empty(self.user_key.as_deref()),
            "has_webhook_url": non_empty(self.webhook_url.as_deref()),
            "has_auth_header": non_empty(self.auth_header.as_deref()),
            "has_hmac_secret": non_empty(self.hmac_secret.as_deref()),
            "has_urls": non_empty(self.urls.as_deref()),
        })
    }

    /// Merges incoming config updates over an existing stored config, preserving
    /// any secret field left omitted or empty (`""`).
    pub fn merge_preserving_secrets(&self, incoming: &ChannelSecretConfig) -> Self {
        Self {
            server_url: incoming
                .server_url
                .clone()
                .or_else(|| self.server_url.clone()),
            topic: incoming.topic.clone().or_else(|| self.topic.clone()),
            username: incoming.username.clone().or_else(|| self.username.clone()),
            priority: incoming.priority.or(self.priority),
            url: incoming.url.clone().or_else(|| self.url.clone()),
            endpoint_url: incoming
                .endpoint_url
                .clone()
                .or_else(|| self.endpoint_url.clone()),
            tag: incoming.tag.clone().or_else(|| self.tag.clone()),
            notify_type: incoming
                .notify_type
                .clone()
                .or_else(|| self.notify_type.clone()),
            bearer_token: pick_secret(incoming.bearer_token.as_deref(), &self.bearer_token),
            password: pick_secret(incoming.password.as_deref(), &self.password),
            app_token: pick_secret(incoming.app_token.as_deref(), &self.app_token),
            user_key: pick_secret(incoming.user_key.as_deref(), &self.user_key),
            webhook_url: pick_secret(incoming.webhook_url.as_deref(), &self.webhook_url),
            auth_header: pick_secret(incoming.auth_header.as_deref(), &self.auth_header),
            hmac_secret: pick_secret(incoming.hmac_secret.as_deref(), &self.hmac_secret),
            urls: pick_secret(incoming.urls.as_deref(), &self.urls),
        }
    }
}

fn non_empty(s: Option<&str>) -> bool {
    s.map(|v| !v.trim().is_empty()).unwrap_or(false)
}

fn pick_secret(incoming: Option<&str>, existing: &Option<String>) -> Option<String> {
    match incoming {
        Some(v) if !v.trim().is_empty() => Some(v.trim().to_string()),
        _ => existing.clone(),
    }
}

fn normalize_url(raw: &str, default_val: Option<&str>) -> Result<String> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        default_val.unwrap_or("")
    } else {
        trimmed
    };
    if !candidate.starts_with("https://") && !candidate.starts_with("http://") {
        bail!("URL must start with http:// or https://");
    }
    Ok(candidate.trim_end_matches('/').to_string())
}

pub fn sanitize_events(events: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for ev in events {
        let e = ev.trim();
        if ALL_EVENTS.contains(&e) && !out.iter().any(|x| x == e) {
            out.push(e.to_string());
        }
    }
    if out.is_empty() {
        ALL_EVENTS.iter().map(|s| (*s).to_string()).collect()
    } else {
        out
    }
}

fn channel_aad(id: &str) -> String {
    format!("notify_channel:{id}")
}

pub fn encrypt_channel_config(
    master_key: &SecretKey,
    channel_id: &str,
    cfg: &ChannelSecretConfig,
) -> Result<String> {
    let raw = serde_json::to_vec(cfg)?;
    encrypt_db_field(master_key, &channel_aad(channel_id), &raw)
}

pub fn decrypt_channel_config(
    master_key: &SecretKey,
    channel_id: &str,
    enc: &str,
) -> Result<ChannelSecretConfig> {
    let raw = decrypt_db_field(master_key, &channel_aad(channel_id), enc)?;
    Ok(serde_json::from_slice(&raw)?)
}

pub async fn list_channels(pool: &SqlitePool, master_key: &SecretKey) -> Result<Vec<Value>> {
    let rows = sqlx::query(
        "SELECT id, name, kind, enabled, config_enc, events_json,
                last_test_ok, last_test_at, last_error, created_at, updated_at
         FROM notification_channels
         ORDER BY created_at ASC",
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: String = r.get("id");
        let enc: String = r.get("config_enc");
        let cfg = decrypt_channel_config(master_key, &id, &enc).unwrap_or_default();
        let events: Vec<String> = serde_json::from_str(&r.get::<String, _>("events_json"))
            .unwrap_or_else(|_| ALL_EVENTS.iter().map(|s| (*s).to_string()).collect());
        out.push(json!({
            "id": id,
            "name": r.get::<String, _>("name"),
            "kind": r.get::<String, _>("kind"),
            "enabled": r.get::<i64, _>("enabled") != 0,
            "config": cfg.to_public_view(),
            "events": events,
            "last_test_ok": r.get::<Option<i64>, _>("last_test_ok").map(|v| v != 0),
            "last_test_at": r.get::<Option<i64>, _>("last_test_at"),
            "last_error": r.get::<Option<String>, _>("last_error"),
            "created_at": r.get::<i64, _>("created_at"),
            "updated_at": r.get::<i64, _>("updated_at"),
        }));
    }
    Ok(out)
}

pub async fn load_channel_raw(
    pool: &SqlitePool,
    master_key: &SecretKey,
    id: &str,
) -> Result<Option<(ChannelKind, String, ChannelSecretConfig)>> {
    let row = sqlx::query("SELECT name, kind, config_enc FROM notification_channels WHERE id = ?")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    let Some(r) = row else {
        return Ok(None);
    };
    let kind_s: String = r.get("kind");
    let kind = ChannelKind::parse(&kind_s)
        .ok_or_else(|| anyhow::anyhow!("unknown channel kind: {kind_s}"))?;
    let name: String = r.get("name");
    let enc: String = r.get("config_enc");
    let cfg = decrypt_channel_config(master_key, id, &enc)?;
    Ok(Some((kind, name, cfg)))
}

pub struct ChannelParams<'a> {
    pub name: &'a str,
    pub kind: ChannelKind,
    pub enabled: bool,
    pub cfg: &'a ChannelSecretConfig,
    pub events: &'a [String],
}

pub async fn create_channel(
    pool: &SqlitePool,
    master_key: &SecretKey,
    params: ChannelParams<'_>,
    now: i64,
) -> Result<String> {
    let id = Uuid::new_v4().to_string();
    let cfg_enc = encrypt_channel_config(master_key, &id, params.cfg)?;
    let events_json = serde_json::to_string(&sanitize_events(params.events))?;
    sqlx::query(
        "INSERT INTO notification_channels
         (id, name, kind, enabled, config_enc, events_json, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(params.name.trim())
    .bind(params.kind.as_str())
    .bind(if params.enabled { 1 } else { 0 })
    .bind(cfg_enc)
    .bind(events_json)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(id)
}

pub async fn update_channel(
    pool: &SqlitePool,
    master_key: &SecretKey,
    id: &str,
    params: ChannelParams<'_>,
    now: i64,
) -> Result<bool> {
    let existing = load_channel_raw(pool, master_key, id).await?;
    let Some((_, _, old_cfg)) = existing else {
        return Ok(false);
    };
    let merged = old_cfg.merge_preserving_secrets(params.cfg);
    let cfg_enc = encrypt_channel_config(master_key, id, &merged)?;
    let events_json = serde_json::to_string(&sanitize_events(params.events))?;
    sqlx::query(
        "UPDATE notification_channels
         SET name = ?, kind = ?, enabled = ?, config_enc = ?, events_json = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(params.name.trim())
    .bind(params.kind.as_str())
    .bind(if params.enabled { 1 } else { 0 })
    .bind(cfg_enc)
    .bind(events_json)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(true)
}

pub async fn delete_channel(pool: &SqlitePool, id: &str) -> Result<bool> {
    let res = sqlx::query("DELETE FROM notification_channels WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

pub async fn record_channel_test_result(
    pool: &SqlitePool,
    id: &str,
    ok: bool,
    err: Option<&str>,
    now: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE notification_channels
         SET last_test_ok = ?, last_test_at = ?, last_error = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(if ok { 1 } else { 0 })
    .bind(now)
    .bind(err)
    .bind(now)
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

fn build_http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?)
}

fn ntfy_priority(cfg: &ChannelSecretConfig, severity: &str) -> i32 {
    if let Some(p) = cfg.priority {
        return p.clamp(1, 5);
    }
    match severity {
        "failure" => 5,
        "warning" => 4,
        _ => 3,
    }
}

fn discord_color(severity: &str) -> u32 {
    match severity {
        "failure" => 0x9c3f35,
        "warning" => 0x995820,
        _ => 0x586534,
    }
}

fn encode_rfc2047_header(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "Lascito".to_string();
    }
    if trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        trimmed.to_string()
    } else {
        format!("=?UTF-8?B?{}?=", B64_STD.encode(trimmed.as_bytes()))
    }
}

fn sanitize_ntfy_action_label(input: &str) -> String {
    let mut out = String::new();
    let mut prev_space = true;
    for ch in input.chars() {
        let mapped = if matches!(ch, ',' | ';' | '\r' | '\n') {
            ' '
        } else {
            ch
        };
        if mapped.is_ascii() && (mapped as u8) >= 0x20 && (mapped as u8) <= 0x7e {
            if mapped == ' ' {
                if !prev_space {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                out.push(mapped);
                prev_space = false;
            }
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "Check in".to_string()
    } else {
        trimmed.to_string()
    }
}

pub async fn send_channel_notification(
    kind: ChannelKind,
    cfg: &ChannelSecretConfig,
    payload: &NotificationPayload,
) -> Result<()> {
    let client = build_http_client()?;

    match kind {
        ChannelKind::Ntfy => {
            let server = normalize_url(
                cfg.server_url.as_deref().unwrap_or(""),
                Some("https://ntfy.sh"),
            )?;
            let topic = cfg
                .topic
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("ntfy topic is required"))?;
            let url = format!("{server}/{topic}");

            let mut headers = HeaderMap::new();
            let encoded_title = encode_rfc2047_header(&payload.title);
            if let Ok(hv) = HeaderValue::from_str(&encoded_title) {
                headers.insert("Title", hv);
            }
            let prio = ntfy_priority(cfg, payload.severity);
            headers.insert(
                "Priority",
                HeaderValue::from_str(&prio.to_string()).unwrap(),
            );
            if let Some(ref c_url) = payload.checkin_url {
                let raw_label = payload.checkin_label.as_deref().unwrap_or("Check in");
                let label = sanitize_ntfy_action_label(raw_label);
                let action = format!("view, {label}, {c_url}");
                if let Ok(hv) = HeaderValue::from_str(&action) {
                    headers.insert("Actions", hv);
                }
            }

            let mut req = client
                .post(url)
                .headers(headers)
                .body(payload.message.clone());
            if let Some(tok) = cfg
                .bearer_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req = req.bearer_auth(tok);
            } else if let Some(user) = cfg
                .username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req = req.basic_auth(user, cfg.password.as_deref());
            }

            let resp = req.send().await?;
            if !resp.status().is_success() {
                bail!("ntfy returned HTTP {}", resp.status());
            }
        }
        ChannelKind::Gotify => {
            let server = normalize_url(cfg.server_url.as_deref().unwrap_or(""), None)?;
            let token = cfg
                .app_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("gotify app_token is required"))?;
            let url = format!("{server}/message");
            let msg = if let Some(ref c_url) = payload.checkin_url {
                format!("{}\n\n{c_url}", payload.message)
            } else {
                payload.message.clone()
            };
            let resp = client
                .post(url)
                .header("X-Gotify-Key", token)
                .json(&json!({
                    "title": payload.title,
                    "message": msg,
                    "priority": cfg.priority.unwrap_or(5).clamp(0, 10),
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("gotify returned HTTP {}", resp.status());
            }
        }
        ChannelKind::Discord => {
            let webhook_url = normalize_url(cfg.webhook_url.as_deref().unwrap_or(""), None)?;
            let description = if let Some(ref c_url) = payload.checkin_url {
                let label = payload.checkin_label.as_deref().unwrap_or("Check in");
                format!("{}\n\n[{label}]({c_url})", payload.message)
            } else {
                payload.message.clone()
            };
            let resp = client
                .post(webhook_url)
                .json(&json!({
                    "embeds": [{
                        "title": payload.title,
                        "description": description,
                        "color": discord_color(payload.severity),
                    }]
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("discord returned HTTP {}", resp.status());
            }
        }
        ChannelKind::Slack => {
            let webhook_url = normalize_url(cfg.webhook_url.as_deref().unwrap_or(""), None)?;
            let mut text = format!("*{}*\n{}", payload.title, payload.message);
            let mut blocks = vec![json!({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*{}*\n{}", payload.title, payload.message),
                }
            })];
            if let Some(ref c_url) = payload.checkin_url {
                let label = payload.checkin_label.as_deref().unwrap_or("Check in");
                text.push_str(&format!("\n<{c_url}|{label}>"));
                blocks.push(json!({
                    "type": "actions",
                    "elements": [{
                        "type": "button",
                        "text": { "type": "plain_text", "text": label },
                        "url": c_url,
                    }]
                }));
            }
            let resp = client
                .post(webhook_url)
                .json(&json!({ "text": text, "blocks": blocks }))
                .send()
                .await?;
            if !resp.status().is_success() {
                bail!("slack returned HTTP {}", resp.status());
            }
        }
        ChannelKind::Pushover => {
            let endpoint = cfg
                .endpoint_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://api.pushover.net/1/messages.json");
            let token = cfg
                .app_token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("pushover app_token is required"))?;
            let user = cfg
                .user_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("pushover user_key is required"))?;
            let mut body = json!({
                "token": token,
                "user": user,
                "title": payload.title,
                "message": payload.message,
                "priority": cfg.priority.unwrap_or(0).clamp(-2, 1),
            });
            if let Some(ref c_url) = payload.checkin_url {
                body["url"] = json!(c_url);
                body["url_title"] = json!(payload.checkin_label.as_deref().unwrap_or("Check in"));
            }
            let resp = client.post(endpoint).json(&body).send().await?;
            if !resp.status().is_success() {
                bail!("pushover returned HTTP {}", resp.status());
            }
        }
        ChannelKind::Webhook => {
            let url = normalize_url(cfg.url.as_deref().unwrap_or(""), None)?;
            let body_json = json!({
                "event": payload.event.as_str(),
                "severity": payload.severity,
                "title": payload.title,
                "message": payload.message,
                "checkin_url": payload.checkin_url,
                "timestamp": payload.timestamp,
            });
            let body_bytes = serde_json::to_vec(&body_json)?;
            let mut req = client
                .post(url)
                .header(CONTENT_TYPE, "application/json")
                .body(body_bytes.clone());

            if let Some(auth) = cfg
                .auth_header
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                req = req.header(AUTHORIZATION, auth);
            }
            if let Some(secret) = cfg
                .hmac_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                    .map_err(|_| anyhow::anyhow!("invalid webhook HMAC secret"))?;
                mac.update(&body_bytes);
                let sig = hex::encode(mac.finalize().into_bytes());
                req = req.header("X-Lascito-Signature", format!("sha256={sig}"));
            }

            let resp = req.send().await?;
            if !resp.status().is_success() {
                bail!("webhook returned HTTP {}", resp.status());
            }
        }
        ChannelKind::AppriseApi => {
            let endpoint = normalize_url(cfg.endpoint_url.as_deref().unwrap_or(""), None)?;
            let notify_type = cfg
                .notify_type
                .as_deref()
                .map(str::trim)
                .filter(|s| matches!(*s, "info" | "success" | "warning" | "failure"))
                .unwrap_or(payload.severity);
            let body_text = if let Some(ref c_url) = payload.checkin_url {
                format!("{}\n\n{c_url}", payload.message)
            } else {
                payload.message.clone()
            };
            let mut body = json!({
                "title": payload.title,
                "body": body_text,
                "type": notify_type,
            });
            if let Some(urls) = cfg.urls.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body["urls"] = json!(urls);
            }
            if let Some(tag) = cfg.tag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                body["tag"] = json!(tag);
            }
            let resp = client.post(endpoint).json(&body).send().await?;
            if !resp.status().is_success() {
                bail!("apprise_api returned HTTP {}", resp.status());
            }
        }
    }

    Ok(())
}

/// Dispatches `payload` to all enabled notification channels subscribed to `payload.event`.
/// Errors are strictly isolated per channel so one failing provider never blocks others or the scheduler.
pub async fn dispatch_channels(
    pool: &SqlitePool,
    master_key: &SecretKey,
    payload: &NotificationPayload,
) -> usize {
    let rows = match sqlx::query(
        "SELECT id, name, kind, config_enc, events_json
         FROM notification_channels
         WHERE enabled = 1",
    )
    .fetch_all(pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(error = ?e, "failed to load notification channels");
            return 0;
        }
    };

    let event_key = payload.event.as_str();
    let mut delivered = 0usize;
    for r in rows {
        let id: String = r.get("id");
        let name: String = r.get("name");
        let kind_s: String = r.get("kind");
        let events: Vec<String> = serde_json::from_str(&r.get::<String, _>("events_json"))
            .unwrap_or_else(|_| ALL_EVENTS.iter().map(|s| (*s).to_string()).collect());
        if !events.iter().any(|e| e == event_key) {
            continue;
        }
        let Some(kind) = ChannelKind::parse(&kind_s) else {
            continue;
        };
        let enc: String = r.get("config_enc");
        let cfg = match decrypt_channel_config(master_key, &id, &enc) {
            Ok(c) => c,
            Err(e) => {
                warn!(channel_id = %id, error = ?e, "failed to decrypt notification channel config");
                continue;
            }
        };
        match send_channel_notification(kind, &cfg, payload).await {
            Ok(()) => {
                delivered += 1;
            }
            Err(e) => {
                let err_s = e.to_string();
                warn!(channel_id = %id, channel_name = %name, kind = %kind_s, error = %err_s, "notification channel dispatch failed");
                let _ = sqlx::query("UPDATE notification_channels SET last_error = ? WHERE id = ?")
                    .bind(err_s)
                    .bind(&id)
                    .execute(pool)
                    .await;
            }
        }
    }
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ntfy_titles_with_rfc2047_when_non_ascii() {
        assert_eq!(encode_rfc2047_header("Lascito Test"), "Lascito Test");
        let utf8 = encode_rfc2047_header("Lascito — Vérification 🔐 日本語");
        assert!(utf8.starts_with("=?UTF-8?B?") && utf8.ends_with("?="));
        assert!(HeaderValue::from_str(&utf8).is_ok());

        let inner = &utf8["=?UTF-8?B?".len()..utf8.len() - 2];
        let decoded = String::from_utf8(B64_STD.decode(inner).unwrap()).unwrap();
        assert_eq!(decoded, "Lascito — Vérification 🔐 日本語");
    }

    #[test]
    fn sanitizes_ntfy_action_labels_to_safe_ascii() {
        assert_eq!(
            sanitize_ntfy_action_label("Confermo, che sto bene;\nOK"),
            "Confermo che sto bene OK"
        );
        assert_eq!(sanitize_ntfy_action_label("确认我很好"), "Check in");
    }
}
