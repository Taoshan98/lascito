use axum::extract::{Multipart, Path, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{now_utc, require_not_locked, require_session, require_session_csrf, AppState};
use crate::auth::hash_password;
use crate::crypto::envelope::{
    unwrap_dek_tier1, wrap_dek_tier1, wrap_dek_tier2, KeyEnvelope, SecurityTier,
};
use crate::crypto::{
    b64url_encode, decrypt_db_field, decrypt_item_field, encrypt_db_field, encrypt_item_field,
    random_bytes, random_token_b64url, sha256_hex, SecretKey,
};
use crate::error::{AppError, AppResult};
use crate::i18n::SupportedLocale;
use crate::state_machine::append_audit;

pub async fn list(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let rows = sqlx::query(
        "SELECT r.id, r.name, r.email, r.locale, r.security_tier, r.delivery_mode,
                r.delivery_delay_days, r.status, r.deliver_after_at, r.delivered_at,
                r.key_envelope_json, r.created_at, r.updated_at,
                (SELECT COUNT(*) FROM envelope_items e WHERE e.recipient_id = r.id) AS item_count,
                (SELECT COUNT(*) FROM shared_group_assignments a
                 JOIN shared_groups g ON g.id = a.shared_group_id
                 WHERE a.recipient_id = r.id
                   AND r.status NOT IN ('delivered', 'disabled')
                   AND (a.synced_revision < g.current_revision OR a.item_id IS NULL)) AS pending_shared_count
         FROM recipients r ORDER BY r.created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    let recipients: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let env_str: String = r.get("key_envelope_json");
            let env_val: Value = serde_json::from_str(&env_str).unwrap_or_else(|_| json!({}));
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "email": r.get::<String, _>("email"),
                "locale": r.get::<String, _>("locale"),
                "security_tier": r.get::<String, _>("security_tier"),
                "delivery_mode": r.get::<String, _>("delivery_mode"),
                "delivery_delay_days": r.get::<i64, _>("delivery_delay_days"),
                "status": r.get::<String, _>("status"),
                "deliver_after_at": r.get::<Option<i64>, _>("deliver_after_at"),
                "delivered_at": r.get::<Option<i64>, _>("delivered_at"),
                "item_count": r.get::<i64, _>("item_count"),
                "pending_shared_count": r.get::<i64, _>("pending_shared_count"),
                "has_pin": env_val.get("pin_hash").and_then(|v| v.as_str()).is_some(),
                "has_xwing_pubkey": env_val.get("public_key").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false),
                "has_wrapped_dek": env_val.get("wrapped_dek").and_then(|v| v.as_str()).map(|s| !s.is_empty()).unwrap_or(false),
                "created_at": r.get::<i64, _>("created_at"),
                "updated_at": r.get::<i64, _>("updated_at"),
            })
        })
        .collect();

    Ok(Json(json!({ "recipients": recipients })))
}

#[derive(Deserialize)]
pub struct CreateRecipientReq {
    pub id: Option<String>,
    pub name: String,
    pub email: String,
    pub locale: Option<String>,
    pub security_tier: String,
    pub delivery_mode: Option<String>,
    pub delivery_delay_days: Option<i64>,
    pub intro_message: Option<String>,
    /// Optional soft PIN for Tier 1 (`silent_link`).
    pub soft_pin: Option<String>,
    /// Optional reminder hint for Tier 2 (`split_channel`).
    pub part_b_hint: Option<String>,
    /// Required for Tier 3 client-side E2EE (`e2ee_passphrase`) and Tier 4 (`shamir_threshold`).
    pub key_envelope: Option<KeyEnvelope>,
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<CreateRecipientReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let name = req.name.trim();
    let email = req.email.trim();
    if name.is_empty() || !email.contains('@') {
        return Err(AppError::bad_request("valid name and email are required"));
    }
    let tier = SecurityTier::parse(&req.security_tier)
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    let locale = req
        .locale
        .as_deref()
        .and_then(SupportedLocale::parse)
        .unwrap_or(SupportedLocale::It)
        .as_str();
    let delivery_mode = match req.delivery_mode.as_deref() {
        Some("email_direct") if tier == SecurityTier::SilentLink => "email_direct",
        _ => "portal",
    };
    let delay = req.delivery_delay_days.unwrap_or(0).clamp(0, 365);

    let id = req
        .id
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let now = now_utc();

    let mut split_part_a_out: Option<String> = None;
    let mut split_part_b_out: Option<String> = None;
    let mut split_part_a_enc: Option<String> = None;
    let mut intro_enc: Option<String> = None;
    let mut initial_status = "active";

    let env_json = match tier {
        SecurityTier::SilentLink => {
            let dek = SecretKey::generate();
            let pin_hash = match req
                .soft_pin
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(pin) => Some(hash_password(pin)?),
                None => None,
            };
            let env = wrap_dek_tier1(&state.master_key, &id, &dek, pin_hash)?;
            if let Some(intro) = req.intro_message.as_deref().filter(|s| !s.is_empty()) {
                intro_enc = Some(encrypt_item_field(&dek, &id, "intro", intro.as_bytes())?);
            }
            serde_json::to_string(&env).map_err(|e| AppError::internal(anyhow::Error::new(e)))?
        }
        SecurityTier::SplitChannel => {
            let dek = SecretKey::generate();
            let part_a = random_bytes::<32>();
            let part_b = random_bytes::<32>();
            let part_a_b64 = b64url_encode(&part_a);
            let part_b_b64 = b64url_encode(&part_b);
            let env = wrap_dek_tier2(&part_a, &part_b, &id, &dek, req.part_b_hint.clone())?;
            if let Some(intro) = req.intro_message.as_deref().filter(|s| !s.is_empty()) {
                intro_enc = Some(encrypt_item_field(&dek, &id, "intro", intro.as_bytes())?);
            }
            // Encrypt part_a under server master key so scheduler can place it into the email #fragment.
            // part_b is NEVER persisted on the server!
            split_part_a_enc = Some(encrypt_db_field(
                &state.master_key,
                &format!("recipient:split_a:{}", id),
                part_a_b64.as_bytes(),
            )?);
            split_part_a_out = Some(part_a_b64);
            split_part_b_out = Some(part_b_b64);
            serde_json::to_string(&env).map_err(|e| AppError::internal(anyhow::Error::new(e)))?
        }
        SecurityTier::E2eePassphrase => {
            let parsed = req.key_envelope.ok_or_else(|| {
                AppError::bad_request("client-generated key_envelope required for e2ee_passphrase")
            })?;
            if !matches!(parsed, KeyEnvelope::E2eePassphrase { .. }) {
                return Err(AppError::bad_request("expected e2ee_passphrase envelope"));
            }
            if let Some(intro) = req.intro_message.as_deref().filter(|s| !s.is_empty()) {
                intro_enc = Some(intro.to_string()); // Already client-encrypted JSON
            }
            serde_json::to_string(&parsed).map_err(|e| AppError::internal(anyhow::Error::new(e)))?
        }
        SecurityTier::E2eeInviteXwing => {
            initial_status = "pending_invite";
            let placeholder = KeyEnvelope::E2eeInviteXwing {
                v: 1,
                kem: "ml_kem768_x25519".to_string(),
                public_key: String::new(),
                mode: Some("per_item".to_string()),
                kem_ciphertext: None,
                salt: None,
                nonce: None,
                wrapped_dek: None,
                encrypted_seed_backup: None,
            };
            serde_json::to_string(&placeholder)
                .map_err(|e| AppError::internal(anyhow::Error::new(e)))?
        }
        SecurityTier::ShamirThreshold => {
            let parsed = req.key_envelope.ok_or_else(|| {
                AppError::bad_request("client-generated key_envelope required for shamir_threshold")
            })?;
            match &parsed {
                KeyEnvelope::ShamirThreshold {
                    v,
                    threshold,
                    total_shares,
                    field,
                    share_hints,
                    ..
                } => {
                    if *v != 1 {
                        return Err(AppError::bad_request("unsupported shamir envelope version"));
                    }
                    if field != "gf256" {
                        return Err(AppError::bad_request("shamir field must be gf256"));
                    }
                    if *threshold < 2 || *threshold > *total_shares || *total_shares > 10 {
                        return Err(AppError::bad_request(
                            "shamir threshold must satisfy 2 <= K <= N <= 10",
                        ));
                    }
                    if share_hints.len() > *total_shares as usize {
                        return Err(AppError::bad_request(
                            "share_hints length cannot exceed total_shares",
                        ));
                    }
                }
                _ => {
                    return Err(AppError::bad_request("expected shamir_threshold envelope"));
                }
            }
            if let Some(intro) = req.intro_message.as_deref().filter(|s| !s.is_empty()) {
                intro_enc = Some(intro.to_string());
            }
            serde_json::to_string(&parsed).map_err(|e| AppError::internal(anyhow::Error::new(e)))?
        }
    };

    sqlx::query(
        "INSERT INTO recipients
         (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days,
          key_envelope_json, split_part_a_enc, intro_message_enc, status, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(name)
    .bind(email)
    .bind(locale)
    .bind(tier.as_str())
    .bind(delivery_mode)
    .bind(delay)
    .bind(env_json)
    .bind(split_part_a_enc)
    .bind(intro_enc)
    .bind(initial_status)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "recipient",
        "created",
        "owner",
        Some(json!({ "recipient_id": id, "tier": tier.as_str() })),
        now,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "id": id,
        "status": initial_status,
        "split_part_a": split_part_a_out,
        "split_part_b": split_part_b_out,
    })))
}

pub async fn get_one(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let row = sqlx::query(
        "SELECT id, name, email, locale, security_tier, delivery_mode, delivery_delay_days,
                key_envelope_json, split_part_a_enc, intro_message_enc, status, deliver_after_at, delivered_at, created_at, updated_at
         FROM recipients WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;

    let tier_s: String = row.get("security_tier");
    let tier = SecurityTier::parse(&tier_s)?;
    let env_s: String = row.get("key_envelope_json");
    let env: KeyEnvelope =
        serde_json::from_str(&env_s).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let mut tier2_unlocked = false;
    let editor_dek = if tier == SecurityTier::SilentLink {
        Some(unwrap_dek_tier1(&state.master_key, &id, &env)?)
    } else if tier == SecurityTier::SplitChannel {
        if let Some(pb_hdr) = headers
            .get("x-part-b")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let part_a_enc: String = row
                .get::<Option<String>, _>("split_part_a_enc")
                .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
            let part_a_b64 = String::from_utf8(decrypt_db_field(
                &state.master_key,
                &format!("recipient:split_a:{}", id),
                &part_a_enc,
            )?)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let dek = crate::crypto::envelope::unwrap_dek_tier2(
                &crate::crypto::b64url_decode(&part_a_b64)?,
                &crate::crypto::b64url_decode(pb_hdr)?,
                &id,
                &env,
            )
            .map_err(|_| AppError::bad_request("invalid split_part_b"))?;
            tier2_unlocked = true;
            Some(dek)
        } else {
            None
        }
    } else {
        None
    };

    let intro_enc: Option<String> = row.get("intro_message_enc");
    let intro_message = match (intro_enc, &editor_dek) {
        (Some(enc), Some(dek)) => decrypt_item_field(dek, &id, "intro", &enc)
            .ok()
            .and_then(|b| String::from_utf8(b).ok()),
        (Some(enc), None) => Some(enc),
        _ => None,
    };

    let now = now_utc();
    let active_portal_tokens: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM delivery_tokens
         WHERE recipient_id = ?
           AND purpose IN ('portal_live', 'portal_preview', 'portal_simulation')
           AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(&id)
    .bind(now)
    .fetch_one(&state.pool)
    .await?;

    let item_rows = sqlx::query(
        "SELECT e.id, e.item_type, e.sort_order, e.title_enc, e.payload_enc, e.blob_id,
                e.include_in_email, e.is_client_encrypted, e.created_at, e.updated_at,
                b.content_type, b.plaintext_size, b.encrypted_size, b.original_name_enc,
                a.shared_group_id, a.synced_revision,
                g.current_revision, g.show_co_recipients
         FROM envelope_items e
         LEFT JOIN blobs b ON b.id = e.blob_id
         LEFT JOIN shared_group_assignments a ON a.item_id = e.id AND a.recipient_id = e.recipient_id
         LEFT JOIN shared_groups g ON g.id = a.shared_group_id
         WHERE e.recipient_id = ?
         ORDER BY e.sort_order ASC, e.created_at ASC",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?;

    let mut group_counts: std::collections::HashMap<String, (i64, i64)> =
        std::collections::HashMap::new();
    let sg_stats = sqlx::query(
        "SELECT a.shared_group_id,
                COUNT(*) AS member_count,
                SUM(CASE WHEN r.status NOT IN ('delivered', 'disabled')
                              AND (a.synced_revision < g.current_revision OR a.item_id IS NULL)
                         THEN 1 ELSE 0 END) AS pending_count
         FROM shared_group_assignments a
         JOIN shared_groups g ON g.id = a.shared_group_id
         JOIN recipients r ON r.id = a.recipient_id
         GROUP BY a.shared_group_id",
    )
    .fetch_all(&state.pool)
    .await?;
    for sr in sg_stats {
        group_counts.insert(
            sr.get::<String, _>("shared_group_id"),
            (
                sr.get::<i64, _>("member_count"),
                sr.get::<Option<i64>, _>("pending_count").unwrap_or(0),
            ),
        );
    }

    let mut items = Vec::with_capacity(item_rows.len());
    for ir in item_rows {
        let iid: String = ir.get("id");
        let title_enc: String = ir.get("title_enc");
        let payload_enc: String = ir.get("payload_enc");
        let is_cli: i64 = ir.get("is_client_encrypted");
        let shared_group = ir.get::<Option<String>, _>("shared_group_id").map(|gid| {
            let synced_rev = ir.get::<Option<i64>, _>("synced_revision").unwrap_or(0);
            let current_rev = ir.get::<Option<i64>, _>("current_revision").unwrap_or(1);
            let show_co = ir.get::<Option<i64>, _>("show_co_recipients").unwrap_or(0) != 0;
            let (member_count, pending_count) = group_counts.get(&gid).copied().unwrap_or((1, 0));
            json!({
                "id": gid,
                "synced_revision": synced_rev,
                "current_revision": current_rev,
                "show_co_recipients": show_co,
                "member_count": member_count,
                "pending_count": pending_count,
                "pending": synced_rev < current_rev,
            })
        });

        let (title, payload): (Value, Value) = if let Some(ref dek) = editor_dek {
            if is_cli == 0 {
                let t = decrypt_item_field(dek, &id, &format!("{}:title", iid), &title_enc)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default();
                let p_str = decrypt_item_field(dek, &id, &iid, &payload_enc)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| "{}".to_string());
                let p = serde_json::from_str(&p_str).unwrap_or_else(|_| json!({ "raw": p_str }));
                (json!(t), p)
            } else {
                (json!(title_enc), json!(payload_enc))
            }
        } else {
            (json!(title_enc), json!(payload_enc))
        };

        items.push(json!({
            "id": iid,
            "item_type": ir.get::<String, _>("item_type"),
            "sort_order": ir.get::<i64, _>("sort_order"),
            "title": title,
            "payload": payload,
            "blob_id": ir.get::<Option<String>, _>("blob_id"),
            "content_type": ir.get::<Option<String>, _>("content_type"),
            "plaintext_size": ir.get::<Option<i64>, _>("plaintext_size"),
            "encrypted_size": ir.get::<Option<i64>, _>("encrypted_size"),
            "include_in_email": ir.get::<i64, _>("include_in_email") != 0,
            "is_client_encrypted": is_cli != 0,
            "shared_group": shared_group,
            "created_at": ir.get::<i64, _>("created_at"),
            "updated_at": ir.get::<i64, _>("updated_at"),
        }));
    }

    Ok(Json(json!({
        "recipient": {
            "id": id,
            "name": row.get::<String, _>("name"),
            "email": row.get::<String, _>("email"),
            "locale": row.get::<String, _>("locale"),
            "security_tier": tier_s,
            "delivery_mode": row.get::<String, _>("delivery_mode"),
            "delivery_delay_days": row.get::<i64, _>("delivery_delay_days"),
            "status": row.get::<String, _>("status"),
            "deliver_after_at": row.get::<Option<i64>, _>("deliver_after_at"),
            "delivered_at": row.get::<Option<i64>, _>("delivered_at"),
            "key_envelope": env.redacted_for_portal(),
            "has_pin": env.has_soft_pin(),
            "tier2_unlocked": tier2_unlocked,
            "active_portal_tokens": active_portal_tokens,
            "intro_message": intro_message,
            "created_at": row.get::<i64, _>("created_at"),
            "updated_at": row.get::<i64, _>("updated_at"),
        },
        "items": items,
    })))
}

#[derive(Deserialize)]
pub struct UpdateRecipientReq {
    pub name: Option<String>,
    pub email: Option<String>,
    pub locale: Option<String>,
    pub delivery_mode: Option<String>,
    pub delivery_delay_days: Option<i64>,
    pub status: Option<String>,
    pub intro_message: Option<String>,
    /// Optional soft PIN update for Tier 1 (`Some("")` removes the PIN).
    pub soft_pin: Option<String>,
    /// Transiently required only if updating `intro_message` on a Tier 2 recipient.
    pub split_part_b: Option<String>,
    pub key_envelope: Option<KeyEnvelope>,
}

pub async fn update(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateRecipientReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let row = sqlx::query(
        "SELECT name, email, locale, security_tier, delivery_mode, delivery_delay_days, status,
                key_envelope_json, split_part_a_enc, intro_message_enc
         FROM recipients WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;

    let name = req.name.unwrap_or_else(|| row.get("name"));
    let email = req.email.unwrap_or_else(|| row.get("email"));
    let locale = req.locale.unwrap_or_else(|| row.get("locale"));
    let validated_locale = SupportedLocale::parse(&locale)
        .ok_or_else(|| AppError::bad_request(format!("unsupported locale: {}", locale)))?
        .as_str();
    let tier_s: String = row.get("security_tier");
    let tier = SecurityTier::parse(&tier_s)?;
    let delivery_mode = match req.delivery_mode.as_deref() {
        Some("email_direct") if tier == SecurityTier::SilentLink => "email_direct".to_string(),
        Some(_) => "portal".to_string(),
        None => row.get("delivery_mode"),
    };
    let delay = req
        .delivery_delay_days
        .unwrap_or_else(|| row.get("delivery_delay_days"))
        .clamp(0, 365);
    let mut status: String = req.status.unwrap_or_else(|| row.get("status"));
    if !matches!(status.as_str(), "active" | "pending_invite" | "disabled") {
        status = row.get("status");
    }

    let mut env_json: String = row.get("key_envelope_json");
    if let Some(parsed) = req.key_envelope {
        if matches!(
            &parsed,
            KeyEnvelope::E2eeInviteXwing {
                wrapped_dek: Some(_),
                ..
            }
        ) || matches!(
            &parsed,
            KeyEnvelope::E2eeInviteXwing {
                mode: Some(m),
                public_key,
                ..
            } if m == "per_item" && !public_key.is_empty()
        ) {
            status = "active".to_string();
        }
        env_json = serde_json::to_string(&parsed)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    }

    // Update optional soft PIN on Tier 1 (`silent_link`).
    if let Some(pin_raw) = req.soft_pin.as_deref() {
        if tier != SecurityTier::SilentLink {
            return Err(AppError::bad_request(
                "soft_pin applies only to silent_link recipients",
            ));
        }
        let mut parsed: KeyEnvelope = serde_json::from_str(&env_json)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
        if let KeyEnvelope::SilentLink { pin_hash, .. } = &mut parsed {
            let trimmed = pin_raw.trim();
            *pin_hash = if trimmed.is_empty() {
                None
            } else {
                Some(hash_password(trimmed)?)
            };
        }
        env_json = serde_json::to_string(&parsed)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    }

    // Update optional intro_message (encrypted per-tier).
    let mut intro_enc: Option<String> = row.get("intro_message_enc");
    if let Some(intro_raw) = req.intro_message {
        let trimmed = intro_raw.trim();
        if trimmed.is_empty() {
            intro_enc = None;
        } else if tier.is_client_e2ee() {
            intro_enc = Some(intro_raw); // Already client-encrypted JSON
        } else if tier == SecurityTier::SilentLink {
            let parsed: KeyEnvelope = serde_json::from_str(&env_json)
                .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let dek = unwrap_dek_tier1(&state.master_key, &id, &parsed)?;
            intro_enc = Some(encrypt_item_field(&dek, &id, "intro", trimmed.as_bytes())?);
        } else {
            let part_a_enc: String = row
                .get::<Option<String>, _>("split_part_a_enc")
                .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
            let part_a_b64 = String::from_utf8(decrypt_db_field(
                &state.master_key,
                &format!("recipient:split_a:{}", id),
                &part_a_enc,
            )?)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let pb = req
                .split_part_b
                .as_deref()
                .or_else(|| headers.get("x-part-b").and_then(|v| v.to_str().ok()))
                .ok_or_else(|| {
                    AppError::bad_request("split_part_b required to update Tier 2 intro message")
                })?;
            let parsed: KeyEnvelope = serde_json::from_str(&env_json)
                .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let dek = crate::crypto::envelope::unwrap_dek_tier2(
                &crate::crypto::b64url_decode(&part_a_b64)?,
                &crate::crypto::b64url_decode(pb.trim())?,
                &id,
                &parsed,
            )
            .map_err(|_| AppError::bad_request("invalid split_part_b"))?;
            intro_enc = Some(encrypt_item_field(&dek, &id, "intro", trimmed.as_bytes())?);
        }
    }

    let now = now_utc();
    sqlx::query(
        "UPDATE recipients
         SET name = ?, email = ?, locale = ?, delivery_mode = ?, delivery_delay_days = ?,
             status = ?, key_envelope_json = ?, intro_message_enc = ?, updated_at = ?
         WHERE id = ?",
    )
    .bind(name.trim())
    .bind(email.trim())
    .bind(validated_locale)
    .bind(delivery_mode)
    .bind(delay)
    .bind(status)
    .bind(env_json)
    .bind(intro_enc)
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

    let blob_keys: Vec<(String, String)> = sqlx::query(
        "SELECT b.id, b.storage_key FROM blobs b
         JOIN envelope_items e ON e.blob_id = b.id
         WHERE e.recipient_id = ?",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await?
    .into_iter()
    .map(|r| (r.get("id"), r.get("storage_key")))
    .collect();

    sqlx::query("DELETE FROM recipients WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;

    // Clean up any shared_groups left without assignments after cascade delete.
    let _ = sqlx::query(
        "DELETE FROM shared_groups
         WHERE NOT EXISTS (
             SELECT 1 FROM shared_group_assignments a WHERE a.shared_group_id = shared_groups.id
         )",
    )
    .execute(&state.pool)
    .await;

    for (bid, sk) in blob_keys {
        let _ = state.store.delete(&sk).await;
        crate::storage::s3::spawn_delete_mirrored_blob(
            state.pool.clone(),
            state.master_key.clone(),
            sk,
        );
        let _ = sqlx::query("DELETE FROM blobs WHERE id = ?")
            .bind(bid)
            .execute(&state.pool)
            .await;
    }

    append_audit(
        &state.pool,
        "recipient",
        "deleted",
        "owner",
        Some(json!({ "recipient_id": id })),
        now_utc(),
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct CreateItemReq {
    pub id: Option<String>,
    pub item_type: String,
    pub title: String,
    pub payload: Value,
    pub include_in_email: Option<bool>,
    pub is_client_encrypted: Option<bool>,
    /// Required when creating Tier 2 server-encrypted items without storing `part_b`.
    pub split_part_b: Option<String>,
}

pub async fn create_item(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
    Json(req): Json<CreateItemReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    if !matches!(req.item_type.as_str(), "letter" | "external_ref") {
        return Err(AppError::bad_request(
            "item_type must be letter or external_ref (use /media for managed_media)",
        ));
    }

    let r_row = sqlx::query(
        "SELECT security_tier, key_envelope_json, split_part_a_enc FROM recipients WHERE id = ?",
    )
    .bind(&recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;

    let tier = SecurityTier::parse(&r_row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let item_id = req
        .id
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let sort_order: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM envelope_items WHERE recipient_id = ?",
    )
    .bind(&recipient_id)
    .fetch_one(&state.pool)
    .await?;

    let include_in_email =
        if tier == SecurityTier::SilentLink && req.include_in_email.unwrap_or(false) {
            1
        } else {
            0
        };

    let (title_enc, payload_enc, is_cli) = if tier.is_client_e2ee() {
        let p_str = match req.payload {
            Value::String(s) => s,
            other => other.to_string(),
        };
        (req.title, p_str, 1)
    } else if tier == SecurityTier::SilentLink {
        let dek = unwrap_dek_tier1(&state.master_key, &recipient_id, &env)?;
        let t_enc = encrypt_item_field(
            &dek,
            &recipient_id,
            &format!("{}:title", item_id),
            req.title.as_bytes(),
        )?;
        let p_enc = encrypt_item_field(
            &dek,
            &recipient_id,
            &item_id,
            req.payload.to_string().as_bytes(),
        )?;
        (t_enc, p_enc, 0)
    } else {
        // Split-channel Tier 2: either client already encrypted OR owner passed part_b transiently
        if req.is_client_encrypted.unwrap_or(false) {
            let p_str = match req.payload {
                Value::String(s) => s,
                other => other.to_string(),
            };
            (req.title, p_str, 1)
        } else {
            let part_a_enc: String = r_row
                .get::<Option<String>, _>("split_part_a_enc")
                .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
            let part_a_b64 = String::from_utf8(decrypt_db_field(
                &state.master_key,
                &format!("recipient:split_a:{}", recipient_id),
                &part_a_enc,
            )?)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let part_b_b64 = req.split_part_b.as_deref().ok_or_else(|| {
                AppError::bad_request("split_part_b required to encrypt Tier 2 item")
            })?;
            let part_a = crate::crypto::b64url_decode(&part_a_b64)?;
            let part_b = crate::crypto::b64url_decode(part_b_b64)?;
            let dek =
                crate::crypto::envelope::unwrap_dek_tier2(&part_a, &part_b, &recipient_id, &env)
                    .map_err(|_| AppError::bad_request("invalid split_part_b"))?;
            let t_enc = encrypt_item_field(
                &dek,
                &recipient_id,
                &format!("{}:title", item_id),
                req.title.as_bytes(),
            )?;
            let p_enc = encrypt_item_field(
                &dek,
                &recipient_id,
                &item_id,
                req.payload.to_string().as_bytes(),
            )?;
            (t_enc, p_enc, 0)
        }
    };

    let now = now_utc();
    sqlx::query(
        "INSERT INTO envelope_items
         (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&item_id)
    .bind(&recipient_id)
    .bind(&req.item_type)
    .bind(sort_order)
    .bind(title_enc)
    .bind(payload_enc)
    .bind(include_in_email)
    .bind(is_cli)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    Ok(Json(
        json!({ "ok": true, "id": item_id, "sort_order": sort_order }),
    ))
}

#[derive(Deserialize)]
pub struct UpdateItemReq {
    pub title: String,
    pub payload: Value,
    pub include_in_email: Option<bool>,
    pub split_part_b: Option<String>,
}

pub async fn update_item(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((recipient_id, item_id)): Path<(String, String)>,
    Json(req): Json<UpdateItemReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let r_row = sqlx::query(
        "SELECT security_tier, key_envelope_json, split_part_a_enc FROM recipients WHERE id = ?",
    )
    .bind(&recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;
    let tier = SecurityTier::parse(&r_row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let (t_enc, p_enc) = if tier.is_client_e2ee() {
        let p_str = match req.payload {
            Value::String(s) => s,
            other => other.to_string(),
        };
        (req.title, p_str)
    } else if tier == SecurityTier::SilentLink {
        let dek = unwrap_dek_tier1(&state.master_key, &recipient_id, &env)?;
        (
            encrypt_item_field(
                &dek,
                &recipient_id,
                &format!("{}:title", item_id),
                req.title.as_bytes(),
            )?,
            encrypt_item_field(
                &dek,
                &recipient_id,
                &item_id,
                req.payload.to_string().as_bytes(),
            )?,
        )
    } else {
        let part_a_enc: String = r_row
            .get::<Option<String>, _>("split_part_a_enc")
            .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
        let part_a_b64 = String::from_utf8(decrypt_db_field(
            &state.master_key,
            &format!("recipient:split_a:{}", recipient_id),
            &part_a_enc,
        )?)
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
        let part_b_b64 = req
            .split_part_b
            .as_deref()
            .ok_or_else(|| AppError::bad_request("split_part_b required"))?;
        let dek = crate::crypto::envelope::unwrap_dek_tier2(
            &crate::crypto::b64url_decode(&part_a_b64)?,
            &crate::crypto::b64url_decode(part_b_b64)?,
            &recipient_id,
            &env,
        )
        .map_err(|_| AppError::bad_request("invalid split_part_b"))?;
        (
            encrypt_item_field(
                &dek,
                &recipient_id,
                &format!("{}:title", item_id),
                req.title.as_bytes(),
            )?,
            encrypt_item_field(
                &dek,
                &recipient_id,
                &item_id,
                req.payload.to_string().as_bytes(),
            )?,
        )
    };

    let inc = if tier == SecurityTier::SilentLink && req.include_in_email.unwrap_or(false) {
        1
    } else {
        0
    };

    sqlx::query(
        "UPDATE envelope_items
         SET title_enc = ?, payload_enc = ?, include_in_email = ?, updated_at = ?
         WHERE id = ? AND recipient_id = ?",
    )
    .bind(t_enc)
    .bind(p_enc)
    .bind(inc)
    .bind(now_utc())
    .bind(&item_id)
    .bind(&recipient_id)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_item(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((recipient_id, item_id)): Path<(String, String)>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let blob_row = sqlx::query(
        "SELECT b.id, b.storage_key FROM blobs b
         JOIN envelope_items e ON e.blob_id = b.id
         WHERE e.id = ? AND e.recipient_id = ?",
    )
    .bind(&item_id)
    .bind(&recipient_id)
    .fetch_optional(&state.pool)
    .await?;

    sqlx::query("DELETE FROM envelope_items WHERE id = ? AND recipient_id = ?")
        .bind(&item_id)
        .bind(&recipient_id)
        .execute(&state.pool)
        .await?;

    if let Some(br) = blob_row {
        let bid: String = br.get("id");
        let sk: String = br.get("storage_key");
        let _ = state.store.delete(&sk).await;
        crate::storage::s3::spawn_delete_mirrored_blob(
            state.pool.clone(),
            state.master_key.clone(),
            sk,
        );
        let _ = sqlx::query("DELETE FROM blobs WHERE id = ?")
            .bind(bid)
            .execute(&state.pool)
            .await;
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ReorderReq {
    pub item_ids: Vec<String>,
}

pub async fn reorder_items(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
    Json(req): Json<ReorderReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    for (idx, iid) in req.item_ids.iter().enumerate() {
        sqlx::query(
            "UPDATE envelope_items SET sort_order = ?, updated_at = ? WHERE id = ? AND recipient_id = ?",
        )
        .bind(idx as i64)
        .bind(now_utc())
        .bind(iid)
        .bind(&recipient_id)
        .execute(&state.pool)
        .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// Constant-RAM streaming multipart upload for `managed_media`.
/// Fields (place metadata fields before `file`): `item_id`, `title`, `content_type`,
/// `original_name`, `client_encrypted` (`"true"`/`"false"`), `split_part_b` (or `X-Part-B` header),
/// optional `payload` (for per-item Tier 3b X-Wing key wrapper), and `file`.
pub async fn upload_media(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
    mut multipart: Multipart,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let r_row = sqlx::query(
        "SELECT security_tier, key_envelope_json, split_part_a_enc FROM recipients WHERE id = ?",
    )
    .bind(&recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("recipient not found"))?;
    let tier = SecurityTier::parse(&r_row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let mut stored_blob: Option<crate::storage::StoredBlob> = None;
    let mut streamed_is_cli = false;
    let mut streamed_item_id: Option<String> = None;
    let mut streamed_dek: Option<SecretKey> = None;

    let mut filename = "attachment.bin".to_string();
    let mut filename_explicit = false;
    let mut content_type = "application/octet-stream".to_string();
    let mut content_type_explicit = false;
    let mut title: Option<String> = None;
    let mut payload_override: Option<String> = None;
    let mut item_id: Option<String> = None;
    let mut replace_item_id: Option<String> = None;
    let mut client_encrypted = false;
    let mut split_part_b: Option<String> = headers
        .get("x-part-b")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| AppError::bad_request(format!("multipart error: {}", e)))?
    {
        match field.name() {
            Some("file") => {
                if stored_blob.is_some() {
                    return Err(AppError::bad_request("multiple file fields not allowed"));
                }
                if !filename_explicit {
                    if let Some(name) = field.file_name() {
                        filename = name.to_string();
                    }
                }
                if !content_type_explicit {
                    if let Some(ct) = field.content_type() {
                        content_type = ct.to_string();
                    }
                }
                let resolved_id = item_id
                    .clone()
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                let is_cli = tier.is_client_e2ee() || client_encrypted;

                let stored = if is_cli {
                    state.store.put_raw_lsct_stream(field).await.map_err(|e| {
                        AppError::bad_request(format!("invalid client-encrypted LSCT blob: {}", e))
                    })?
                } else {
                    let dek = if tier == SecurityTier::SilentLink {
                        unwrap_dek_tier1(&state.master_key, &recipient_id, &env)?
                    } else {
                        let part_a_enc: String = r_row
                            .get::<Option<String>, _>("split_part_a_enc")
                            .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
                        let part_a_b64 = String::from_utf8(decrypt_db_field(
                            &state.master_key,
                            &format!("recipient:split_a:{}", recipient_id),
                            &part_a_enc,
                        )?)
                        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
                        let pb = split_part_b.as_deref().ok_or_else(|| {
                            AppError::bad_request("split_part_b required for Tier 2 upload")
                        })?;
                        crate::crypto::envelope::unwrap_dek_tier2(
                            &crate::crypto::b64url_decode(&part_a_b64)?,
                            &crate::crypto::b64url_decode(pb)?,
                            &recipient_id,
                            &env,
                        )
                        .map_err(|_| AppError::bad_request("invalid split_part_b"))?
                    };
                    let blob = state
                        .store
                        .put_encrypted_stream(&dek, &recipient_id, &resolved_id, field)
                        .await
                        .map_err(|e| {
                            AppError::bad_request(format!("upload stream error: {}", e))
                        })?;
                    streamed_dek = Some(dek);
                    blob
                };

                streamed_is_cli = is_cli;
                streamed_item_id = Some(resolved_id);
                stored_blob = Some(stored);
            }
            Some("title") => {
                title = Some(field.text().await.unwrap_or_default());
            }
            Some("payload") => {
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty() {
                    payload_override = Some(s);
                }
            }
            Some("item_id") => {
                if stored_blob.is_some() {
                    return Err(AppError::bad_request(
                        "item_id field must precede file field",
                    ));
                }
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty()
                    && s.len() <= 64
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    item_id = Some(s);
                }
            }
            Some("replace_item_id") => {
                if stored_blob.is_some() {
                    return Err(AppError::bad_request(
                        "replace_item_id field must precede file field",
                    ));
                }
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty()
                    && s.len() <= 64
                    && s.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    replace_item_id = Some(s.clone());
                    item_id = Some(s);
                }
            }
            Some("content_type") => {
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty() {
                    content_type = s;
                    content_type_explicit = true;
                }
            }
            Some("original_name") => {
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty() {
                    filename = s;
                    filename_explicit = true;
                }
            }
            Some("client_encrypted") => {
                if stored_blob.is_some() {
                    return Err(AppError::bad_request(
                        "client_encrypted field must precede file field",
                    ));
                }
                let s = field.text().await.unwrap_or_default();
                client_encrypted = s == "true" || s == "1";
            }
            Some("split_part_b") => {
                let s = field.text().await.unwrap_or_default();
                if !s.is_empty() {
                    split_part_b = Some(s);
                }
            }
            _ => {}
        }
    }

    let stored = stored_blob.ok_or_else(|| AppError::bad_request("missing file field"))?;
    let item_id = streamed_item_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let title_str = title.unwrap_or_else(|| filename.clone());
    let blob_id = Uuid::new_v4().to_string();
    let now = now_utc();

    let (title_enc, payload_enc, orig_name_enc, is_cli) = if streamed_is_cli {
        let meta = payload_override.unwrap_or_else(|| {
            json!({ "filename": filename, "content_type": content_type }).to_string()
        });
        (title_str, meta, None, 1)
    } else {
        let dek = streamed_dek
            .ok_or_else(|| AppError::internal(anyhow::anyhow!("missing DEK after upload")))?;
        let t_enc = encrypt_item_field(
            &dek,
            &recipient_id,
            &format!("{}:title", item_id),
            title_str.as_bytes(),
        )?;
        let meta_json = json!({ "filename": filename, "content_type": content_type }).to_string();
        let p_enc = encrypt_item_field(&dek, &recipient_id, &item_id, meta_json.as_bytes())?;
        let n_enc = encrypt_item_field(
            &dek,
            &recipient_id,
            &format!("{}:name", item_id),
            filename.as_bytes(),
        )?;
        (t_enc, p_enc, Some(n_enc), 0)
    };

    let mut old_blob_to_delete: Option<(String, String)> = None;
    let db_res: Result<(), AppError> = async {
        sqlx::query(
            "INSERT INTO blobs
             (id, storage_backend, storage_key, original_name_enc, content_type, plaintext_size, encrypted_size, sha256_cipher, is_client_encrypted, created_at)
             VALUES (?, 'local_fs', ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&blob_id)
        .bind(&stored.storage_key)
        .bind(orig_name_enc)
        .bind(&content_type)
        .bind(stored.plaintext_size as i64)
        .bind(stored.encrypted_size as i64)
        .bind(&stored.sha256_cipher)
        .bind(is_cli)
        .bind(now)
        .execute(&state.pool)
        .await?;

        if let Some(ref rep_id) = replace_item_id {
            let rec_status: Option<String> =
                sqlx::query_scalar("SELECT status FROM recipients WHERE id = ?")
                    .bind(&recipient_id)
                    .fetch_optional(&state.pool)
                    .await?;
            if rec_status.as_deref() == Some("delivered") {
                return Err(AppError::conflict(
                    "cannot replace media for a delivered recipient",
                ));
            }
            let existing = sqlx::query(
                "SELECT e.blob_id, b.storage_key
                 FROM envelope_items e
                 LEFT JOIN blobs b ON b.id = e.blob_id
                 WHERE e.id = ? AND e.recipient_id = ?",
            )
            .bind(rep_id)
            .bind(&recipient_id)
            .fetch_optional(&state.pool)
            .await?;
            if let Some(ex) = existing {
                if let (Some(obid), Some(osk)) = (
                    ex.get::<Option<String>, _>("blob_id"),
                    ex.get::<Option<String>, _>("storage_key"),
                ) {
                    old_blob_to_delete = Some((obid, osk));
                }
                sqlx::query(
                    "UPDATE envelope_items
                     SET title_enc = ?, payload_enc = ?, blob_id = ?, include_in_email = 0, is_client_encrypted = ?, updated_at = ?
                     WHERE id = ? AND recipient_id = ?",
                )
                .bind(title_enc)
                .bind(payload_enc)
                .bind(&blob_id)
                .bind(is_cli)
                .bind(now)
                .bind(rep_id)
                .bind(&recipient_id)
                .execute(&state.pool)
                .await?;
            } else {
                let sort_order: i64 = sqlx::query_scalar(
                    "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM envelope_items WHERE recipient_id = ?",
                )
                .bind(&recipient_id)
                .fetch_one(&state.pool)
                .await?;
                sqlx::query(
                    "INSERT INTO envelope_items
                     (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
                     VALUES (?, ?, 'managed_media', ?, ?, ?, ?, 0, ?, ?, ?)",
                )
                .bind(&item_id)
                .bind(&recipient_id)
                .bind(sort_order)
                .bind(title_enc)
                .bind(payload_enc)
                .bind(&blob_id)
                .bind(is_cli)
                .bind(now)
                .bind(now)
                .execute(&state.pool)
                .await?;
            }
        } else {
            let sort_order: i64 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(sort_order) + 1, 0) FROM envelope_items WHERE recipient_id = ?",
            )
            .bind(&recipient_id)
            .fetch_one(&state.pool)
            .await?;

            sqlx::query(
                "INSERT INTO envelope_items
                 (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
                 VALUES (?, ?, 'managed_media', ?, ?, ?, ?, 0, ?, ?, ?)",
            )
            .bind(&item_id)
            .bind(&recipient_id)
            .bind(sort_order)
            .bind(title_enc)
            .bind(payload_enc)
            .bind(&blob_id)
            .bind(is_cli)
            .bind(now)
            .bind(now)
            .execute(&state.pool)
            .await?;
        }
        Ok(())
    }
    .await;

    if let Err(e) = db_res {
        let _ = state.store.delete(&stored.storage_key).await;
        let _ = sqlx::query("DELETE FROM blobs WHERE id = ?")
            .bind(&blob_id)
            .execute(&state.pool)
            .await;
        return Err(e);
    }

    if let Some((obid, osk)) = old_blob_to_delete {
        let _ = state.store.delete(&osk).await;
        crate::storage::s3::spawn_delete_mirrored_blob(
            state.pool.clone(),
            state.master_key.clone(),
            osk,
        );
        let _ = sqlx::query("DELETE FROM blobs WHERE id = ?")
            .bind(obid)
            .execute(&state.pool)
            .await;
    }

    crate::storage::s3::spawn_mirror_blob(
        state.pool.clone(),
        state.master_key.clone(),
        state.store.clone(),
        stored.storage_key.clone(),
        now,
    );

    Ok(Json(json!({
        "ok": true,
        "item_id": item_id,
        "blob_id": blob_id,
        "plaintext_size": stored.plaintext_size,
        "encrypted_size": stored.encrypted_size,
    })))
}

/// Admin-only streaming blob download for client-side cross-tier copy & sync.
/// For Tier 1 (and Tier 2 with valid `X-Part-B` header), streams decrypted plaintext bytes.
/// For client-encrypted blobs (Tier 3a/3b/4), streams the raw `LSCT` v1 ciphertext.
pub async fn download_item_blob(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path((recipient_id, item_id)): Path<(String, String)>,
) -> AppResult<axum::response::Response> {
    use axum::body::Body;
    use axum::http::{header, HeaderValue, StatusCode};
    use axum::response::Response;

    let _sess = require_session(&state, &jar).await?;
    let row = sqlx::query(
        "SELECT r.security_tier, r.key_envelope_json, r.split_part_a_enc,
                e.is_client_encrypted, b.storage_key, b.content_type, b.plaintext_size, b.encrypted_size
         FROM envelope_items e
         JOIN recipients r ON r.id = e.recipient_id
         JOIN blobs b ON b.id = e.blob_id
         WHERE e.id = ? AND e.recipient_id = ?",
    )
    .bind(&item_id)
    .bind(&recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("media item not found"))?;

    let tier = SecurityTier::parse(&row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let is_cli = row.get::<i64, _>("is_client_encrypted") != 0;
    let storage_key: String = row.get("storage_key");
    let content_type: String = row.get("content_type");
    let plaintext_size = row.get::<i64, _>("plaintext_size") as u64;
    let encrypted_size = row.get::<i64, _>("encrypted_size") as u64;

    if is_cli {
        let (tx, rx) = tokio::io::duplex(128 * 1024);
        let store = state.store.clone();
        let sk = storage_key.clone();
        tokio::spawn(async move {
            let mut w = tx;
            let _ = store
                .stream_raw_range_to(&sk, 0, encrypted_size, &mut w)
                .await;
        });
        let stream = tokio_util::io::ReaderStream::new(rx);
        let mut resp = Response::new(Body::from_stream(stream));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp.headers_mut().insert(
            "x-lascito-client-encrypted",
            HeaderValue::from_static("true"),
        );
        return Ok(resp);
    }

    let dek = match tier {
        SecurityTier::SilentLink => unwrap_dek_tier1(&state.master_key, &recipient_id, &env)?,
        SecurityTier::SplitChannel => {
            let part_a_enc: String = row
                .get::<Option<String>, _>("split_part_a_enc")
                .ok_or_else(|| AppError::bad_request("missing split_part_a"))?;
            let part_a_b64 = String::from_utf8(decrypt_db_field(
                &state.master_key,
                &format!("recipient:split_a:{}", recipient_id),
                &part_a_enc,
            )?)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            let pb = headers
                .get("x-part-b")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::forbidden("split_part_b required to read Tier 2 media"))?;
            crate::crypto::envelope::unwrap_dek_tier2(
                &crate::crypto::b64url_decode(&part_a_b64)?,
                &crate::crypto::b64url_decode(pb)?,
                &recipient_id,
                &env,
            )
            .map_err(|_| AppError::forbidden("invalid split_part_b"))?
        }
        _ => return Err(AppError::bad_request("item must be decrypted client-side")),
    };

    let (tx, rx) = tokio::io::duplex(128 * 1024);
    let store = state.store.clone();
    let rec_id = recipient_id.clone();
    let iid = item_id.clone();
    tokio::spawn(async move {
        let mut w = tx;
        if plaintext_size > 0 {
            let _ = store
                .stream_decrypted_range_to(
                    &storage_key,
                    &dek,
                    &rec_id,
                    &iid,
                    0,
                    plaintext_size - 1,
                    &mut w,
                )
                .await;
        }
    });
    let stream = tokio_util::io::ReaderStream::new(rx);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, hv);
    }
    resp.headers_mut().insert(
        "x-lascito-client-encrypted",
        HeaderValue::from_static("false"),
    );
    Ok(resp)
}

/// Generates a one-time invite link for Tier 3 Post-Quantum Hybrid `X-Wing` (`ML-KEM-768 + X25519`).
pub async fn create_invite(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let tier: String = sqlx::query_scalar("SELECT security_tier FROM recipients WHERE id = ?")
        .bind(&recipient_id)
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::not_found("recipient not found"))?;
    if tier != "e2ee_invite_xwing" {
        return Err(AppError::bad_request(
            "invite links apply only to e2ee_invite_xwing recipients",
        ));
    }

    let raw = random_token_b64url();
    let hash = sha256_hex(raw.as_bytes());
    let now = now_utc();
    let id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, created_at, expires_at)
         VALUES (?, ?, 'xwing_invite', ?, ?, ?)",
    )
    .bind(id)
    .bind(hash)
    .bind(&recipient_id)
    .bind(now)
    .bind(now + 14 * 86_400)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "ok": true,
        "invite_token": raw,
        "invite_url": format!("{}/invite/{}", state.config.public_url, raw),
    })))
}

pub async fn inspect_invite(
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let hash = sha256_hex(token.as_bytes());
    let now = now_utc();
    let row = sqlx::query(
        "SELECT d.recipient_id, d.expires_at, d.used_at, d.revoked_at, r.name, r.locale
         FROM delivery_tokens d
         JOIN recipients r ON r.id = d.recipient_id
         WHERE d.token_hash = ? AND d.purpose = 'xwing_invite'",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid invite link"))?;

    let used: Option<i64> = row.get("used_at");
    let revoked: Option<i64> = row.get("revoked_at");
    let expires: Option<i64> = row.get("expires_at");
    let valid = used.is_none() && revoked.is_none() && expires.map(|e| e > now).unwrap_or(true);
    let owner_name: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| "Owner".to_string());

    Ok(Json(json!({
        "valid": valid,
        "owner_name": owner_name,
        "recipient_name": row.get::<String, _>("name"),
        "locale": row.get::<String, _>("locale"),
        "kem": "ml_kem768_x25519",
    })))
}

#[derive(Deserialize)]
pub struct AcceptInviteReq {
    pub public_key: String,
    pub encrypted_seed_backup: Option<String>,
}

pub async fn accept_invite(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Json(req): Json<AcceptInviteReq>,
) -> AppResult<Json<Value>> {
    let hash = sha256_hex(token.as_bytes());
    let now = now_utc();
    let row = sqlx::query(
        "SELECT id, recipient_id, expires_at, used_at, revoked_at
         FROM delivery_tokens
         WHERE token_hash = ? AND purpose = 'xwing_invite'",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid invite link"))?;

    let tid: String = row.get("id");
    let rid: String = row.get("recipient_id");
    let used: Option<i64> = row.get("used_at");
    let revoked: Option<i64> = row.get("revoked_at");
    let expires: Option<i64> = row.get("expires_at");
    if used.is_some() || revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::bad_request("invite link expired or already used"));
    }

    // X-Wing (ML-KEM-768 + X25519) public key is 1216 bytes (1184 ML-KEM-768 + 32 X25519).
    let pk_bytes = crate::crypto::b64url_decode(req.public_key.trim())
        .map_err(|e| AppError::bad_request(format!("invalid public_key encoding: {}", e)))?;
    if pk_bytes.len() != 1216 {
        return Err(AppError::bad_request(format!(
            "invalid X-Wing public key size: expected 1216 bytes, got {}",
            pk_bytes.len()
        )));
    }

    let env = KeyEnvelope::E2eeInviteXwing {
        v: 1,
        kem: "ml_kem768_x25519".to_string(),
        public_key: req.public_key.trim().to_string(),
        mode: Some("per_item".to_string()),
        kem_ciphertext: None,
        salt: None,
        nonce: None,
        wrapped_dek: None,
        encrypted_seed_backup: req.encrypted_seed_backup,
    };
    let env_json =
        serde_json::to_string(&env).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    sqlx::query(
        "UPDATE recipients SET key_envelope_json = ?, status = 'active', updated_at = ? WHERE id = ?",
    )
    .bind(env_json)
    .bind(now)
    .bind(&rid)
    .execute(&state.pool)
    .await?;

    sqlx::query("UPDATE delivery_tokens SET used_at = ? WHERE id = ?")
        .bind(now)
        .bind(tid)
        .execute(&state.pool)
        .await?;

    append_audit(
        &state.pool,
        "recipient",
        "xwing_invite_accepted",
        &rid,
        None,
        now,
    )
    .await?;

    Ok(Json(json!({ "ok": true })))
}

/// Generates a short-lived owner preview token to inspect the exact Recipient Portal UX.
pub async fn create_preview_token(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recipients WHERE id = ?")
        .bind(&recipient_id)
        .fetch_one(&state.pool)
        .await?;
    if exists == 0 {
        return Err(AppError::not_found("recipient not found"));
    }

    let raw = random_token_b64url();
    let hash = sha256_hex(raw.as_bytes());
    let now = now_utc();
    sqlx::query(
        "INSERT INTO delivery_tokens (id, token_hash, purpose, recipient_id, created_at, expires_at)
         VALUES (?, ?, 'portal_preview', ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(hash)
    .bind(&recipient_id)
    .bind(now)
    .bind(now + 3600)
    .execute(&state.pool)
    .await?;

    Ok(Json(json!({
        "ok": true,
        "token": raw,
        "portal_url": format!("{}/p/{}", state.config.public_url, raw),
    })))
}

/// Revokes all active portal tokens (`portal_live`, `portal_preview`, `portal_simulation`) for a recipient.
pub async fn revoke_portal_tokens(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(recipient_id): Path<String>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recipients WHERE id = ?")
        .bind(&recipient_id)
        .fetch_one(&state.pool)
        .await?;
    if exists == 0 {
        return Err(AppError::not_found("recipient not found"));
    }

    let now = now_utc();
    let res = sqlx::query(
        "UPDATE delivery_tokens
         SET revoked_at = ?
         WHERE recipient_id = ?
           AND purpose IN ('portal_live', 'portal_preview', 'portal_simulation')
           AND revoked_at IS NULL",
    )
    .bind(now)
    .bind(&recipient_id)
    .execute(&state.pool)
    .await?;

    let revoked = res.rows_affected();
    append_audit(
        &state.pool,
        "recipient",
        "portal_tokens_revoked",
        "owner",
        Some(json!({ "recipient_id": recipient_id, "revoked_count": revoked })),
        now,
    )
    .await?;

    Ok(Json(json!({ "ok": true, "revoked_count": revoked })))
}
