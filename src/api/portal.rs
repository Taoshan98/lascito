use async_zip::tokio::write::ZipFileWriter;
use async_zip::{Compression, ZipEntryBuilder};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use tokio_util::io::ReaderStream;
use tracing::warn;

use crate::api::{client_ip, now_utc, AppState};
use crate::auth::verify_password;
use crate::crypto::envelope::{unwrap_dek_tier1, unwrap_dek_tier2, KeyEnvelope, SecurityTier};
use crate::crypto::{
    b64url_decode, b64url_encode, decrypt_db_field, decrypt_item_field, encrypt_db_field,
    sha256_hex, SecretKey,
};
use crate::error::{AppError, AppResult};

const PORTAL_UNLOCK_COOKIE: &str = "lascito_portal_unlock";
const PORTAL_UNLOCK_TTL_SECS: i64 = 3600;

#[derive(Debug, Default, Serialize, Deserialize)]
struct PortalUnlockSeal {
    #[serde(default)]
    pin_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part_a: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    part_b: Option<String>,
}

fn seal_portal_cookie(
    state: &AppState,
    token: &str,
    recipient_id: &str,
    seal: &PortalUnlockSeal,
) -> AppResult<Cookie<'static>> {
    let raw = serde_json::to_vec(seal).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let ctx = format!("portal_unlock:{}", recipient_id);
    let enc_json = encrypt_db_field(&state.master_key, &ctx, &raw)?;
    let encoded = b64url_encode(enc_json.as_bytes());
    Ok(Cookie::build((PORTAL_UNLOCK_COOKIE, encoded))
        .path(format!("/api/v1/portal/{}", token))
        .http_only(true)
        .secure(state.config.secure_cookies)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(PORTAL_UNLOCK_TTL_SECS))
        .build())
}

fn read_portal_cookie(
    state: &AppState,
    jar: &CookieJar,
    recipient_id: &str,
) -> Option<PortalUnlockSeal> {
    let c = jar.get(PORTAL_UNLOCK_COOKIE)?;
    let json_bytes = b64url_decode(c.value()).ok()?;
    let enc_json = String::from_utf8(json_bytes).ok()?;
    let ctx = format!("portal_unlock:{}", recipient_id);
    let plain = decrypt_db_field(&state.master_key, &ctx, &enc_json).ok()?;
    serde_json::from_slice(&plain).ok()
}

struct ValidPortalToken {
    purpose: String,
    recipient_id: String,
}

async fn resolve_portal_token(state: &AppState, raw_token: &str) -> AppResult<ValidPortalToken> {
    let hash = sha256_hex(raw_token.as_bytes());
    let now = now_utc();
    let row = sqlx::query(
        "SELECT purpose, recipient_id, expires_at, revoked_at
         FROM delivery_tokens
         WHERE token_hash = ? AND purpose IN ('portal_live', 'portal_preview', 'portal_simulation')",
    )
    .bind(hash)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("invalid portal link"))?;

    let revoked: Option<i64> = row.get("revoked_at");
    let expires: Option<i64> = row.get("expires_at");
    if revoked.is_some() || expires.map(|e| e <= now).unwrap_or(false) {
        return Err(AppError::unauthorized(
            "portal link has expired or been revoked",
        ));
    }

    Ok(ValidPortalToken {
        purpose: row.get("purpose"),
        recipient_id: row.get("recipient_id"),
    })
}

async fn resolve_tier2_dek(
    headers: &HeaderMap,
    cookie_seal: Option<&PortalUnlockSeal>,
    recipient_id: &str,
    env: &KeyEnvelope,
) -> AppResult<SecretKey> {
    let (part_a_s, part_b_s) = if let (Some(a), Some(b)) = (
        headers.get("x-part-a").and_then(|v| v.to_str().ok()),
        headers.get("x-part-b").and_then(|v| v.to_str().ok()),
    ) {
        (a, b)
    } else if let Some(seal) = cookie_seal {
        match (seal.part_a.as_deref(), seal.part_b.as_deref()) {
            (Some(a), Some(b)) => (a, b),
            _ => return Err(AppError::unauthorized("missing split-channel key halves")),
        }
    } else {
        return Err(AppError::unauthorized("missing split-channel key halves"));
    };
    let pa = b64url_decode(part_a_s.trim()).map_err(|_| AppError::bad_request("invalid part A"))?;
    let pb = b64url_decode(part_b_s.trim()).map_err(|_| AppError::bad_request("invalid part B"))?;
    unwrap_dek_tier2(&pa, &pb, recipient_id, env)
        .map_err(|_| AppError::unauthorized("invalid split-channel key halves"))
}

pub async fn get_portal(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(token): Path<String>,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("portal:{}", ip), 60, 60, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let tok = resolve_portal_token(&state, &token).await?;
    let (val, _) = build_portal_response(&state, &tok, &headers, &jar, None).await?;
    Ok(Json(val))
}

#[derive(Deserialize)]
pub struct UnlockPortalReq {
    pub pin: Option<String>,
    pub part_a: Option<String>,
    pub part_b: Option<String>,
}

pub async fn unlock_portal(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(token): Path<String>,
    Json(req): Json<UnlockPortalReq>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("portal_unlock:{}", ip), 15, 300, now)
    {
        return Err(AppError::too_many("too many unlock attempts"));
    }

    let tok = resolve_portal_token(&state, &token).await?;
    let (val, maybe_seal) = build_portal_response(&state, &tok, &headers, &jar, Some(&req)).await?;
    let out_jar = if let Some(seal) = maybe_seal {
        let cookie = seal_portal_cookie(&state, &token, &tok.recipient_id, &seal)?;
        jar.add(cookie)
    } else {
        jar
    };
    Ok((out_jar, Json(val)))
}

async fn build_portal_response(
    state: &AppState,
    tok: &ValidPortalToken,
    headers: &HeaderMap,
    jar: &CookieJar,
    unlock_req: Option<&UnlockPortalReq>,
) -> AppResult<(Value, Option<PortalUnlockSeal>)> {
    let r_row = sqlx::query(
        "SELECT name, locale, security_tier, key_envelope_json, intro_message_enc
         FROM recipients WHERE id = ?",
    )
    .bind(&tok.recipient_id)
    .fetch_one(&state.pool)
    .await?;

    let owner_name: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| "Owner".to_string());

    let name: String = r_row.get("name");
    let locale: String = r_row.get("locale");
    let tier_s: String = r_row.get("security_tier");
    let tier = SecurityTier::parse(&tier_s)?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let preview_banner = tok.purpose != "portal_live";
    let cookie_seal = read_portal_cookie(state, jar, &tok.recipient_id);
    let mut new_seal: Option<PortalUnlockSeal> = None;

    // Tier 1 soft PIN gate
    if tier == SecurityTier::SilentLink && env.has_soft_pin() {
        let pin_hash = env.pin_hash().unwrap_or_default();
        let cookie_unlocked = cookie_seal.as_ref().map(|s| s.pin_ok).unwrap_or(false);
        let provided_pin = unlock_req
            .and_then(|u| u.pin.as_deref())
            .or_else(|| headers.get("x-portal-pin").and_then(|v| v.to_str().ok()));
        let pin_verified = provided_pin
            .map(|p| verify_password(p, pin_hash))
            .unwrap_or(false);
        if !cookie_unlocked && !pin_verified {
            return Ok((
                json!({
                    "locked": true,
                    "reason": "pin_required",
                    "preview": preview_banner,
                    "simulation": tok.purpose == "portal_simulation",
                    "owner_name": owner_name,
                    "recipient_id": tok.recipient_id,
                    "recipient_name": name,
                    "locale": locale,
                    "security_tier": tier_s,
                    "key_envelope": env.redacted_for_portal(),
                }),
                None,
            ));
        }
        if pin_verified {
            new_seal = Some(PortalUnlockSeal {
                pin_ok: true,
                part_a: None,
                part_b: None,
            });
        }
    }

    // Attempt server-side decryption for Tier 1 (always) or Tier 2 (if both halves provided).
    // For Tier 3 (Zero-Knowledge E2EE), server NEVER decrypts — sends ciphertext + KeyEnvelope!
    let server_dek: Option<SecretKey> = match tier {
        SecurityTier::SilentLink => Some(unwrap_dek_tier1(
            &state.master_key,
            &tok.recipient_id,
            &env,
        )?),
        SecurityTier::SplitChannel => {
            if let Some(u) = unlock_req {
                if let (Some(pa), Some(pb)) = (u.part_a.as_deref(), u.part_b.as_deref()) {
                    let pa_t = pa.trim();
                    let pb_t = pb.trim();
                    let pab =
                        b64url_decode(pa_t).map_err(|_| AppError::bad_request("invalid part A"))?;
                    let pbb =
                        b64url_decode(pb_t).map_err(|_| AppError::bad_request("invalid part B"))?;
                    let dek = unwrap_dek_tier2(&pab, &pbb, &tok.recipient_id, &env)
                        .map_err(|_| AppError::unauthorized("invalid split-channel key halves"))?;
                    new_seal = Some(PortalUnlockSeal {
                        pin_ok: false,
                        part_a: Some(pa_t.to_string()),
                        part_b: Some(pb_t.to_string()),
                    });
                    Some(dek)
                } else {
                    None
                }
            } else if (headers.get("x-part-a").is_some() && headers.get("x-part-b").is_some())
                || cookie_seal
                    .as_ref()
                    .map(|s| s.part_a.is_some() && s.part_b.is_some())
                    .unwrap_or(false)
            {
                Some(
                    resolve_tier2_dek(headers, cookie_seal.as_ref(), &tok.recipient_id, &env)
                        .await?,
                )
            } else {
                None
            }
        }
        _ => None,
    };

    if tier == SecurityTier::SplitChannel && server_dek.is_none() {
        return Ok((
            json!({
                "locked": true,
                "reason": "split_channel_required",
                "preview": preview_banner,
                "simulation": tok.purpose == "portal_simulation",
                "owner_name": owner_name,
                "recipient_id": tok.recipient_id,
                "recipient_name": name,
                "locale": locale,
                "security_tier": tier_s,
                "key_envelope": env.redacted_for_portal(),
            }),
            None,
        ));
    }

    let intro_enc: Option<String> = r_row.get("intro_message_enc");
    let intro_message = match (intro_enc, &server_dek) {
        (Some(enc), Some(dek)) => decrypt_item_field(dek, &tok.recipient_id, "intro", &enc)
            .ok()
            .and_then(|b| String::from_utf8(b).ok()),
        (Some(enc), None) => Some(enc),
        _ => None,
    };

    let item_rows = sqlx::query(
        "SELECT e.id, e.item_type, e.sort_order, e.title_enc, e.payload_enc, e.blob_id,
                e.is_client_encrypted, b.content_type, b.plaintext_size, b.encrypted_size
         FROM envelope_items e
         LEFT JOIN blobs b ON b.id = e.blob_id
         WHERE e.recipient_id = ?
         ORDER BY e.sort_order ASC, e.created_at ASC",
    )
    .bind(&tok.recipient_id)
    .fetch_all(&state.pool)
    .await?;

    let mut items = Vec::with_capacity(item_rows.len());
    for ir in item_rows {
        let iid: String = ir.get("id");
        let title_enc: String = ir.get("title_enc");
        let payload_enc: String = ir.get("payload_enc");
        let is_cli: i64 = ir.get("is_client_encrypted");

        let (title, payload) = if let Some(ref dek) = server_dek {
            if is_cli == 0 {
                let t = decrypt_item_field(
                    dek,
                    &tok.recipient_id,
                    &format!("{}:title", iid),
                    &title_enc,
                )
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
                let p_s = decrypt_item_field(dek, &tok.recipient_id, &iid, &payload_enc)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_else(|| "{}".to_string());
                let p: Value = serde_json::from_str(&p_s).unwrap_or_else(|_| json!({ "raw": p_s }));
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
            "content_type": ir.get::<Option<String>, _>("content_type"),
            "plaintext_size": ir.get::<Option<i64>, _>("plaintext_size"),
            "encrypted_size": ir.get::<Option<i64>, _>("encrypted_size"),
            "is_client_encrypted": is_cli != 0,
        }));
    }

    Ok((
        json!({
            "locked": false,
            "client_decrypt_required": tier.is_client_e2ee(),
            "preview": preview_banner,
            "simulation": tok.purpose == "portal_simulation",
            "owner_name": owner_name,
            "recipient_id": tok.recipient_id,
            "recipient_name": name,
            "locale": locale,
            "security_tier": tier_s,
            "key_envelope": env.redacted_for_portal(),
            "intro_message": intro_message,
            "items": items,
        }),
        new_seal,
    ))
}

/// Parses a single HTTP `Range: bytes=start-end` header against `total_len`.
fn parse_http_range(range_hdr: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = range_hdr.trim().strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    if start_s.is_empty() {
        // Suffix range: bytes=-N
        let suffix: u64 = end_s.parse().ok()?;
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    let end: u64 = if end_s.is_empty() {
        total_len - 1
    } else {
        end_s.parse().ok()?
    };
    if start > end || start >= total_len {
        return None;
    }
    Some((start, end.min(total_len - 1)))
}

/// Authenticated HTTP `Range` (`206 Partial Content`) media streamer.
/// Decrypts ONLY the needed 64 KiB chunks for Tier 1/2, or streams raw `LSCT` bytes for Tier 3.
pub async fn stream_media(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path((token, item_id)): Path<(String, String)>,
) -> Result<Response, AppError> {
    let tok = resolve_portal_token(&state, &token).await?;

    let r_row = sqlx::query("SELECT security_tier, key_envelope_json FROM recipients WHERE id = ?")
        .bind(&tok.recipient_id)
        .fetch_one(&state.pool)
        .await?;
    let tier = SecurityTier::parse(&r_row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let item_row = sqlx::query(
        "SELECT b.storage_key, b.content_type, b.plaintext_size, b.encrypted_size, b.is_client_encrypted
         FROM envelope_items e
         JOIN blobs b ON b.id = e.blob_id
         WHERE e.id = ? AND e.recipient_id = ?",
    )
    .bind(&item_id)
    .bind(&tok.recipient_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::not_found("media item not found"))?;

    let storage_key: String = item_row.get("storage_key");
    let content_type: String = item_row.get("content_type");
    let plaintext_size = item_row.get::<i64, _>("plaintext_size") as u64;
    let encrypted_size = item_row.get::<i64, _>("encrypted_size") as u64;
    let is_cli = item_row.get::<i64, _>("is_client_encrypted") != 0;

    // Tier 3 (Zero-Knowledge) or client-encrypted blobs: stream raw LSCT bytes through for browser decryption
    if tier.is_client_e2ee() || is_cli {
        let range = headers
            .get(header::RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| parse_http_range(s, encrypted_size));

        let (status, start, end) = match range {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None => (StatusCode::OK, 0, encrypted_size.saturating_sub(1)),
        };
        let len = if encrypted_size == 0 {
            0u64
        } else {
            end - start + 1
        };

        let store = state.store.clone();
        let (mut writer, reader) = tokio::io::duplex(256 * 1024);
        tokio::spawn(async move {
            if let Err(e) = store
                .stream_raw_range_to(&storage_key, start, len, &mut writer)
                .await
            {
                warn!(error = ?e, "raw media streaming aborted");
            }
        });

        let body = Body::from_stream(ReaderStream::with_capacity(reader, 64 * 1024));
        let mut resp = (status, body).into_response();
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        h.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&len.to_string()).unwrap(),
        );
        if status == StatusCode::PARTIAL_CONTENT {
            h.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end, encrypted_size))
                    .unwrap(),
            );
        }
        return Ok(resp);
    }

    let cookie_seal = read_portal_cookie(&state, &jar, &tok.recipient_id);

    // Tier 1 PIN check
    if tier == SecurityTier::SilentLink && env.has_soft_pin() {
        let cookie_ok = cookie_seal.as_ref().map(|s| s.pin_ok).unwrap_or(false);
        if !cookie_ok {
            let pin = headers
                .get("x-portal-pin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if !verify_password(pin, env.pin_hash().unwrap_or_default()) {
                return Err(AppError::unauthorized("PIN required"));
            }
        }
    }

    let dek = match tier {
        SecurityTier::SilentLink => unwrap_dek_tier1(&state.master_key, &tok.recipient_id, &env)?,
        SecurityTier::SplitChannel => {
            resolve_tier2_dek(&headers, cookie_seal.as_ref(), &tok.recipient_id, &env).await?
        }
        _ => unreachable!(),
    };

    if plaintext_size == 0 {
        let empty = state
            .store
            .read_decrypted_all(&storage_key, &dek, &tok.recipient_id, &item_id)
            .await?;
        let mut resp = (StatusCode::OK, Body::from(empty)).into_response();
        if let Ok(hv) = HeaderValue::from_str(&content_type) {
            resp.headers_mut().insert(header::CONTENT_TYPE, hv);
        }
        return Ok(resp);
    }

    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, start, end) = match range_hdr.and_then(|s| parse_http_range(s, plaintext_size)) {
        Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
        None => {
            if range_hdr.is_some() {
                return Err(AppError::bad_request("unsatisfiable byte range"));
            }
            (StatusCode::OK, 0, plaintext_size - 1)
        }
    };

    let header_check = state.store.read_header(&storage_key).await?;
    if header_check.plaintext_size != plaintext_size {
        return Err(AppError::internal(anyhow::anyhow!(
            "media header size mismatch"
        )));
    }

    let store = state.store.clone();
    let rec_id = tok.recipient_id.clone();
    let (mut writer, reader) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        if let Err(e) = store
            .stream_decrypted_range_to(
                &storage_key,
                &dek,
                &rec_id,
                &item_id,
                start,
                end,
                &mut writer,
            )
            .await
        {
            warn!(error = ?e, "decrypted media streaming aborted");
        }
    });

    let body = Body::from_stream(ReaderStream::with_capacity(reader, 64 * 1024));
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&content_type) {
        h.insert(header::CONTENT_TYPE, hv);
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&(end - start + 1).to_string()).unwrap(),
    );
    if status == StatusCode::PARTIAL_CONTENT {
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {}-{}/{}", start, end, plaintext_size)).unwrap(),
        );
    }
    Ok(resp)
}

/// Streams a `.zip` bundle containing decrypted letters, external_refs, and managed_media for Tier 1/2.
pub async fn download_zip(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let tok = resolve_portal_token(&state, &token).await?;
    let r_row =
        sqlx::query("SELECT name, security_tier, key_envelope_json FROM recipients WHERE id = ?")
            .bind(&tok.recipient_id)
            .fetch_one(&state.pool)
            .await?;
    let rec_name: String = r_row.get("name");
    let tier = SecurityTier::parse(&r_row.get::<String, _>("security_tier"))?;
    let env: KeyEnvelope = serde_json::from_str(&r_row.get::<String, _>("key_envelope_json"))
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    if tier.is_client_e2ee() {
        return Err(AppError::bad_request(
            "Zero-Knowledge E2EE bundles are decrypted locally in the browser",
        ));
    }
    let cookie_seal = read_portal_cookie(&state, &jar, &tok.recipient_id);
    if tier == SecurityTier::SilentLink && env.has_soft_pin() {
        let cookie_ok = cookie_seal.as_ref().map(|s| s.pin_ok).unwrap_or(false);
        if !cookie_ok {
            let pin = headers
                .get("x-portal-pin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default();
            if !verify_password(pin, env.pin_hash().unwrap_or_default()) {
                return Err(AppError::unauthorized("PIN required"));
            }
        }
    }

    let dek = match tier {
        SecurityTier::SilentLink => unwrap_dek_tier1(&state.master_key, &tok.recipient_id, &env)?,
        SecurityTier::SplitChannel => {
            resolve_tier2_dek(&headers, cookie_seal.as_ref(), &tok.recipient_id, &env).await?
        }
        _ => unreachable!(),
    };

    let rows = sqlx::query(
        "SELECT e.id, e.item_type, e.sort_order, e.title_enc, e.payload_enc,
                b.storage_key
         FROM envelope_items e
         LEFT JOIN blobs b ON b.id = e.blob_id
         WHERE e.recipient_id = ?
         ORDER BY e.sort_order ASC",
    )
    .bind(&tok.recipient_id)
    .fetch_all(&state.pool)
    .await?;

    let store = state.store.clone();
    let recipient_id = tok.recipient_id.clone();
    let (writer_end, reader_end) = tokio::io::duplex(256 * 1024);

    tokio::spawn(async move {
        let mut writer = ZipFileWriter::with_tokio(writer_end);
        for (idx, row) in rows.into_iter().enumerate() {
            let iid: String = row.get("id");
            let itype: String = row.get("item_type");
            let t_enc: String = row.get("title_enc");
            let p_enc: String = row.get("payload_enc");
            let sk_opt: Option<String> = row.get("storage_key");

            let title = decrypt_item_field(&dek, &recipient_id, &format!("{}:title", iid), &t_enc)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| format!("item-{}", idx + 1));
            let safe_title = sanitize_filename(&title);

            match itype.as_str() {
                "letter" => {
                    let payload_s = decrypt_item_field(&dek, &recipient_id, &iid, &p_enc)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default();
                    let body = serde_json::from_str::<Value>(&payload_s)
                        .ok()
                        .and_then(|v| v.get("markdown").and_then(|m| m.as_str()).map(String::from))
                        .unwrap_or(payload_s);
                    let entry = ZipEntryBuilder::new(
                        format!("{:02}-{}.md", idx + 1, safe_title).into(),
                        Compression::Deflate,
                    );
                    if let Err(e) = writer.write_entry_whole(entry, body.as_bytes()).await {
                        warn!(error = ?e, "zip letter write failed");
                        return;
                    }
                }
                "external_ref" => {
                    let payload_s = decrypt_item_field(&dek, &recipient_id, &iid, &p_enc)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default();
                    let entry = ZipEntryBuilder::new(
                        format!("{:02}-{}-reference.json", idx + 1, safe_title).into(),
                        Compression::Deflate,
                    );
                    if let Err(e) = writer.write_entry_whole(entry, payload_s.as_bytes()).await {
                        warn!(error = ?e, "zip external_ref write failed");
                        return;
                    }
                }
                "managed_media" => {
                    if let Some(sk) = sk_opt {
                        let payload_s = decrypt_item_field(&dek, &recipient_id, &iid, &p_enc)
                            .ok()
                            .and_then(|b| String::from_utf8(b).ok())
                            .unwrap_or_default();
                        let fname = serde_json::from_str::<Value>(&payload_s)
                            .ok()
                            .and_then(|v| {
                                v.get("filename").and_then(|f| f.as_str()).map(String::from)
                            })
                            .unwrap_or(safe_title);
                        let entry = ZipEntryBuilder::new(
                            format!("media/{:02}-{}", idx + 1, sanitize_filename(&fname)).into(),
                            Compression::Stored,
                        );
                        let mut ew = match writer.write_entry_stream(entry).await {
                            Ok(w) => w,
                            Err(e) => {
                                warn!(error = ?e, "zip entry stream open failed");
                                return;
                            }
                        };
                        if let Err(e) = store
                            .stream_decrypted_to(&sk, &dek, &recipient_id, &iid, &mut ew)
                            .await
                        {
                            warn!(error = ?e, "zip media stream decrypt failed");
                            return;
                        }
                        if let Err(e) = ew.close().await {
                            warn!(error = ?e, "zip entry stream close failed");
                            return;
                        }
                    }
                }
                _ => {}
            }
        }
        if let Err(e) = writer.close().await {
            warn!(error = ?e, "zip finalize failed");
        }
    });

    let safe_rec = sanitize_filename(&rec_name);
    let body = Body::from_stream(ReaderStream::with_capacity(reader_end, 64 * 1024));
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/zip"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"lascito-{}.zip\"",
            safe_rec
        ))
        .unwrap(),
    );
    Ok(resp)
}

fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() {
        "file".to_string()
    } else {
        trimmed.chars().take(80).collect()
    }
}
