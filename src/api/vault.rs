//! Offline "Emergency USB Kit" streaming export.
//!
//! Produces `lascito-emergency-kit-YYYYMMDD.zip` containing:
//! - `README.txt` (owner locale + English recovery instructions)
//! - `manifest.json` (v1 schema; Tier 1 DEKs re-wrapped via Argon2id + XChaCha20-Poly1305
//!   using the caller-provided `kit_passphrase` — `master.key` NEVER enters the ZIP!)
//! - `decrypt.html` (100% standalone offline HTML+JS decryptor, zero CDN/network requests)
//! - `blobs/<storage_key>.lsct` (streamed directly from disk in constant RAM)

use argon2::{Algorithm, Argon2, Params, Version};
use async_zip::tokio::write::ZipFileWriter;
use async_zip::{Compression, ZipEntryBuilder};
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use chrono::Utc;
use futures_util::io::AsyncWriteExt as FuturesAsyncWriteExt;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use tracing::warn;

use crate::api::{now_utc, require_session_csrf, AppState, FrontendAssets};
use crate::auth::verify_password;
use crate::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope, SecurityTier};
use crate::crypto::{b64url_encode, decrypt_db_field, random_bytes, SecretKey};
use crate::error::AppError;
use crate::notify::templates::emergency_kit_readme;
use crate::state_machine::append_audit;

const KIT_ARGON_M_KIB: u32 = 65_536;
const KIT_ARGON_T: u32 = 3;
const KIT_ARGON_P: u32 = 1;

#[derive(Deserialize)]
pub struct EmergencyKitReq {
    pub password: String,
    pub kit_passphrase: Option<String>,
}

/// Derives a 32-byte key using Argon2id matching `frontend/src/lib/crypto.ts::deriveArgon2Key`
/// (`m = 65536 KiB`, `t = 3`, `p = 1`, `hashLength = 32`).
pub fn derive_argon2id_key_raw(passphrase: &str, salt: &[u8]) -> anyhow::Result<SecretKey> {
    let params = Params::new(KIT_ARGON_M_KIB, KIT_ARGON_T, KIT_ARGON_P, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = crate::crypto::random_bytes::<32>();
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("argon2id derivation failed: {e}"))?;
    Ok(SecretKey::from_bytes(key))
}

fn wrap_with_passphrase_envelope(
    passphrase: &str,
    aad_str: &str,
    secret_bytes: &[u8],
) -> anyhow::Result<Value> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let kek = derive_argon2id_key_raw(passphrase, &salt)?;
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let wrapped = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret_bytes,
                aad: aad_str.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("offline passphrase wrap failed"))?;
    Ok(json!({
        "v": 1,
        "tier": "e2ee_passphrase",
        "kdf": "argon2id",
        "kdf_params": { "m_kib": KIT_ARGON_M_KIB, "t": KIT_ARGON_T, "p": KIT_ARGON_P },
        "salt": b64url_encode(&salt),
        "nonce": b64url_encode(&nonce),
        "wrapped_dek": b64url_encode(&wrapped),
    }))
}

pub async fn export_emergency_kit(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<EmergencyKitReq>,
) -> Result<Response, AppError> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;

    let owner_row =
        sqlx::query("SELECT username, password_hash, locale FROM owner_account WHERE id = 1")
            .fetch_one(&state.pool)
            .await?;
    let owner_name: String = owner_row.get("username");
    let pw_hash: String = owner_row.get("password_hash");
    let owner_locale: String = owner_row.get("locale");

    if !verify_password(&req.password, &pw_hash) {
        return Err(AppError::unauthorized("invalid password"));
    }

    let rec_rows = sqlx::query(
        "SELECT id, name, email, locale, security_tier, key_envelope_json, split_part_a_enc, intro_message_enc
         FROM recipients
         ORDER BY created_at ASC",
    )
    .fetch_all(&state.pool)
    .await?;

    let has_tier1 = rec_rows
        .iter()
        .any(|r| r.get::<String, _>("security_tier") == "silent_link");
    let kit_pass = req
        .kit_passphrase
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if has_tier1 {
        match kit_pass {
            Some(p) if p.chars().count() >= 8 => {}
            _ => {
                return Err(AppError::bad_request(
                    "kit_passphrase (min 8 chars) is required to export Tier 1 envelopes safely",
                ));
            }
        }
    }

    let mut manifest_recipients = Vec::with_capacity(rec_rows.len());
    let mut blob_keys_to_pack: Vec<String> = Vec::new();
    let mut seen_blobs = std::collections::HashSet::new();

    for r in rec_rows {
        let rid: String = r.get("id");
        let name: String = r.get("name");
        let email: String = r.get("email");
        let locale: String = r.get("locale");
        let tier_s: String = r.get("security_tier");
        let tier = SecurityTier::parse(&tier_s)?;
        let env: KeyEnvelope = serde_json::from_str(&r.get::<String, _>("key_envelope_json"))
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
        let intro_enc: Option<String> = r.get("intro_message_enc");
        let split_a_enc: Option<String> = r.get("split_part_a_enc");

        let (export_tier, export_env, split_part_a_wrapped) = match tier {
            SecurityTier::SilentLink => {
                let pass = kit_pass.ok_or_else(|| {
                    AppError::bad_request("kit_passphrase required for Tier 1 export")
                })?;
                let dek = unwrap_dek_tier1(&state.master_key, &rid, &env)?;
                let wrapped_env = wrap_with_passphrase_envelope(
                    pass,
                    &format!("lascito:v1:passphrase:{rid}"),
                    dek.as_bytes(),
                )?;
                ("e2ee_passphrase".to_string(), wrapped_env, None)
            }
            SecurityTier::SplitChannel => {
                let wrapped_a = match (kit_pass, split_a_enc) {
                    (Some(pass), Some(enc)) => {
                        let pa_bytes = decrypt_db_field(
                            &state.master_key,
                            &format!("recipient:split_a:{rid}"),
                            &enc,
                        )?;
                        Some(wrap_with_passphrase_envelope(
                            pass,
                            &format!("lascito:v1:kit-part-a:{rid}"),
                            &pa_bytes,
                        )?)
                    }
                    _ => None,
                };
                (
                    tier_s.clone(),
                    serde_json::to_value(&env).unwrap_or_else(|_| json!({})),
                    wrapped_a,
                )
            }
            _ => (
                tier_s.clone(),
                serde_json::to_value(&env).unwrap_or_else(|_| json!({})),
                None,
            ),
        };

        let item_rows = sqlx::query(
            "SELECT e.id, e.item_type, e.sort_order, e.title_enc, e.payload_enc, e.is_client_encrypted,
                    b.storage_key, b.content_type, b.plaintext_size
             FROM envelope_items e
             LEFT JOIN blobs b ON b.id = e.blob_id
             WHERE e.recipient_id = ?
             ORDER BY e.sort_order ASC, e.created_at ASC",
        )
        .bind(&rid)
        .fetch_all(&state.pool)
        .await?;

        let mut items_json = Vec::with_capacity(item_rows.len());
        for ir in item_rows {
            let sk: Option<String> = ir.get("storage_key");
            if let Some(ref s) = sk {
                if seen_blobs.insert(s.clone()) && state.store.exists(s).await {
                    blob_keys_to_pack.push(s.clone());
                }
            }
            items_json.push(json!({
                "id": ir.get::<String, _>("id"),
                "item_type": ir.get::<String, _>("item_type"),
                "sort_order": ir.get::<i64, _>("sort_order"),
                "title_enc": ir.get::<String, _>("title_enc"),
                "payload_enc": ir.get::<String, _>("payload_enc"),
                "blob_storage_key": sk,
                "content_type": ir.get::<Option<String>, _>("content_type"),
                "plaintext_size": ir.get::<Option<i64>, _>("plaintext_size"),
                "is_client_encrypted": ir.get::<i64, _>("is_client_encrypted") != 0,
            }));
        }

        let mut rec_obj = json!({
            "id": rid,
            "name": name,
            "email": email,
            "locale": locale,
            "security_tier": export_tier,
            "original_tier": tier_s,
            "key_envelope": export_env,
            "intro_message_enc": intro_enc,
            "items": items_json,
        });
        if let Some(wa) = split_part_a_wrapped {
            rec_obj["split_part_a_wrapped"] = wa;
        }
        manifest_recipients.push(rec_obj);
    }

    let now_dt = Utc::now();
    let date_slug = now_dt.format("%Y%m%d").to_string();
    let generated_iso = now_dt.to_rfc3339();
    let manifest = json!({
        "v": 1,
        "generated_at": generated_iso,
        "owner_name": owner_name,
        "owner_locale": owner_locale,
        "recipients": manifest_recipients,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let readme_bytes =
        emergency_kit_readme(&owner_locale, &owner_name, &generated_iso).into_bytes();

    let decrypt_html_bytes = FrontendAssets::get("_kit/decrypt.html")
        .map(|f| f.data.into_owned())
        .ok_or_else(|| {
            AppError::internal(anyhow::anyhow!(
                "offline decrypt.html asset missing from build"
            ))
        })?;

    append_audit(
        &state.pool,
        "vault",
        "emergency_kit_exported",
        &owner_name,
        Some(json!({ "recipients": manifest_recipients.len(), "blobs": blob_keys_to_pack.len() })),
        now_utc(),
    )
    .await?;

    let store = state.store.clone();
    let (writer_end, reader_end) = tokio::io::duplex(256 * 1024);

    tokio::spawn(async move {
        let mut writer = ZipFileWriter::with_tokio(writer_end);

        let readme_entry = ZipEntryBuilder::new("README.txt".into(), Compression::Deflate);
        if let Err(e) = writer.write_entry_whole(readme_entry, &readme_bytes).await {
            warn!(error = ?e, "emergency kit README write failed");
            return;
        }

        let manifest_entry = ZipEntryBuilder::new("manifest.json".into(), Compression::Deflate);
        if let Err(e) = writer
            .write_entry_whole(manifest_entry, &manifest_bytes)
            .await
        {
            warn!(error = ?e, "emergency kit manifest write failed");
            return;
        }

        let html_entry = ZipEntryBuilder::new("decrypt.html".into(), Compression::Deflate);
        if let Err(e) = writer
            .write_entry_whole(html_entry, &decrypt_html_bytes)
            .await
        {
            warn!(error = ?e, "emergency kit decrypt.html write failed");
            return;
        }

        let mut buf = vec![0u8; 64 * 1024];
        for sk in blob_keys_to_pack {
            let Ok(path) = store.blob_path(&sk) else {
                continue;
            };
            let Ok(mut file) = File::open(&path).await else {
                continue;
            };
            let entry =
                ZipEntryBuilder::new(format!("blobs/{sk}.lsct").into(), Compression::Stored);
            let mut ew = match writer.write_entry_stream(entry).await {
                Ok(w) => w,
                Err(e) => {
                    warn!(error = ?e, "emergency kit blob stream open failed");
                    return;
                }
            };
            loop {
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Err(e) = ew.write_all(&buf[..n]).await {
                            warn!(error = ?e, "emergency kit blob stream write failed");
                            return;
                        }
                    }
                    Err(e) => {
                        warn!(error = ?e, "emergency kit blob read failed");
                        return;
                    }
                }
            }
            if let Err(e) = ew.close().await {
                warn!(error = ?e, "emergency kit blob close failed");
                return;
            }
        }

        if let Err(e) = writer.close().await {
            warn!(error = ?e, "emergency kit zip finalize failed");
        }
    });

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
            "attachment; filename=\"lascito-emergency-kit-{date_slug}.zip\""
        ))
        .unwrap(),
    );
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_matches_hash_wasm_reference_vector() {
        let key = derive_argon2id_key_raw("test-pass", &[1u8; 16]).unwrap();
        assert_eq!(
            hex::encode(key.as_bytes()),
            "00fc03ed26ea136c5730e8aa0a183984ce5d6b7e307b5d34e379d66cf4cb8e57"
        );
    }
}
