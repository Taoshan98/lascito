//! Passkeys / WebAuthn API (pure Rust `passkey-auth` with `ml-dsa` PQC opt-in, zero OpenSSL).

use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use passkey_auth::{
    Attachment, AuthenticationResponse, CredentialId, PasskeyCredential, RegistrationResponse,
    Webauthn,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::api::{client_ip, now_utc, require_session, require_session_csrf, AppState};
use crate::auth::{create_session, SESSION_COOKIE_NAME, SESSION_TTL_SECS};
use crate::crypto::{
    b64url_encode, decrypt_db_field, encrypt_db_field, random_token_b64url, sha256_hex,
};
use crate::error::{AppError, AppResult};
use crate::state_machine::append_audit;

const CHALLENGE_TTL_SECS: i64 = 300;

fn build_webauthn(state: &AppState) -> Webauthn {
    Webauthn::new(
        &state.config.webauthn_rp_id,
        "Lascito",
        &state.config.webauthn_rp_origin,
    )
    .authenticator_attachment(Attachment::Any)
    .require_user_verification(true)
    .allow_ml_dsa(true)
}

async fn owner_identity(state: &AppState) -> AppResult<(String, Vec<u8>, String)> {
    let row = sqlx::query("SELECT username, created_at FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::bad_request("system not initialized"))?;
    let username: String = row.get("username");
    let created_at: i64 = row.get("created_at");
    let digest = Sha256::digest(format!("lascito:webauthn:owner:{created_at}").as_bytes());
    let handle = digest[..16].to_vec();
    let handle_b64 = b64url_encode(&handle);
    Ok((username, handle, handle_b64))
}

fn format_aaguid(bytes: &[u8; 16]) -> String {
    let h = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

fn cred_aad(id: &str) -> String {
    format!("owner:passkey:{id}")
}

pub async fn list(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let (_username, _handle, user_id_b64) = owner_identity(&state).await?;
    let rows = sqlx::query(
        "SELECT id, name, credential_id_b64, aaguid, created_at, last_used_at
         FROM owner_passkeys ORDER BY created_at DESC",
    )
    .fetch_all(&state.pool)
    .await?;

    let credentials: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "credential_id": r.get::<String, _>("credential_id_b64"),
                "name": r.get::<String, _>("name"),
                "aaguid": r.get::<String, _>("aaguid"),
                "created_at": r.get::<i64, _>("created_at"),
                "last_used_at": r.get::<Option<i64>, _>("last_used_at"),
            })
        })
        .collect();

    Ok(Json(json!({
        "rp_id": state.config.webauthn_rp_id,
        "rp_origin": state.config.webauthn_rp_origin,
        "user_id": user_id_b64,
        "credentials": credentials,
    })))
}

pub async fn register_start(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    let (username, handle, _handle_b64) = owner_identity(&state).await?;

    let existing_rows = sqlx::query("SELECT id, passkey_json_enc FROM owner_passkeys")
        .fetch_all(&state.pool)
        .await?;
    let mut exclude: Vec<CredentialId> = Vec::new();
    for r in existing_rows {
        let id: String = r.get("id");
        let enc: String = r.get("passkey_json_enc");
        if let Ok(raw) = decrypt_db_field(&state.master_key, &cred_aad(&id), &enc) {
            if let Ok(cred) = serde_json::from_slice::<PasskeyCredential>(&raw) {
                exclude.push(cred.id);
            }
        }
    }

    let wa = build_webauthn(&state);
    let (challenge, reg_state) = wa.start_registration(&handle, &username, &username, &exclude);
    let challenge_id = random_token_b64url();
    if let Ok(mut map) = state.pending_passkey_reg.lock() {
        map.retain(|_, (exp, _)| *exp > now);
        map.insert(challenge_id.clone(), (now + CHALLENGE_TTL_SECS, reg_state));
    }

    Ok(Json(json!({
        "challenge_id": challenge_id,
        "publicKey": challenge,
    })))
}

fn extract_transports(primary: Option<&Value>, fallback: Option<&Value>) -> Vec<String> {
    primary
        .or(fallback)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .take(16)
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_reg_response(body: &Value) -> AppResult<RegistrationResponse> {
    if let Some(cred) = body.get("credential") {
        let id = cred
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing credential.id"))?;
        let resp = cred
            .get("response")
            .ok_or_else(|| AppError::bad_request("missing credential.response"))?;
        let attestation_object = resp
            .get("attestationObject")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing attestationObject"))?;
        let client_data_json = resp
            .get("clientDataJSON")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing clientDataJSON"))?;
        let transports = extract_transports(resp.get("transports"), cred.get("transports"));
        return Ok(RegistrationResponse {
            id: id.to_string(),
            transports,
            attestation_object: attestation_object.to_string(),
            client_data_json: client_data_json.to_string(),
        });
    }
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing id"))?;
    let attestation_object = body
        .get("attestation_object")
        .or_else(|| body.get("attestationObject"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing attestation_object"))?;
    let client_data_json = body
        .get("client_data_json")
        .or_else(|| body.get("clientDataJSON"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing client_data_json"))?;
    let transports = extract_transports(body.get("transports"), None);
    Ok(RegistrationResponse {
        id: id.to_string(),
        transports,
        attestation_object: attestation_object.to_string(),
        client_data_json: client_data_json.to_string(),
    })
}

fn extract_auth_response(body: &Value) -> AppResult<AuthenticationResponse> {
    if let Some(cred) = body.get("credential") {
        let id = cred
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing credential.id"))?;
        let resp = cred
            .get("response")
            .ok_or_else(|| AppError::bad_request("missing credential.response"))?;
        let authenticator_data = resp
            .get("authenticatorData")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing authenticatorData"))?;
        let signature = resp
            .get("signature")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing signature"))?;
        let client_data_json = resp
            .get("clientDataJSON")
            .and_then(|v| v.as_str())
            .ok_or_else(|| AppError::bad_request("missing clientDataJSON"))?;
        let user_handle = resp
            .get("userHandle")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        return Ok(AuthenticationResponse {
            id: id.to_string(),
            authenticator_data: authenticator_data.to_string(),
            signature: signature.to_string(),
            client_data_json: client_data_json.to_string(),
            user_handle,
        });
    }
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing id"))?;
    let authenticator_data = body
        .get("authenticator_data")
        .or_else(|| body.get("authenticatorData"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing authenticator_data"))?;
    let signature = body
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing signature"))?;
    let client_data_json = body
        .get("client_data_json")
        .or_else(|| body.get("clientDataJSON"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing client_data_json"))?;
    let user_handle = body
        .get("user_handle")
        .or_else(|| body.get("userHandle"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Ok(AuthenticationResponse {
        id: id.to_string(),
        authenticator_data: authenticator_data.to_string(),
        signature: signature.to_string(),
        client_data_json: client_data_json.to_string(),
        user_handle,
    })
}

pub async fn register_finish(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    let challenge_id = body
        .get("challenge_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing challenge_id"))?;
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Passkey")
        .chars()
        .take(64)
        .collect::<String>();

    let reg_state = {
        let mut map = state
            .pending_passkey_reg
            .lock()
            .map_err(|_| AppError::internal(anyhow::anyhow!("lock poisoned")))?;
        map.retain(|_, (exp, _)| *exp > now);
        map.remove(challenge_id)
            .map(|(_, st)| st)
            .ok_or_else(|| AppError::bad_request("invalid or expired registration challenge"))?
    };

    let reg_resp = extract_reg_response(&body)?;
    let wa = build_webauthn(&state);
    let credential = wa
        .finish_registration(&reg_state, &reg_resp)
        .map_err(|e| AppError::bad_request(format!("passkey verification failed: {e}")))?;

    let id = Uuid::new_v4().to_string();
    let cred_id_b64 = b64url_encode(credential.id.as_bytes());
    let cred_id_hash = sha256_hex(credential.id.as_bytes());
    let aaguid = format_aaguid(&credential.aaguid);
    let cred_json =
        serde_json::to_vec(&credential).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let cred_enc = encrypt_db_field(&state.master_key, &cred_aad(&id), &cred_json)?;

    sqlx::query(
        "INSERT INTO owner_passkeys (id, name, credential_id_hash, credential_id_b64, passkey_json_enc, aaguid, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&cred_id_hash)
    .bind(&cred_id_b64)
    .bind(&cred_enc)
    .bind(&aaguid)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "security",
        "passkey_registered",
        "owner",
        Some(json!({ "id": id, "name": name })),
        now,
    )
    .await?;

    Ok(Json(json!({
        "ok": true,
        "id": id,
        "credential_id": cred_id_b64,
        "name": name,
        "aaguid": aaguid,
    })))
}

#[derive(Deserialize)]
pub struct RenamePasskeyReq {
    pub name: String,
}

pub async fn rename(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RenamePasskeyReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(AppError::bad_request("passkey name required"));
    }
    let res = sqlx::query("UPDATE owner_passkeys SET name = ? WHERE id = ?")
        .bind(name.chars().take(64).collect::<String>())
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("passkey not found"));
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
    let res = sqlx::query("DELETE FROM owner_passkeys WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::not_found("passkey not found"));
    }
    append_audit(
        &state.pool,
        "security",
        "passkey_deleted",
        "owner",
        Some(json!({ "id": id })),
        now_utc(),
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("passkey_start:{ip}"), 20, 300, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM owner_passkeys")
        .fetch_one(&state.pool)
        .await?;
    if count == 0 {
        return Err(AppError::bad_request("no passkeys registered"));
    }

    let wa = build_webauthn(&state);
    let (challenge, auth_state) = wa.start_authentication(&[]);
    let challenge_id = random_token_b64url();
    if let Ok(mut map) = state.pending_passkey_auth.lock() {
        map.retain(|_, (exp, _)| *exp > now);
        map.insert(challenge_id.clone(), (now + CHALLENGE_TTL_SECS, auth_state));
    }

    Ok(Json(json!({
        "challenge_id": challenge_id,
        "publicKey": challenge,
    })))
}

pub async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(body): Json<Value>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("passkey_finish:{ip}"), 15, 300, now)
    {
        return Err(AppError::too_many("rate limit exceeded"));
    }

    let challenge_id = body
        .get("challenge_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::bad_request("missing challenge_id"))?;

    let auth_state = {
        let mut map = state
            .pending_passkey_auth
            .lock()
            .map_err(|_| AppError::internal(anyhow::anyhow!("lock poisoned")))?;
        map.retain(|_, (exp, _)| *exp > now);
        map.remove(challenge_id)
            .map(|(_, st)| st)
            .ok_or_else(|| AppError::unauthorized("invalid or expired passkey challenge"))?
    };

    let auth_resp = extract_auth_response(&body)?;
    let cred_id = CredentialId::from_b64url(&auth_resp.id)
        .map_err(|_| AppError::bad_request("invalid credential ID"))?;
    let cred_id_hash = sha256_hex(cred_id.as_bytes());

    let row = sqlx::query(
        "SELECT id, name, passkey_json_enc FROM owner_passkeys WHERE credential_id_hash = ?",
    )
    .bind(&cred_id_hash)
    .fetch_optional(&state.pool)
    .await?
    // Explicit 404 allows client WebAuthn Signal API to prune stale credentials!
    .ok_or_else(|| AppError::not_found("passkey credential not found"))?;

    let row_id: String = row.get("id");
    let enc: String = row.get("passkey_json_enc");
    let cred_raw = decrypt_db_field(&state.master_key, &cred_aad(&row_id), &enc)?;
    let mut stored_cred: PasskeyCredential =
        serde_json::from_slice(&cred_raw).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

    let wa = build_webauthn(&state);
    let outcome = wa
        .finish_authentication(&auth_state, &auth_resp, &stored_cred)
        .map_err(|e| AppError::unauthorized(format!("passkey assertion failed: {e}")))?;

    // Verify userHandle matches owner if present
    let (username, expected_handle, _handle_b64) = owner_identity(&state).await?;
    if let Some(ref uh) = auth_resp.user_handle {
        if let Ok(uh_cred) = CredentialId::from_b64url(uh) {
            if uh_cred.as_bytes() != expected_handle.as_slice() {
                return Err(AppError::unauthorized("passkey user handle mismatch"));
            }
        }
    }

    stored_cred.counter = outcome.new_counter;
    stored_cred.backup_eligible = Some(outcome.backup_eligible);
    stored_cred.backup_state = Some(outcome.backup_state);
    let updated_json =
        serde_json::to_vec(&stored_cred).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let updated_enc = encrypt_db_field(&state.master_key, &cred_aad(&row_id), &updated_json)?;

    sqlx::query("UPDATE owner_passkeys SET passkey_json_enc = ?, last_used_at = ? WHERE id = ?")
        .bind(updated_enc)
        .bind(now)
        .bind(&row_id)
        .execute(&state.pool)
        .await?;

    let locale: String = sqlx::query_scalar("SELECT locale FROM owner_account WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sess = create_session(&state.pool, ua, Some(&ip), now).await?;
    let cookie = Cookie::build((SESSION_COOKIE_NAME, sess.raw_token))
        .path("/")
        .http_only(true)
        .secure(state.config.secure_cookies)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(SESSION_TTL_SECS))
        .build();

    append_audit(
        &state.pool,
        "auth",
        "passkey_login_success",
        &username,
        Some(json!({ "passkey_id": row_id })),
        now,
    )
    .await?;

    Ok((
        jar.add(cookie),
        Json(json!({
            "ok": true,
            "csrf_token": sess.csrf_token,
            "locale": locale,
        })),
    ))
}
