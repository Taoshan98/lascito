use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{
    client_ip, now_utc, require_not_locked, require_session, require_session_csrf, AppState,
};
use crate::auth::{
    consume_recovery_code, create_session, delete_session, generate_recovery_codes,
    generate_totp_enrollment, hash_password, validate_password_policy, verify_password,
    verify_totp_code, SESSION_COOKIE_NAME, SESSION_TTL_SECS,
};
use crate::crypto::{decrypt_db_field, encrypt_db_field, random_token_b64url, sha256_hex};
use crate::error::{AppError, AppResult};
use crate::i18n::SupportedLocale;
use crate::state_machine::{append_audit, emergency_unlock as sm_emergency_unlock, load_state};

pub async fn status(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let owner_row = sqlx::query(
        "SELECT username, email, simulation_email, totp_enabled, locale FROM owner_account WHERE id = 1",
    )
    .fetch_optional(&state.pool)
    .await?;

    let snap = load_state(&state.pool).await?;

    let Some(owner) = owner_row else {
        return Ok(Json(json!({
            "initialized": false,
            "authenticated": false,
            "switch_state": snap.state.as_str(),
            "locale": "it"
        })));
    };

    let sess = match jar.get(SESSION_COOKIE_NAME) {
        Some(c) => crate::auth::validate_session(&state.pool, c.value(), now_utc()).await?,
        None => None,
    };

    let passkey_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM owner_passkeys")
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);
    let oidc_row = sqlx::query("SELECT enabled, provider_name FROM oidc_config WHERE id = 1")
        .fetch_optional(&state.pool)
        .await
        .ok()
        .flatten();
    let (oidc_enabled, oidc_provider_name) = match oidc_row {
        Some(r) => (
            r.get::<i64, _>("enabled") != 0,
            r.get::<String, _>("provider_name"),
        ),
        None => (false, String::new()),
    };

    let locale: String = owner.get("locale");
    if let Some(s) = sess {
        let username: String = owner.get("username");
        let email: String = owner.get("email");
        let simulation_email: String = owner.get("simulation_email");
        let totp_enabled: i64 = owner.get("totp_enabled");
        let remaining_codes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(json_array_length(recovery_codes_hash_json), 0) FROM owner_account WHERE id = 1",
        )
        .fetch_one(&state.pool)
        .await
        .unwrap_or(0);

        let cached_update = state.cached_update.lock().ok().and_then(|g| g.clone());
        let update_available = cached_update
            .as_ref()
            .map(|u| u.update_available)
            .unwrap_or(false);
        let latest_version = cached_update.as_ref().map(|u| u.latest_version.clone());

        Ok(Json(json!({
            "initialized": true,
            "authenticated": true,
            "csrf_token": s.csrf_token,
            "version": env!("CARGO_PKG_VERSION"),
            "update_available": update_available,
            "latest_version": latest_version,
            "passkeys_enabled": passkey_count > 0,
            "oidc_enabled": oidc_enabled,
            "oidc_provider_name": oidc_provider_name,
            "owner": {
                "username": username,
                "email": email,
                "simulation_email": simulation_email,
                "totp_enabled": totp_enabled != 0,
                "recovery_codes_remaining": remaining_codes,
                "locale": locale,
            },
            "switch_state": snap.state.as_str(),
            "locale": locale,
        })))
    } else {
        let totp_enabled: i64 = owner.get("totp_enabled");
        Ok(Json(json!({
            "initialized": true,
            "authenticated": false,
            "totp_required": totp_enabled != 0,
            "passkeys_enabled": passkey_count > 0,
            "oidc_enabled": oidc_enabled,
            "oidc_provider_name": oidc_provider_name,
            "switch_state": snap.state.as_str(),
            "locale": locale,
        })))
    }
}

#[derive(Deserialize)]
pub struct SetupReq {
    pub username: String,
    pub email: String,
    pub simulation_email: Option<String>,
    pub password: String,
    pub locale: Option<String>,
}

pub async fn setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<SetupReq>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM owner_account")
        .fetch_one(&state.pool)
        .await?;
    if exists > 0 {
        return Err(AppError::conflict("owner account already initialized"));
    }

    let username = req.username.trim();
    let email = req.email.trim();
    if username.len() < 2 || !email.contains('@') {
        return Err(AppError::bad_request(
            "valid username and email are required",
        ));
    }
    let sim_email = req
        .simulation_email
        .as_deref()
        .map(str::trim)
        .filter(|s| s.contains('@'))
        .unwrap_or(email);
    validate_password_policy(&req.password).map_err(|e| AppError::bad_request(e.to_string()))?;

    let locale = req
        .locale
        .as_deref()
        .and_then(SupportedLocale::parse)
        .unwrap_or(SupportedLocale::It)
        .as_str();

    let pw_hash = hash_password(&req.password)?;
    let now = now_utc();

    sqlx::query(
        "INSERT INTO owner_account (id, username, password_hash, email, simulation_email, totp_enabled, locale, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(username)
    .bind(pw_hash)
    .bind(email)
    .bind(sim_email)
    .bind(locale)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(&state.pool, "auth", "owner_setup", username, None, now).await?;

    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let ip = client_ip(&headers);
    let sess = create_session(&state.pool, ua, Some(&ip), now).await?;
    let cookie = build_session_cookie(&sess.raw_token, state.config.secure_cookies);

    Ok((
        jar.add(cookie),
        Json(json!({
            "ok": true,
            "csrf_token": sess.csrf_token,
            "locale": locale
        })),
    ))
}

const LOGIN_CHALLENGE_TTL_SECS: i64 = 300;
const LOGIN_CHALLENGE_MAX_ATTEMPTS: u32 = 5;

#[derive(Deserialize)]
pub struct LoginReq {
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_code: Option<String>,
    pub login_challenge_token: Option<String>,
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Json(req): Json<LoginReq>,
) -> AppResult<(CookieJar, Json<Value>)> {
    let now = now_utc();
    let ip = client_ip(&headers);

    // Step 2: verify OTP using single-use short-lived challenge token (no password re-sent)
    if let Some(raw_token) = req
        .login_challenge_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !state
            .rate_limiter
            .allow(&format!("login_totp:{}", ip), 10, 300, now)
        {
            return Err(AppError::too_many(
                "too many verification attempts; please wait a few minutes",
            ));
        }

        let chal_hash = sha256_hex(raw_token.as_bytes());
        let expected_user = {
            let mut map = state
                .pending_login_challenges
                .lock()
                .map_err(|_| AppError::internal(anyhow::anyhow!("lock poisoned")))?;
            map.retain(|_, (exp, _, _)| *exp > now);
            let Some((exp, _, user)) = map.get(&chal_hash) else {
                return Err(AppError::unauthorized("invalid or expired login challenge"));
            };
            if *exp <= now {
                map.remove(&chal_hash);
                return Err(AppError::unauthorized("login challenge expired"));
            }
            user.clone()
        };

        let code = req
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| AppError::unauthorized("TOTP code required"))?;

        let row = sqlx::query(
            "SELECT username, totp_enabled, totp_secret_enc, locale FROM owner_account WHERE id = 1",
        )
        .fetch_optional(&state.pool)
        .await?
        .ok_or_else(|| AppError::bad_request("system not initialized"))?;

        let db_user: String = row.get("username");
        let totp_enabled: i64 = row.get("totp_enabled");
        let totp_secret_enc: Option<String> = row.get("totp_secret_enc");
        let locale: String = row.get("locale");

        if db_user != expected_user || totp_enabled == 0 {
            if let Ok(mut map) = state.pending_login_challenges.lock() {
                map.remove(&chal_hash);
            }
            return Err(AppError::unauthorized("invalid login challenge"));
        }

        let enc = totp_secret_enc
            .ok_or_else(|| AppError::internal(anyhow::anyhow!("missing encrypted TOTP secret")))?;
        let secret_bytes = decrypt_db_field(&state.master_key, "owner:totp", &enc)?;
        let secret_b32 = String::from_utf8(secret_bytes)
            .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;

        if !verify_totp_code(&secret_b32, &db_user, code) {
            if let Ok(mut map) = state.pending_login_challenges.lock() {
                if let Some(entry) = map.get_mut(&chal_hash) {
                    entry.1 = entry.1.saturating_add(1);
                    if entry.1 >= LOGIN_CHALLENGE_MAX_ATTEMPTS {
                        map.remove(&chal_hash);
                    }
                }
            }
            append_audit(&state.pool, "auth", "totp_failed", &ip, None, now).await?;
            return Err(AppError::unauthorized("invalid TOTP code"));
        }

        if let Ok(mut map) = state.pending_login_challenges.lock() {
            map.remove(&chal_hash);
        }

        let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
        let sess = create_session(&state.pool, ua, Some(&ip), now).await?;
        let cookie = build_session_cookie(&sess.raw_token, state.config.secure_cookies);
        append_audit(&state.pool, "auth", "login_success", &db_user, None, now).await?;

        return Ok((
            jar.add(cookie),
            Json(json!({
                "ok": true,
                "csrf_token": sess.csrf_token,
                "locale": locale
            })),
        ));
    }

    // Step 1: verify username + password
    if !state
        .rate_limiter
        .allow(&format!("login:{}", ip), 10, 300, now)
    {
        return Err(AppError::too_many(
            "too many login attempts; please wait a few minutes",
        ));
    }

    let (Some(username), Some(password)) = (
        req.username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        req.password.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return Err(AppError::bad_request("username and password are required"));
    };

    let row = sqlx::query(
        "SELECT username, email, password_hash, totp_enabled, totp_secret_enc, locale FROM owner_account WHERE id = 1",
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(|| AppError::bad_request("system not initialized"))?;

    let db_user: String = row.get("username");
    let db_email: String = row.get("email");
    let pw_hash: String = row.get("password_hash");
    let totp_enabled: i64 = row.get("totp_enabled");
    let totp_secret_enc: Option<String> = row.get("totp_secret_enc");
    let locale: String = row.get("locale");

    let identifier_matches = username == db_user || username.eq_ignore_ascii_case(db_email.trim());
    if !identifier_matches || !verify_password(password, &pw_hash) {
        append_audit(&state.pool, "auth", "login_failed", &ip, None, now).await?;
        return Err(AppError::unauthorized("invalid credentials"));
    }

    if totp_enabled != 0 {
        let inline_code = req
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(code) = inline_code {
            let enc = totp_secret_enc.ok_or_else(|| {
                AppError::internal(anyhow::anyhow!("missing encrypted TOTP secret"))
            })?;
            let secret_bytes = decrypt_db_field(&state.master_key, "owner:totp", &enc)?;
            let secret_b32 = String::from_utf8(secret_bytes)
                .map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
            if !verify_totp_code(&secret_b32, &db_user, code) {
                append_audit(&state.pool, "auth", "totp_failed", &ip, None, now).await?;
                return Err(AppError::unauthorized("invalid TOTP code"));
            }
        } else {
            // Issue short-lived single-use challenge token (NO session cookie yet!)
            let raw_challenge = random_token_b64url();
            let chal_hash = sha256_hex(raw_challenge.as_bytes());
            if let Ok(mut map) = state.pending_login_challenges.lock() {
                map.retain(|_, (exp, _, _)| *exp > now);
                map.insert(
                    chal_hash,
                    (now + LOGIN_CHALLENGE_TTL_SECS, 0, db_user.clone()),
                );
            }
            return Ok((
                jar,
                Json(json!({
                    "ok": false,
                    "totp_required": true,
                    "code": "totp_required",
                    "login_challenge_token": raw_challenge,
                    "expires_in": LOGIN_CHALLENGE_TTL_SECS,
                })),
            ));
        }
    }

    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let sess = create_session(&state.pool, ua, Some(&ip), now).await?;
    let cookie = build_session_cookie(&sess.raw_token, state.config.secure_cookies);
    append_audit(&state.pool, "auth", "login_success", &db_user, None, now).await?;

    Ok((
        jar.add(cookie),
        Json(json!({
            "ok": true,
            "csrf_token": sess.csrf_token,
            "locale": locale
        })),
    ))
}

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> AppResult<(CookieJar, Json<Value>)> {
    if let Some(c) = jar.get(SESSION_COOKIE_NAME) {
        let _ = delete_session(&state.pool, c.value()).await;
    }
    let removal = Cookie::build((SESSION_COOKIE_NAME, ""))
        .path("/")
        .max_age(time::Duration::seconds(0))
        .http_only(true)
        .secure(state.config.secure_cookies)
        .same_site(SameSite::Lax)
        .build();
    Ok((jar.add(removal), Json(json!({ "ok": true }))))
}

pub async fn totp_begin(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let username: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    let (secret_b32, otpauth_url, qr_base64) = generate_totp_enrollment(&username)?;
    let (raw_codes, code_hashes) = generate_recovery_codes();
    if let Ok(mut pending) = state.pending_totp.lock() {
        *pending = Some((secret_b32.clone(), code_hashes));
    }
    Ok(Json(json!({
        "secret_base32": secret_b32,
        "otpauth_url": otpauth_url,
        "qr_png_base64": qr_base64,
        "recovery_codes": raw_codes,
    })))
}

#[derive(Deserialize)]
pub struct TotpCodeReq {
    pub code: String,
}

pub async fn totp_confirm(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<TotpCodeReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let username: String = sqlx::query_scalar("SELECT username FROM owner_account WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;

    let (secret_b32, hashes) = {
        let guard = state
            .pending_totp
            .lock()
            .map_err(|_| AppError::internal(anyhow::anyhow!("lock poisoned")))?;
        guard
            .clone()
            .ok_or_else(|| AppError::bad_request("no pending TOTP enrollment"))?
    };

    if !verify_totp_code(&secret_b32, &username, &req.code) {
        return Err(AppError::bad_request("invalid 6-digit verification code"));
    }

    let enc = encrypt_db_field(&state.master_key, "owner:totp", secret_b32.as_bytes())?;
    let hashes_json =
        serde_json::to_string(&hashes).map_err(|e| AppError::internal(anyhow::Error::new(e)))?;
    let now = now_utc();

    sqlx::query(
        "UPDATE owner_account
         SET totp_secret_enc = ?, totp_enabled = 1, recovery_codes_hash_json = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(enc)
    .bind(hashes_json)
    .bind(now)
    .execute(&state.pool)
    .await?;

    if let Ok(mut guard) = state.pending_totp.lock() {
        *guard = None;
    }
    append_audit(
        &state.pool,
        "security",
        "totp_enabled",
        &username,
        None,
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct TotpDisableReq {
    pub password: String,
    pub totp_code: String,
}

pub async fn totp_disable(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<TotpDisableReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let row = sqlx::query(
        "SELECT username, password_hash, totp_secret_enc FROM owner_account WHERE id = 1",
    )
    .fetch_one(&state.pool)
    .await?;
    let username: String = row.get("username");
    let pw_hash: String = row.get("password_hash");
    let enc: Option<String> = row.get("totp_secret_enc");

    if !verify_password(&req.password, &pw_hash) {
        return Err(AppError::unauthorized("invalid password"));
    }
    if let Some(e) = enc {
        let secret_b32 = String::from_utf8(decrypt_db_field(&state.master_key, "owner:totp", &e)?)
            .map_err(|err| AppError::internal(anyhow::Error::new(err)))?;
        if !verify_totp_code(&secret_b32, &username, &req.totp_code) {
            return Err(AppError::unauthorized("invalid TOTP code"));
        }
    }

    let now = now_utc();
    sqlx::query(
        "UPDATE owner_account SET totp_enabled = 0, totp_secret_enc = NULL, updated_at = ? WHERE id = 1",
    )
    .bind(now)
    .execute(&state.pool)
    .await?;
    append_audit(
        &state.pool,
        "security",
        "totp_disabled",
        &username,
        None,
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct EmergencyUnlockReq {
    pub recovery_code: String,
    pub totp_code: Option<String>,
}

pub async fn emergency_unlock(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<EmergencyUnlockReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let _ = require_session_csrf(&state, &jar, &headers).await?;

    let row = sqlx::query(
        "SELECT username, totp_enabled, totp_secret_enc FROM owner_account WHERE id = 1",
    )
    .fetch_one(&state.pool)
    .await?;
    let username: String = row.get("username");
    let totp_enabled: i64 = row.get("totp_enabled");
    let enc: Option<String> = row.get("totp_secret_enc");

    if totp_enabled != 0 {
        let code = req
            .totp_code
            .as_deref()
            .ok_or_else(|| AppError::unauthorized("TOTP code required for emergency unlock"))?;
        let e = enc.ok_or_else(|| AppError::internal(anyhow::anyhow!("missing TOTP secret")))?;
        let secret_b32 = String::from_utf8(decrypt_db_field(&state.master_key, "owner:totp", &e)?)
            .map_err(|err| AppError::internal(anyhow::Error::new(err)))?;
        if !verify_totp_code(&secret_b32, &username, code) {
            return Err(AppError::unauthorized("invalid TOTP code"));
        }
    }

    if !consume_recovery_code(&state.pool, &req.recovery_code).await? {
        return Err(AppError::unauthorized(
            "invalid or already-used recovery code",
        ));
    }

    let snap = sm_emergency_unlock(&state.pool, now_utc(), &username)
        .await
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "ok": true, "state": snap })))
}

#[derive(Deserialize)]
pub struct ChangePasswordReq {
    pub current_password: String,
    pub new_password: String,
}

pub async fn change_password(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<ChangePasswordReq>,
) -> AppResult<Json<Value>> {
    let sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    let row = sqlx::query("SELECT username, password_hash FROM owner_account WHERE id = 1")
        .fetch_one(&state.pool)
        .await?;
    let username: String = row.get("username");
    let current_hash: String = row.get("password_hash");

    if !verify_password(&req.current_password, &current_hash) {
        return Err(AppError::unauthorized("invalid current password"));
    }
    validate_password_policy(&req.new_password)
        .map_err(|e| AppError::bad_request(e.to_string()))?;

    let new_hash = hash_password(&req.new_password)?;
    sqlx::query("UPDATE owner_account SET password_hash = ?, updated_at = ? WHERE id = 1")
        .bind(new_hash)
        .bind(now)
        .execute(&state.pool)
        .await?;

    // Invalidate all other sessions while keeping the caller's active session.
    sqlx::query("DELETE FROM sessions WHERE id != ?")
        .bind(&sess.id)
        .execute(&state.pool)
        .await?;

    append_audit(
        &state.pool,
        "security",
        "password_changed",
        &username,
        None,
        now,
    )
    .await?;

    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct UpdateProfileReq {
    pub email: Option<String>,
    pub simulation_email: Option<String>,
    pub locale: Option<String>,
}

pub async fn update_profile(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<UpdateProfileReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    require_not_locked(&state).await?;

    let row = sqlx::query(
        "SELECT username, email, simulation_email, locale FROM owner_account WHERE id = 1",
    )
    .fetch_one(&state.pool)
    .await?;
    let username: String = row.get("username");
    let cur_email: String = row.get("email");
    let cur_sim_email: String = row.get("simulation_email");
    let cur_locale: String = row.get("locale");

    let next_email = match req.email {
        Some(e) => {
            let trimmed = e.trim().to_string();
            if !trimmed.contains('@') {
                return Err(AppError::bad_request("valid email is required"));
            }
            trimmed
        }
        None => cur_email,
    };

    let next_sim_email = match req.simulation_email {
        Some(e) => {
            let trimmed = e.trim().to_string();
            if !trimmed.contains('@') {
                return Err(AppError::bad_request("valid simulation email is required"));
            }
            trimmed
        }
        None => cur_sim_email,
    };

    let next_locale = match req.locale.as_deref() {
        Some(raw) => SupportedLocale::parse(raw)
            .ok_or_else(|| AppError::bad_request(format!("unsupported locale: {}", raw)))?
            .as_str()
            .to_string(),
        None => cur_locale,
    };

    let now = now_utc();
    sqlx::query(
        "UPDATE owner_account SET email = ?, simulation_email = ?, locale = ?, updated_at = ? WHERE id = 1",
    )
    .bind(&next_email)
    .bind(&next_sim_email)
    .bind(&next_locale)
    .bind(now)
    .execute(&state.pool)
    .await?;

    append_audit(
        &state.pool,
        "account",
        "profile_updated",
        &username,
        Some(json!({ "locale": next_locale })),
        now,
    )
    .await?;

    Ok(Json(json!({ "ok": true, "locale": next_locale })))
}

fn build_session_cookie(raw_token: &str, secure: bool) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE_NAME, raw_token.to_string()))
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(SESSION_TTL_SECS))
        .build()
}
