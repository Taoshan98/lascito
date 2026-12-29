//! OIDC / SSO REST handlers with strict single-owner pinning and encrypted `HttpOnly` flow cookie.

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;

use crate::api::{client_ip, now_utc, require_session, require_session_csrf, AppState};
use crate::auth::oidc::{
    build_http_client, fetch_discovery_and_jwks, generate_pkce_pair, load_oidc_settings,
    normalize_issuer, save_oidc_settings, verify_id_token, OidcSaveParams,
};
use crate::auth::{create_session, SESSION_COOKIE_NAME, SESSION_TTL_SECS};
use crate::crypto::{ct_eq, decrypt_db_field, encrypt_db_field, random_token_b64url};
use crate::error::{AppError, AppResult};
use crate::state_machine::append_audit;

const OIDC_FLOW_COOKIE: &str = "lascito_oidc_flow";
const OIDC_FLOW_TTL_SECS: i64 = 600;

#[derive(Serialize, Deserialize)]
struct OidcFlowCookie {
    state: String,
    nonce: String,
    verifier: String,
    exp: i64,
}

fn redirect_uri(public_url: &str) -> String {
    format!(
        "{}/api/v1/auth/oidc/callback",
        public_url.trim_end_matches('/')
    )
}

pub async fn get_config(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    let _sess = require_session(&state, &jar).await?;
    let cfg = load_oidc_settings(&state.pool, &state.master_key).await?;
    Ok(Json(json!({
        "enabled": cfg.enabled,
        "provider_name": cfg.provider_name,
        "issuer_url": cfg.issuer_url,
        "client_id": cfg.client_id,
        "has_client_secret": cfg.client_secret.is_some(),
        "scopes": cfg.scopes,
        "linked_subject": cfg.linked_subject,
        "linked_issuer": cfg.linked_issuer,
        "allow_email_match": cfg.allow_email_match,
        "redirect_uri": redirect_uri(&state.config.public_url),
    })))
}

#[derive(Deserialize)]
pub struct PutOidcReq {
    pub enabled: bool,
    pub provider_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Option<String>,
    pub allow_email_match: Option<bool>,
}

pub async fn put_config(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    Json(req): Json<PutOidcReq>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();

    if req.enabled {
        let _ =
            normalize_issuer(&req.issuer_url).map_err(|e| AppError::bad_request(e.to_string()))?;
        if req.client_id.trim().is_empty() {
            return Err(AppError::bad_request("OIDC client_id is required"));
        }
    }

    save_oidc_settings(
        &state.pool,
        &state.master_key,
        OidcSaveParams {
            enabled: req.enabled,
            provider_name: &req.provider_name,
            issuer_url: &req.issuer_url,
            client_id: &req.client_id,
            new_client_secret: req.client_secret.as_deref(),
            scopes: req.scopes.as_deref().unwrap_or("openid email profile"),
            allow_email_match: req.allow_email_match.unwrap_or(true),
        },
        now,
    )
    .await?;

    append_audit(
        &state.pool,
        "security",
        "oidc_config_updated",
        "owner",
        Some(json!({ "enabled": req.enabled, "provider": req.provider_name.trim() })),
        now,
    )
    .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize, Default)]
pub struct TestOidcReq {
    pub issuer_url: Option<String>,
}

pub async fn test_discovery(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
    body: Option<Json<TestOidcReq>>,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let stored = load_oidc_settings(&state.pool, &state.master_key).await?;
    let issuer = body
        .and_then(|Json(b)| b.issuer_url)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(stored.issuer_url);
    let issuer = normalize_issuer(&issuer).map_err(|e| AppError::bad_request(e.to_string()))?;

    let (disc, jwks) = fetch_discovery_and_jwks(&issuer)
        .await
        .map_err(|e| AppError::bad_request(e.to_string()))?;
    Ok(Json(json!({
        "ok": true,
        "issuer": disc.issuer,
        "keys_count": jwks.keys.len(),
        "authorization_endpoint": disc.authorization_endpoint,
    })))
}

pub async fn unlink(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: HeaderMap,
) -> AppResult<Json<Value>> {
    let _sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    sqlx::query(
        "UPDATE oidc_config SET linked_subject = NULL, linked_issuer = NULL, updated_at = ? WHERE id = 1",
    )
    .bind(now)
    .execute(&state.pool)
    .await?;
    append_audit(&state.pool, "security", "oidc_unlinked", "owner", None, now).await?;
    Ok(Json(json!({ "ok": true })))
}

pub async fn start(State(state): State<AppState>, jar: CookieJar) -> Response {
    let cfg = match load_oidc_settings(&state.pool, &state.master_key).await {
        Ok(c) if c.enabled && !c.issuer_url.is_empty() && !c.client_id.is_empty() => c,
        _ => return Redirect::to("/?oidc_error=disabled").into_response(),
    };

    let Ok((disc, _jwks)) = fetch_discovery_and_jwks(&cfg.issuer_url).await else {
        return Redirect::to("/?oidc_error=discovery_failed").into_response();
    };

    let flow_state = random_token_b64url();
    let nonce = random_token_b64url();
    let (verifier, challenge) = generate_pkce_pair();
    let flow = OidcFlowCookie {
        state: flow_state.clone(),
        nonce: nonce.clone(),
        verifier,
        exp: now_utc() + OIDC_FLOW_TTL_SECS,
    };

    let Ok(flow_raw) = serde_json::to_vec(&flow) else {
        return Redirect::to("/?oidc_error=internal").into_response();
    };
    let Ok(flow_enc) = encrypt_db_field(&state.master_key, "oidc:flow", &flow_raw) else {
        return Redirect::to("/?oidc_error=internal").into_response();
    };

    let Ok(mut auth_url) = url::Url::parse(&disc.authorization_endpoint) else {
        return Redirect::to("/?oidc_error=discovery_failed").into_response();
    };
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", &cfg.client_id);
        qp.append_pair("redirect_uri", &redirect_uri(&state.config.public_url));
        qp.append_pair("scope", &cfg.scopes);
        qp.append_pair("state", &flow_state);
        qp.append_pair("nonce", &nonce);
        qp.append_pair("code_challenge", &challenge);
        qp.append_pair("code_challenge_method", "S256");
    }

    let cookie = Cookie::build((OIDC_FLOW_COOKIE, flow_enc))
        .path("/")
        .http_only(true)
        .secure(state.config.secure_cookies)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(OIDC_FLOW_TTL_SECS))
        .build();

    (jar.add(cookie), Redirect::to(auth_url.as_str())).into_response()
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

fn clear_flow_cookie(jar: CookieJar, secure: bool) -> CookieJar {
    let removal = Cookie::build((OIDC_FLOW_COOKIE, ""))
        .path("/")
        .max_age(time::Duration::seconds(0))
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .build();
    jar.add(removal)
}

pub async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let now = now_utc();
    let ip = client_ip(&headers);
    if !state
        .rate_limiter
        .allow(&format!("oidc_cb:{ip}"), 15, 300, now)
    {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=rate_limited"),
        )
            .into_response();
    }
    if q.error.is_some() {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=provider_error"),
        )
            .into_response();
    }

    let Some(flow_enc) = jar.get(OIDC_FLOW_COOKIE).map(|c| c.value().to_string()) else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=missing_state"),
        )
            .into_response();
    };
    let Ok(flow_bytes) = decrypt_db_field(&state.master_key, "oidc:flow", &flow_enc) else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=invalid_state"),
        )
            .into_response();
    };
    let Ok(flow): Result<OidcFlowCookie, _> = serde_json::from_slice(&flow_bytes) else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=invalid_state"),
        )
            .into_response();
    };
    if flow.exp <= now {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=expired_state"),
        )
            .into_response();
    }
    let Some(got_state) = q.state.as_deref() else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=invalid_state"),
        )
            .into_response();
    };
    if !ct_eq(got_state.as_bytes(), flow.state.as_bytes()) {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=invalid_state"),
        )
            .into_response();
    }
    let Some(code) = q.code.as_deref().filter(|s| !s.is_empty()) else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=missing_code"),
        )
            .into_response();
    };

    let cfg = match load_oidc_settings(&state.pool, &state.master_key).await {
        Ok(c) if c.enabled && !c.issuer_url.is_empty() && !c.client_id.is_empty() => c,
        _ => {
            return (
                clear_flow_cookie(jar, state.config.secure_cookies),
                Redirect::to("/?oidc_error=disabled"),
            )
                .into_response()
        }
    };

    let Ok((disc, jwks)) = fetch_discovery_and_jwks(&cfg.issuer_url).await else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=discovery_failed"),
        )
            .into_response();
    };

    // Exchange authorization code for tokens
    let Ok(client) = build_http_client() else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=internal"),
        )
            .into_response();
    };
    let cb_uri = redirect_uri(&state.config.public_url);
    let form_body = {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        serializer
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", code)
            .append_pair("redirect_uri", &cb_uri)
            .append_pair("client_id", &cfg.client_id)
            .append_pair("code_verifier", &flow.verifier);
        if let Some(ref sec) = cfg.client_secret {
            serializer.append_pair("client_secret", sec);
        }
        serializer.finish()
    };

    let Ok(tok_resp) = client
        .post(&disc.token_endpoint)
        .header(
            axum::http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form_body)
        .send()
        .await
    else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=token_exchange"),
        )
            .into_response();
    };
    if !tok_resp.status().is_success() {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=token_exchange"),
        )
            .into_response();
    }
    let Ok(tok_json): Result<Value, _> = tok_resp.json().await else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=token_exchange"),
        )
            .into_response();
    };
    let Some(id_token) = tok_json.get("id_token").and_then(|v| v.as_str()) else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=missing_id_token"),
        )
            .into_response();
    };

    let claims = match verify_id_token(id_token, &jwks, &disc.issuer, &cfg.client_id, &flow.nonce) {
        Ok(c) => c,
        Err(_) => {
            let _ = append_audit(&state.pool, "auth", "oidc_invalid_token", &ip, None, now).await;
            return (
                clear_flow_cookie(jar, state.config.secure_cookies),
                Redirect::to("/?oidc_error=invalid_token"),
            )
                .into_response();
        }
    };

    // Strict single-owner pinning: ZERO auto-registration!
    let owner_row = match sqlx::query("SELECT username, email FROM owner_account WHERE id = 1")
        .fetch_optional(&state.pool)
        .await
    {
        Ok(Some(r)) => r,
        _ => {
            return (
                clear_flow_cookie(jar, state.config.secure_cookies),
                Redirect::to("/?oidc_error=not_initialized"),
            )
                .into_response()
        }
    };
    let owner_user: String = owner_row.get("username");
    let owner_email: String = owner_row.get("email");

    let authorized = match (cfg.linked_issuer.as_deref(), cfg.linked_subject.as_deref()) {
        (Some(li), Some(ls)) => {
            li.trim_end_matches('/') == claims.iss.trim_end_matches('/') && ls == claims.sub
        }
        _ => {
            let email_ok = cfg.allow_email_match
                && claims.email_verified == Some(true)
                && claims
                    .email
                    .as_deref()
                    .map(|e| e.eq_ignore_ascii_case(&owner_email))
                    .unwrap_or(false);
            if email_ok {
                let _ = sqlx::query(
                    "UPDATE oidc_config SET linked_issuer = ?, linked_subject = ?, updated_at = ? WHERE id = 1",
                )
                .bind(&claims.iss)
                .bind(&claims.sub)
                .bind(now)
                .execute(&state.pool)
                .await;
            }
            email_ok
        }
    };

    if !authorized {
        let _ = append_audit(&state.pool, "auth", "oidc_denied", &ip, None, now).await;
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=unauthorized"),
        )
            .into_response();
    }

    let ua = headers.get("user-agent").and_then(|v| v.to_str().ok());
    let Ok(sess) = create_session(&state.pool, ua, Some(&ip), now).await else {
        return (
            clear_flow_cookie(jar, state.config.secure_cookies),
            Redirect::to("/?oidc_error=internal"),
        )
            .into_response();
    };
    let _ = append_audit(
        &state.pool,
        "auth",
        "oidc_login_success",
        &owner_user,
        None,
        now,
    )
    .await;

    let session_cookie = Cookie::build((SESSION_COOKIE_NAME, sess.raw_token))
        .path("/")
        .http_only(true)
        .secure(state.config.secure_cookies)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(SESSION_TTL_SECS))
        .build();

    (
        clear_flow_cookie(jar, state.config.secure_cookies).add(session_cookie),
        Redirect::to("/"),
    )
        .into_response()
}
