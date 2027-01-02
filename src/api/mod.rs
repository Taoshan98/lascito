pub mod auth;
pub mod guardians;
pub mod heartbeats;
pub mod metrics;
pub mod notifications;
pub mod oidc;
pub mod passkeys;
pub mod portal;
pub mod recipients;
pub mod shared_groups;
pub mod simulation;
pub mod storage;
pub mod switch;
pub mod system;
pub mod vault;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::rejection::JsonRejection;
use axum::extract::DefaultBodyLimit;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post, put};
use axum::{Json, Router};
use axum_extra::extract::cookie::CookieJar;
use rust_embed::RustEmbed;
use serde_json::json;
use sqlx::SqlitePool;
use tower_http::trace::TraceLayer;

use crate::auth::{validate_session, ActiveSession, RateLimiter, SESSION_COOKIE_NAME};
use crate::config::Config;
use crate::crypto::{ct_eq, SecretKey};
use crate::error::{AppError, AppResult};
use crate::state_machine::{load_state, Clock, SystemClock};
use crate::storage::LocalEncryptedFsStore;

#[derive(RustEmbed)]
#[folder = "frontend/dist"]
pub(crate) struct FrontendAssets;

pub type PendingTotp = Arc<Mutex<Option<(String, Vec<String>)>>>;
/// Maps `sha256_hex(login_challenge_token) -> (expires_at, failed_attempts, username)`.
pub type PendingLoginChallenges = Arc<Mutex<HashMap<String, (i64, u32, String)>>>;
pub type PendingPasskeyReg = Arc<Mutex<HashMap<String, (i64, passkey_auth::RegistrationState)>>>;
pub type PendingPasskeyAuth = Arc<Mutex<HashMap<String, (i64, passkey_auth::AuthenticationState)>>>;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Config,
    pub master_key: Arc<SecretKey>,
    pub store: LocalEncryptedFsStore,
    pub rate_limiter: Arc<RateLimiter>,
    /// Temporary `(totp_secret_base32, recovery_code_hashes)` awaiting `/totp/confirm`.
    pub pending_totp: PendingTotp,
    /// Temporary single-use Step-1 -> Step-2 TOTP login challenge tokens (TTL 5m, max 5 attempts).
    pub pending_login_challenges: PendingLoginChallenges,
    /// Temporary WebAuthn registration ceremony states (TTL 5m).
    pub pending_passkey_reg: PendingPasskeyReg,
    /// Temporary WebAuthn authentication ceremony states (TTL 5m).
    pub pending_passkey_auth: PendingPasskeyAuth,
    /// Last on-demand GitHub release check result (in-memory only).
    pub cached_update: Arc<Mutex<Option<system::UpdateCheckResult>>>,
}

impl AppState {
    pub fn new(pool: SqlitePool, config: Config, master_key: Arc<SecretKey>) -> Self {
        let store = LocalEncryptedFsStore::new(config.blobs_dir.clone());
        Self {
            pool,
            config,
            master_key,
            store,
            rate_limiter: Arc::new(RateLimiter::new()),
            pending_totp: Arc::new(Mutex::new(None)),
            pending_login_challenges: Arc::new(Mutex::new(HashMap::new())),
            pending_passkey_reg: Arc::new(Mutex::new(HashMap::new())),
            pending_passkey_auth: Arc::new(Mutex::new(HashMap::new())),
            cached_update: Arc::new(Mutex::new(None)),
        }
    }
}

pub fn now_utc() -> i64 {
    SystemClock.now_utc()
}

pub fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "local".to_string())
}

pub async fn require_session(state: &AppState, jar: &CookieJar) -> AppResult<ActiveSession> {
    let cookie = jar
        .get(SESSION_COOKIE_NAME)
        .ok_or_else(|| AppError::unauthorized("authentication required"))?;
    validate_session(&state.pool, cookie.value(), now_utc())
        .await?
        .ok_or_else(|| AppError::unauthorized("invalid or expired session"))
}

pub async fn require_session_csrf(
    state: &AppState,
    jar: &CookieJar,
    headers: &HeaderMap,
) -> AppResult<ActiveSession> {
    let sess = require_session(state, jar).await?;
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| AppError::forbidden("missing CSRF token"))?;
    if !ct_eq(provided.as_bytes(), sess.csrf_token.as_bytes()) {
        return Err(AppError::forbidden("invalid CSRF token"));
    }
    Ok(sess)
}

pub async fn require_not_locked(state: &AppState) -> AppResult<()> {
    let snap = load_state(&state.pool).await?;
    if snap.state.is_locked() {
        return Err(AppError::locked(
            "switch is DELIVERED_LOCKED (read-only); emergency unlock required",
        ));
    }
    Ok(())
}

pub fn unwrap_optional_json<T>(res: Result<Json<T>, JsonRejection>) -> AppResult<Option<T>> {
    match res {
        Ok(Json(v)) => Ok(Some(v)),
        Err(JsonRejection::MissingJsonContentType(_)) => Ok(None),
        Err(JsonRejection::JsonSyntaxError(e)) if e.body_text().contains("EOF while parsing") => {
            Ok(None)
        }
        Err(e) => Err(AppError::bad_request(format!("invalid JSON body: {e}"))),
    }
}

pub fn build_router(state: AppState) -> Router {
    let max_body = state.config.max_upload_bytes;

    let api = Router::new()
        // Auth & 2FA
        .route("/auth/status", get(auth::status))
        .route("/auth/setup", post(auth::setup))
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/totp/begin", post(auth::totp_begin))
        .route("/auth/totp/confirm", post(auth::totp_confirm))
        .route("/auth/totp/disable", post(auth::totp_disable))
        .route("/auth/change-password", post(auth::change_password))
        .route("/auth/profile", put(auth::update_profile))
        .route("/auth/emergency-unlock", post(auth::emergency_unlock))
        // Passkeys / WebAuthn
        .route("/auth/passkeys", get(passkeys::list))
        .route(
            "/auth/passkeys/register/start",
            post(passkeys::register_start),
        )
        .route(
            "/auth/passkeys/register/finish",
            post(passkeys::register_finish),
        )
        .route(
            "/auth/passkeys/{id}",
            put(passkeys::rename).delete(passkeys::remove),
        )
        .route("/auth/passkeys/login/start", post(passkeys::login_start))
        .route("/auth/passkeys/login/finish", post(passkeys::login_finish))
        // OIDC / SSO
        .route(
            "/auth/oidc/config",
            get(oidc::get_config).put(oidc::put_config),
        )
        .route("/auth/oidc/test", post(oidc::test_discovery))
        .route("/auth/oidc/unlink", post(oidc::unlink))
        .route("/auth/oidc/start", get(oidc::start))
        .route("/auth/oidc/callback", get(oidc::callback))
        // Switch & Audit
        .route("/switch", get(switch::get_switch))
        .route("/switch/config", put(switch::update_config))
        .route("/switch/arm", post(switch::arm))
        .route("/switch/disarm", post(switch::disarm))
        .route("/switch/snooze", post(switch::snooze))
        .route("/switch/snooze/cancel", post(switch::snooze_cancel))
        .route("/switch/checkin", post(switch::admin_checkin))
        .route(
            "/checkin/{token}",
            get(switch::inspect_checkin_token).post(switch::confirm_checkin_token),
        )
        .route("/audit", get(switch::get_audit))
        // Recipients & Composable Envelopes
        .route(
            "/recipients",
            get(recipients::list).post(recipients::create),
        )
        .route(
            "/recipients/{id}",
            get(recipients::get_one)
                .put(recipients::update)
                .delete(recipients::remove),
        )
        .route("/recipients/{id}/items", post(recipients::create_item))
        .route(
            "/recipients/{id}/items/reorder",
            post(recipients::reorder_items),
        )
        .route(
            "/recipients/{id}/items/{item_id}",
            put(recipients::update_item).delete(recipients::delete_item),
        )
        .route(
            "/recipients/{id}/items/{item_id}/copy",
            post(shared_groups::copy_item),
        )
        .route(
            "/recipients/{id}/items/{item_id}/blob",
            get(recipients::download_item_blob),
        )
        // Shared groups (Plan 05 — Zero Blast Radius multi-recipient sharing)
        .route(
            "/shared-groups",
            get(shared_groups::list).post(shared_groups::create),
        )
        .route("/shared-groups/{id}", patch(shared_groups::update))
        .route(
            "/shared-groups/{id}/assignments/{recipient_id}/sync",
            post(shared_groups::sync_assignment),
        )
        .route(
            "/shared-groups/{id}/assignments/{recipient_id}",
            axum::routing::delete(shared_groups::delete_assignment),
        )
        .route(
            "/recipients/{id}/media",
            post(recipients::upload_media).layer(DefaultBodyLimit::max(max_body)),
        )
        .route("/recipients/{id}/invite", post(recipients::create_invite))
        .route(
            "/recipients/{id}/preview-token",
            post(recipients::create_preview_token),
        )
        .route(
            "/recipients/{id}/revoke-tokens",
            post(recipients::revoke_portal_tokens),
        )
        .route("/invite/{token}", get(recipients::inspect_invite))
        .route("/invite/{token}/accept", post(recipients::accept_invite))
        // Heartbeat Clients
        .route(
            "/heartbeats",
            get(heartbeats::list).post(heartbeats::create),
        )
        .route(
            "/heartbeats/{id}",
            patch(heartbeats::update).delete(heartbeats::remove),
        )
        .route("/heartbeat", post(heartbeats::ingest_heartbeat))
        // Guardians
        .route("/guardians", get(guardians::list).post(guardians::create))
        .route(
            "/guardians/{id}",
            put(guardians::update).delete(guardians::remove),
        )
        .route("/guardians/{id}/ping", post(guardians::ping_manual))
        .route("/guardian/{token}", get(guardians::inspect_token))
        .route("/guardian/{token}/pause", post(guardians::pause_by_token))
        .route(
            "/guardian/{token}/confirm",
            post(guardians::confirm_by_token),
        )
        // Recipient Portal
        .route("/portal/{token}", get(portal::get_portal))
        .route("/portal/{token}/unlock", post(portal::unlock_portal))
        .route("/portal/{token}/media/{item_id}", get(portal::stream_media))
        .route("/portal/{token}/download.zip", get(portal::download_zip))
        // Notifications (SMTP + Telegram)
        .route(
            "/notifications/smtp",
            get(notifications::get_smtp).put(notifications::put_smtp),
        )
        .route("/notifications/smtp/test", post(notifications::test_smtp))
        .route(
            "/notifications/smtp/health-check",
            post(notifications::run_smtp_health),
        )
        .route(
            "/notifications/smtp/health-log",
            get(notifications::get_smtp_health_log),
        )
        .route(
            "/notifications/telegram",
            get(notifications::get_telegram).put(notifications::put_telegram),
        )
        .route(
            "/notifications/telegram/test",
            post(notifications::test_telegram),
        )
        .route(
            "/notifications/channels",
            get(notifications::list_notification_channels)
                .post(notifications::create_notification_channel),
        )
        .route(
            "/notifications/channels/{id}",
            put(notifications::update_notification_channel)
                .delete(notifications::delete_notification_channel),
        )
        .route(
            "/notifications/channels/test",
            post(notifications::test_notification_channel),
        )
        // Storage (S3/R2/B2/MinIO encrypted mirror) & Offline Emergency USB Kit
        .route("/storage/s3", get(storage::get_s3).put(storage::put_s3))
        .route("/storage/s3/test", post(storage::test_s3))
        .route("/storage/s3/sync", post(storage::sync_s3))
        .route("/vault/emergency-kit", post(vault::export_emergency_kit))
        // Dry-Run Simulation
        .route("/simulation", get(simulation::get_status))
        .route("/simulation/start", post(simulation::start))
        .route("/simulation/step", post(simulation::step))
        .route("/simulation/reset", post(simulation::reset))
        // System version & on-demand update check
        .route("/system/info", get(system::get_info))
        .route("/system/check-update", post(system::check_update));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics::metrics))
        .nest("/api/v1", api)
        .fallback(static_or_spa)
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn healthz(axum::extract::State(state): axum::extract::State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => (StatusCode::OK, Json(json!({ "ok": true }))).into_response(),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false })),
        )
            .into_response(),
    }
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    resp
}

async fn static_or_spa(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "endpoint not found", "code": "not_found" })),
        )
            .into_response();
    }

    if !path.is_empty() && !path.starts_with("_kit/") {
        if let Some(file) = FrontendAssets::get(path) {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
            if let Ok(hv) = HeaderValue::from_str(mime.as_ref()) {
                resp.headers_mut().insert(header::CONTENT_TYPE, hv);
            }
            if path.starts_with("assets/") {
                resp.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
            }
            return resp;
        }
    }

    match FrontendAssets::get("index.html") {
        Some(file) => {
            let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            resp
        }
        None => (StatusCode::NOT_FOUND, "SPA assets not bundled").into_response(),
    }
}
