use std::time::Duration;

use axum::extract::State;
use axum::Json;
use axum_extra::extract::cookie::CookieJar;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::api::{now_utc, require_session, require_session_csrf, AppState};
use crate::error::{AppError, AppResult};

pub const REPOSITORY_URL: &str = "https://github.com/Taoshan98/lascito";
pub const RELEASES_URL: &str = "https://github.com/Taoshan98/lascito/releases";
pub const DOCKER_IMAGE: &str = "ghcr.io/taoshan98/lascito";
pub const LICENSE: &str = "MIT";

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_name: String,
    pub published_at: Option<String>,
    pub checked_at: i64,
}

#[derive(Debug, Deserialize)]
struct GithubReleasePayload {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = stripped.split(['-', '+']).next().unwrap_or(stripped).trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts
        .next()
        .map(|p| p.parse::<u64>().ok())
        .unwrap_or(Some(0))?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn normalize_version_display(raw: &str) -> String {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .to_string()
}

/// Returns `true` when `candidate` is strictly newer than `current` (comparing `major.minor.patch`).
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

pub async fn get_info(State(state): State<AppState>, jar: CookieJar) -> AppResult<Json<Value>> {
    require_session(&state, &jar).await?;
    let cached_update = state.cached_update.lock().ok().and_then(|g| g.clone());

    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "repository": REPOSITORY_URL,
        "releases_url": RELEASES_URL,
        "license": LICENSE,
        "image": DOCKER_IMAGE,
        "cached_update": cached_update,
    })))
}

pub async fn check_update(
    State(state): State<AppState>,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
) -> AppResult<Json<UpdateCheckResult>> {
    let sess = require_session_csrf(&state, &jar, &headers).await?;
    let now = now_utc();
    if !state
        .rate_limiter
        .allow(&format!("check_update:{}", sess.id), 10, 300, now)
    {
        return Err(AppError::too_many(
            "too many update checks; please try again shortly",
        ));
    }

    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent(format!("Lascito/{current}"))
        .build()
        .map_err(|_| AppError::bad_gateway("unable to initialize update client"))?;

    let resp = client
        .get(&state.config.github_releases_api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| AppError::bad_gateway("unable to reach release server"))?;

    if !resp.status().is_success() {
        return Err(AppError::bad_gateway(format!(
            "release server returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let payload: GithubReleasePayload = resp
        .json()
        .await
        .map_err(|_| AppError::bad_gateway("invalid response from release server"))?;

    let latest_version = normalize_version_display(&payload.tag_name);
    let update_available = is_newer_version(&current, &payload.tag_name);
    let release_url = payload
        .html_url
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
        .unwrap_or_else(|| RELEASES_URL.to_string());
    let release_name = payload
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("v{latest_version}"));

    let result = UpdateCheckResult {
        current_version: current,
        latest_version,
        update_available,
        release_url,
        release_name,
        published_at: payload.published_at.filter(|s| !s.trim().is_empty()),
        checked_at: now,
    };

    if let Ok(mut guard) = state.cached_update.lock() {
        *guard = Some(result.clone());
    }

    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::is_newer_version;

    #[test]
    fn compares_semver_versions_correctly() {
        assert!(is_newer_version("1.3.0", "v1.3.1"));
        assert!(is_newer_version("1.3.0", "1.4.0"));
        assert!(is_newer_version("1.3.0", "V2.0.0"));
        assert!(is_newer_version("1.9.0", "1.10.0"));
        assert!(is_newer_version("1.3.0", "1.3.1-rc.1"));
        assert!(!is_newer_version("1.3.0", "1.3.0"));
        assert!(!is_newer_version("1.3.0", "v1.3.0"));
        assert!(!is_newer_version("1.3.0", "1.2.9"));
        assert!(!is_newer_version("1.3.0", "0.99.99"));
        assert!(!is_newer_version("1.3.0", "not-a-version"));
        assert!(!is_newer_version("1.3.0", "1.2.3.4"));
        assert!(!is_newer_version("1.3.0", ""));
    }
}
