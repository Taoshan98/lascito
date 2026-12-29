//! Authentication, 2FA TOTP, OIDC/SSO, Recovery Codes, Sessions, CSRF, and Rate Limiting.

pub mod oidc;

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};
use argon2::password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use sqlx::{Row, SqlitePool};
use totp_rs::{Algorithm as TotpAlg, Builder as TotpBuilder, Secret as TotpSecret, Totp};
use uuid::Uuid;

use crate::crypto::{random_bytes, random_token_b64url, sha256_hex};

pub const SESSION_COOKIE_NAME: &str = "lascito_session";
pub const SESSION_TTL_SECS: i64 = 7 * 86_400;

/// Hashes a password or soft PIN using Argon2id (64 MiB, 3 iterations, 1 lane).
pub fn hash_password(password: &str) -> Result<String> {
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|e| anyhow!("invalid Argon2id params: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let hash = argon2
        .hash_password(password.as_bytes())
        .map_err(|e| anyhow!("Argon2id hashing failed: {}", e))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_totp_enrollment(username: &str) -> Result<(String, String, String)> {
    let secret = TotpSecret::generate();
    let base32 = secret.to_base32();
    let totp = build_totp(&base32, username)?;
    let otpauth_url = totp
        .to_url()
        .map_err(|e| anyhow!("totp url error: {:?}", e))?;
    let qr_base64 = totp
        .to_qr_base64()
        .map_err(|e| anyhow!("totp qr error: {:?}", e))?;
    Ok((base32, otpauth_url, qr_base64))
}

pub fn build_totp(secret_base32: &str, username: &str) -> Result<Totp> {
    let secret = TotpSecret::try_from_base32(secret_base32)
        .map_err(|e| anyhow!("invalid TOTP secret: {:?}", e))?;
    TotpBuilder::new()
        .with_algorithm(TotpAlg::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_issuer(Some("Lascito"))
        .with_account_name(username)
        .build()
        .map_err(|e| anyhow!("totp build error: {:?}", e))
}

pub fn verify_totp_code(secret_base32: &str, username: &str, code: &str) -> bool {
    let trimmed = code.trim().replace(' ', "");
    if trimmed.len() != 6 || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let Ok(totp) = build_totp(secret_base32, username) else {
        return false;
    };
    totp.check_current(&trimmed).is_some()
}

/// Generates 10 human-readable recovery codes (`XXXX-XXXX-XXXX`) and their SHA-256 hex hashes.
pub fn generate_recovery_codes() -> (Vec<String>, Vec<String>) {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous
    let mut raw_codes = Vec::with_capacity(10);
    let mut hashes = Vec::with_capacity(10);
    for _ in 0..10 {
        let bytes = random_bytes::<12>();
        let chars: String = bytes
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
        let formatted = format!("{}-{}-{}", &chars[0..4], &chars[4..8], &chars[8..12]);
        let normalized = normalize_recovery_code(&formatted);
        hashes.push(sha256_hex(normalized.as_bytes()));
        raw_codes.push(formatted);
    }
    (raw_codes, hashes)
}

pub fn normalize_recovery_code(code: &str) -> String {
    code.trim().replace(['-', ' '], "").to_ascii_uppercase()
}

/// Consumes a single-use recovery code atomically from SQLite if valid.
pub async fn consume_recovery_code(pool: &SqlitePool, candidate: &str) -> Result<bool> {
    let normalized = normalize_recovery_code(candidate);
    if normalized.len() != 12 {
        return Ok(false);
    }
    let target_hash = sha256_hex(normalized.as_bytes());
    let json_opt: Option<String> =
        sqlx::query_scalar("SELECT recovery_codes_hash_json FROM owner_account WHERE id = 1")
            .fetch_optional(pool)
            .await?
            .flatten();
    let Some(json_str) = json_opt else {
        return Ok(false);
    };
    let mut hashes: Vec<String> = serde_json::from_str(&json_str)?;
    let pos = hashes
        .iter()
        .position(|h| crate::crypto::ct_eq(h.as_bytes(), target_hash.as_bytes()));
    if let Some(idx) = pos {
        hashes.remove(idx);
        let updated = serde_json::to_string(&hashes)?;
        sqlx::query("UPDATE owner_account SET recovery_codes_hash_json = ? WHERE id = 1")
            .bind(updated)
            .execute(pool)
            .await?;
        return Ok(true);
    }
    Ok(false)
}

pub struct CreatedSession {
    pub raw_token: String,
    pub csrf_token: String,
    pub expires_at: i64,
}

pub struct ActiveSession {
    pub id: String,
    pub csrf_token: String,
}

pub async fn create_session(
    pool: &SqlitePool,
    user_agent: Option<&str>,
    ip_addr: Option<&str>,
    now: i64,
) -> Result<CreatedSession> {
    let id = Uuid::new_v4().to_string();
    let raw_token = random_token_b64url();
    let token_hash = sha256_hex(raw_token.as_bytes());
    let csrf_token = random_token_b64url();
    let expires_at = now + SESSION_TTL_SECS;

    sqlx::query(
        "INSERT INTO sessions (id, token_hash, csrf_token, user_agent, ip_addr, created_at, expires_at, last_seen_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(token_hash)
    .bind(&csrf_token)
    .bind(user_agent)
    .bind(ip_addr)
    .bind(now)
    .bind(expires_at)
    .bind(now)
    .execute(pool)
    .await?;

    // Opportunistic expired session cleanup
    let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < ?")
        .bind(now)
        .execute(pool)
        .await;

    Ok(CreatedSession {
        raw_token,
        csrf_token,
        expires_at,
    })
}

pub async fn validate_session(
    pool: &SqlitePool,
    raw_token: &str,
    now: i64,
) -> Result<Option<ActiveSession>> {
    if raw_token.len() < 16 {
        return Ok(None);
    }
    let token_hash = sha256_hex(raw_token.as_bytes());
    let row = sqlx::query("SELECT id, csrf_token, expires_at FROM sessions WHERE token_hash = ?")
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;

    let Some(r) = row else {
        return Ok(None);
    };
    let expires_at: i64 = r.get("expires_at");
    if expires_at <= now {
        let id: String = r.get("id");
        let _ = sqlx::query("DELETE FROM sessions WHERE id = ?")
            .bind(&id)
            .execute(pool)
            .await;
        return Ok(None);
    }
    let id: String = r.get("id");
    let csrf_token: String = r.get("csrf_token");
    let _ = sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(now)
        .bind(&id)
        .execute(pool)
        .await;
    Ok(Some(ActiveSession { id, csrf_token }))
}

pub async fn delete_session(pool: &SqlitePool, raw_token: &str) -> Result<()> {
    let token_hash = sha256_hex(raw_token.as_bytes());
    sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
        .bind(token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// Validates password complexity minimally (length >= 10).
pub fn validate_password_policy(pw: &str) -> Result<()> {
    if pw.chars().count() < 10 {
        bail!("password must be at least 10 characters long");
    }
    Ok(())
}

/// Simple in-memory sliding-window rate limiter keyed by bucket + IP.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, VecDeque<i64>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if allowed, `false` if limit exceeded.
    pub fn allow(&self, bucket: &str, max_hits: usize, window_secs: i64, now: i64) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return true;
        };
        let cutoff = now - window_secs;
        let q = map.entry(bucket.to_string()).or_default();
        while let Some(&front) = q.front() {
            if front <= cutoff {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_hits {
            return false;
        }
        q.push_back(now);

        // Bound map growth lazily
        if map.len() > 4096 {
            map.retain(|_, dq| dq.back().map(|&t| t > cutoff).unwrap_or(false));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_recovery_codes_work() {
        let hash = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &hash));
        assert!(!verify_password("wrong-password", &hash));

        let (codes, hashes) = generate_recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(hashes.len(), 10);
        let norm = normalize_recovery_code(&codes[0].to_lowercase());
        assert_eq!(sha256_hex(norm.as_bytes()), hashes[0]);
    }

    #[test]
    fn totp_roundtrip() {
        let (secret, url, qr) = generate_totp_enrollment("owner").unwrap();
        assert!(url.starts_with("otpauth://totp/"));
        assert!(!qr.is_empty());
        let totp = build_totp(&secret, "owner").unwrap();
        let code = totp.generate_current().to_string();
        assert!(verify_totp_code(&secret, "owner", &code));
        assert!(!verify_totp_code(&secret, "owner", "000000"));
    }

    #[test]
    fn rate_limiter_blocks_and_recovers() {
        let rl = RateLimiter::new();
        assert!(rl.allow("login:1.2.3.4", 2, 60, 100));
        assert!(rl.allow("login:1.2.3.4", 2, 60, 110));
        assert!(!rl.allow("login:1.2.3.4", 2, 60, 120));
        assert!(rl.allow("login:1.2.3.4", 2, 60, 161));
    }
}
