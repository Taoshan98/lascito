//! Pure-Rust OpenID Connect (OIDC / SSO) helper (`reqwest` + `rustls` + `jsonwebtoken` RustCrypto).
//!
//! Supports Authorization Code + PKCE (`S256`) + `state` + `nonce`, automatic Discovery + JWKS,
//! and strict cryptographic ID Token verification (`RS256/384/512`, `ES256/384`, `EdDSA`).
//! Never allows `alg: none` or symmetric `HS*` tokens.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};

use crate::crypto::{
    b64url_encode, decrypt_db_field, encrypt_db_field, random_token_b64url, SecretKey,
};

#[derive(Debug, Clone, Default)]
pub struct OidcSettings {
    pub enabled: bool,
    pub provider_name: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub linked_subject: Option<String>,
    pub linked_issuer: Option<String>,
    pub allow_email_match: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub aud: Option<serde_json::Value>,
    pub exp: usize,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub email_verified: Option<bool>,
}

pub fn ensure_rust_crypto_provider() {
    let _ = jsonwebtoken::crypto::rust_crypto::DEFAULT_PROVIDER.install_default();
}

pub fn generate_pkce_pair() -> (String, String) {
    let verifier = random_token_b64url();
    let digest = Sha256::digest(verifier.as_bytes());
    let challenge = b64url_encode(&digest);
    (verifier, challenge)
}

pub fn build_http_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

pub fn normalize_issuer(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        bail!("OIDC issuer URL must start with https:// or http://");
    }
    Ok(trimmed.to_string())
}

pub async fn fetch_discovery_and_jwks(issuer_url: &str) -> Result<(OidcDiscovery, JwkSet)> {
    let issuer = normalize_issuer(issuer_url)?;
    let client = build_http_client()?;
    let well_known = format!("{issuer}/.well-known/openid-configuration");
    let disc_resp = client
        .get(&well_known)
        .send()
        .await
        .with_context(|| format!("failed fetching OIDC discovery from {well_known}"))?;
    if !disc_resp.status().is_success() {
        bail!("OIDC discovery returned HTTP {}", disc_resp.status());
    }
    let disc: OidcDiscovery = disc_resp.json().await?;
    if disc.authorization_endpoint.is_empty()
        || disc.token_endpoint.is_empty()
        || disc.jwks_uri.is_empty()
    {
        bail!("OIDC discovery document is missing required endpoints");
    }
    let jwks_resp = client
        .get(&disc.jwks_uri)
        .send()
        .await
        .with_context(|| format!("failed fetching JWKS from {}", disc.jwks_uri))?;
    if !jwks_resp.status().is_success() {
        bail!("OIDC JWKS endpoint returned HTTP {}", jwks_resp.status());
    }
    let jwks: JwkSet = jwks_resp.json().await?;
    if jwks.keys.is_empty() {
        bail!("OIDC JWKS contains no keys");
    }
    Ok((disc, jwks))
}

fn is_allowed_alg(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::ES256
            | Algorithm::ES384
            | Algorithm::EdDSA
    )
}

/// Strictly verifies an OIDC `id_token` against `jwks`, expected `issuer`, `client_id` (`aud`), and `nonce`.
pub fn verify_id_token(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
) -> Result<IdTokenClaims> {
    ensure_rust_crypto_provider();
    let header = decode_header(id_token).context("invalid JWT header")?;
    if !is_allowed_alg(header.alg) {
        bail!("disallowed OIDC ID token algorithm: {:?}", header.alg);
    }

    let jwk = match header.kid.as_deref() {
        Some(kid) => jwks
            .find(kid)
            .ok_or_else(|| anyhow::anyhow!("JWKS key not found for kid '{kid}'"))?,
        None => jwks
            .keys
            .first()
            .ok_or_else(|| anyhow::anyhow!("JWKS has no keys"))?,
    };

    let key = DecodingKey::from_jwk(jwk).context("failed constructing decoding key from JWK")?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[expected_issuer.trim_end_matches('/'), expected_issuer]);
    validation.set_audience(&[expected_client_id]);
    validation.validate_exp = true;
    validation.leeway = 60;

    let token_data = decode::<IdTokenClaims>(id_token, &key, &validation)
        .context("ID token validation failed")?;
    let claims = token_data.claims;

    match claims.nonce.as_deref() {
        Some(n) if crate::crypto::ct_eq(n.as_bytes(), expected_nonce.as_bytes()) => {}
        _ => bail!("ID token nonce mismatch"),
    }
    if claims.sub.trim().is_empty() {
        bail!("ID token missing sub claim");
    }
    Ok(claims)
}

pub async fn load_oidc_settings(pool: &SqlitePool, master_key: &SecretKey) -> Result<OidcSettings> {
    let row = sqlx::query(
        "SELECT enabled, provider_name, issuer_url, client_id, client_secret_enc, scopes,
                linked_subject, linked_issuer, allow_email_match
         FROM oidc_config WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    let sec_enc: Option<String> = row.get("client_secret_enc");
    let client_secret = match sec_enc {
        Some(enc) if !enc.is_empty() => {
            let raw = decrypt_db_field(master_key, "oidc:client_secret", &enc)?;
            Some(String::from_utf8(raw)?)
        }
        _ => None,
    };

    Ok(OidcSettings {
        enabled: row.get::<i64, _>("enabled") != 0,
        provider_name: row.get("provider_name"),
        issuer_url: row.get("issuer_url"),
        client_id: row.get("client_id"),
        client_secret,
        scopes: row.get("scopes"),
        linked_subject: row.get("linked_subject"),
        linked_issuer: row.get("linked_issuer"),
        allow_email_match: row.get::<i64, _>("allow_email_match") != 0,
    })
}

pub struct OidcSaveParams<'a> {
    pub enabled: bool,
    pub provider_name: &'a str,
    pub issuer_url: &'a str,
    pub client_id: &'a str,
    pub new_client_secret: Option<&'a str>,
    pub scopes: &'a str,
    pub allow_email_match: bool,
}

pub async fn save_oidc_settings(
    pool: &SqlitePool,
    master_key: &SecretKey,
    params: OidcSaveParams<'_>,
    now: i64,
) -> Result<()> {
    let secret_enc: Option<String> = match params.new_client_secret {
        Some(s) if !s.trim().is_empty() => Some(encrypt_db_field(
            master_key,
            "oidc:client_secret",
            s.trim().as_bytes(),
        )?),
        _ => {
            sqlx::query_scalar("SELECT client_secret_enc FROM oidc_config WHERE id = 1")
                .fetch_one(pool)
                .await?
        }
    };
    let scopes = if params.scopes.trim().is_empty() {
        "openid email profile"
    } else {
        params.scopes.trim()
    };
    let provider_name = if params.provider_name.trim().is_empty() {
        "SSO"
    } else {
        params.provider_name.trim()
    };

    sqlx::query(
        "UPDATE oidc_config
         SET enabled = ?, provider_name = ?, issuer_url = ?, client_id = ?,
             client_secret_enc = ?, scopes = ?, allow_email_match = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(if params.enabled { 1 } else { 0 })
    .bind(provider_name)
    .bind(params.issuer_url.trim().trim_end_matches('/'))
    .bind(params.client_id.trim())
    .bind(secret_enc)
    .bind(scopes)
    .bind(if params.allow_email_match { 1 } else { 0 })
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}
