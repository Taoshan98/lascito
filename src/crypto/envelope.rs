use anyhow::{bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};

use super::{b64url_decode, b64url_encode, hkdf_derive, random_bytes, SecretKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    SilentLink,
    SplitChannel,
    E2eePassphrase,
    E2eeInviteXwing,
    ShamirThreshold,
}

impl SecurityTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SilentLink => "silent_link",
            Self::SplitChannel => "split_channel",
            Self::E2eePassphrase => "e2ee_passphrase",
            Self::E2eeInviteXwing => "e2ee_invite_xwing",
            Self::ShamirThreshold => "shamir_threshold",
        }
    }

    pub fn is_client_e2ee(&self) -> bool {
        matches!(
            self,
            Self::E2eePassphrase | Self::E2eeInviteXwing | Self::ShamirThreshold
        )
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "silent_link" => Ok(Self::SilentLink),
            "split_channel" => Ok(Self::SplitChannel),
            "e2ee_passphrase" => Ok(Self::E2eePassphrase),
            "e2ee_invite_xwing" => Ok(Self::E2eeInviteXwing),
            "shamir_threshold" => Ok(Self::ShamirThreshold),
            _ => bail!("unknown security tier: {}", s),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Versioned per-recipient key envelope matching `docs/CRYPTO_SPEC.md` section 5.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "tier", rename_all = "snake_case")]
pub enum KeyEnvelope {
    SilentLink {
        v: u8,
        salt: String,
        nonce: String,
        wrapped_dek: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        pin_hash: Option<String>,
    },
    SplitChannel {
        v: u8,
        salt: String,
        nonce: String,
        wrapped_dek: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        part_b_hint: Option<String>,
    },
    E2eePassphrase {
        v: u8,
        kdf: String,
        kdf_params: KdfParams,
        salt: String,
        nonce: String,
        wrapped_dek: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        passphrase_hint: Option<String>,
    },
    E2eeInviteXwing {
        v: u8,
        kem: String,
        public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kem_ciphertext: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        salt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nonce: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        wrapped_dek: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encrypted_seed_backup: Option<String>,
    },
    ShamirThreshold {
        v: u8,
        threshold: u8,
        total_shares: u8,
        field: String,
        #[serde(default)]
        share_hints: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_check: Option<String>,
    },
}

impl KeyEnvelope {
    pub fn has_soft_pin(&self) -> bool {
        matches!(
            self,
            Self::SilentLink {
                pin_hash: Some(_),
                ..
            }
        )
    }

    pub fn pin_hash(&self) -> Option<&str> {
        match self {
            Self::SilentLink { pin_hash, .. } => pin_hash.as_deref(),
            _ => None,
        }
    }

    /// Strips server-only fields (like `pin_hash` and Tier 1 wrapped key material) before sending to clients.
    pub fn redacted_for_portal(&self) -> serde_json::Value {
        match self {
            Self::SilentLink { v, pin_hash, .. } => serde_json::json!({
                "v": v,
                "tier": "silent_link",
                "pin_required": pin_hash.is_some(),
            }),
            other => serde_json::to_value(other).unwrap_or_else(|_| serde_json::json!({})),
        }
    }
}

pub fn wrap_dek_tier1(
    master_key: &SecretKey,
    recipient_id: &str,
    dek: &SecretKey,
    pin_hash: Option<String>,
) -> Result<KeyEnvelope> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let info = format!("lascito:v1:tier1:{}", recipient_id);
    let kek = hkdf_derive(master_key.as_bytes(), &salt, info.as_bytes())?;
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let wrapped = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: dek.as_bytes(),
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("tier1 wrap failed"))?;
    Ok(KeyEnvelope::SilentLink {
        v: 1,
        salt: b64url_encode(&salt),
        nonce: b64url_encode(&nonce),
        wrapped_dek: b64url_encode(&wrapped),
        pin_hash,
    })
}

pub fn unwrap_dek_tier1(
    master_key: &SecretKey,
    recipient_id: &str,
    env: &KeyEnvelope,
) -> Result<SecretKey> {
    let (v, salt_s, nonce_s, wrapped_s) = match env {
        KeyEnvelope::SilentLink {
            v,
            salt,
            nonce,
            wrapped_dek,
            ..
        } => (*v, salt, nonce, wrapped_dek),
        _ => bail!("expected silent_link key envelope"),
    };
    if v != 1 {
        bail!("unsupported silent_link envelope version: {}", v);
    }
    let salt = b64url_decode(salt_s)?;
    let nonce_v = b64url_decode(nonce_s)?;
    if salt.len() != 16 || nonce_v.len() != 24 {
        bail!("invalid salt/nonce length in tier1 envelope");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_v);
    let wrapped = b64url_decode(wrapped_s)?;
    let info = format!("lascito:v1:tier1:{}", recipient_id);
    let kek = hkdf_derive(master_key.as_bytes(), &salt, info.as_bytes())?;
    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let dek_bytes = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &wrapped,
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("tier1 unwrap failed"))?;
    SecretKey::from_slice(&dek_bytes)
}

pub fn wrap_dek_tier2(
    part_a: &[u8; 32],
    part_b: &[u8; 32],
    recipient_id: &str,
    dek: &SecretKey,
    part_b_hint: Option<String>,
) -> Result<KeyEnvelope> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(part_a);
    ikm[32..].copy_from_slice(part_b);
    let info = format!("lascito:v1:tier2:{}", recipient_id);
    let kek = hkdf_derive(&ikm, &salt, info.as_bytes())?;
    zeroize::Zeroize::zeroize(&mut ikm);

    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let wrapped = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: dek.as_bytes(),
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("tier2 wrap failed"))?;
    Ok(KeyEnvelope::SplitChannel {
        v: 1,
        salt: b64url_encode(&salt),
        nonce: b64url_encode(&nonce),
        wrapped_dek: b64url_encode(&wrapped),
        part_b_hint,
    })
}

pub fn unwrap_dek_tier2(
    part_a: &[u8],
    part_b: &[u8],
    recipient_id: &str,
    env: &KeyEnvelope,
) -> Result<SecretKey> {
    if part_a.len() != 32 || part_b.len() != 32 {
        bail!("split channel key halves must be 32 bytes each");
    }
    let (v, salt_s, nonce_s, wrapped_s) = match env {
        KeyEnvelope::SplitChannel {
            v,
            salt,
            nonce,
            wrapped_dek,
            ..
        } => (*v, salt, nonce, wrapped_dek),
        _ => bail!("expected split_channel key envelope"),
    };
    if v != 1 {
        bail!("unsupported split_channel envelope version: {}", v);
    }
    let salt = b64url_decode(salt_s)?;
    let nonce_v = b64url_decode(nonce_s)?;
    if salt.len() != 16 || nonce_v.len() != 24 {
        bail!("invalid salt/nonce length in tier2 envelope");
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_v);
    let wrapped = b64url_decode(wrapped_s)?;
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(part_a);
    ikm[32..].copy_from_slice(part_b);
    let info = format!("lascito:v1:tier2:{}", recipient_id);
    let kek = hkdf_derive(&ikm, &salt, info.as_bytes())?;
    zeroize::Zeroize::zeroize(&mut ikm);

    let cipher = XChaCha20Poly1305::new(kek.as_bytes().into());
    let dek_bytes = cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &wrapped,
                aad: info.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("tier2 unwrap failed (wrong key halves)"))?;
    SecretKey::from_slice(&dek_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier1_wrap_unwrap_roundtrip_and_isolation() {
        let mk = SecretKey::generate();
        let dek = SecretKey::generate();
        let env = wrap_dek_tier1(&mk, "rec-1", &dek, None).unwrap();
        let recovered = unwrap_dek_tier1(&mk, "rec-1", &env).unwrap();
        assert_eq!(dek.as_bytes(), recovered.as_bytes());
        assert!(unwrap_dek_tier1(&mk, "rec-2", &env).is_err());
        assert!(unwrap_dek_tier1(&SecretKey::generate(), "rec-1", &env).is_err());
    }

    #[test]
    fn tier2_split_channel_roundtrip_and_wrong_half_fails() {
        let part_a = random_bytes::<32>();
        let part_b = random_bytes::<32>();
        let dek = SecretKey::generate();
        let env = wrap_dek_tier2(&part_a, &part_b, "rec-t2", &dek, Some("card".into())).unwrap();
        let ok = unwrap_dek_tier2(&part_a, &part_b, "rec-t2", &env).unwrap();
        assert_eq!(dek.as_bytes(), ok.as_bytes());
        assert!(unwrap_dek_tier2(&part_a, &random_bytes::<32>(), "rec-t2", &env).is_err());
        assert!(unwrap_dek_tier2(&part_a, &part_b, "other-rec", &env).is_err());
    }
}
