pub mod envelope;
pub mod stream;

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit secret key automatically wiped from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey([u8; 32]);

impl SecretKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        let bytes: [u8; 32] = slice
            .try_into()
            .map_err(|_| anyhow!("expected 32-byte key, got {}", slice.len()))?;
        Ok(Self(bytes))
    }

    pub fn generate() -> Self {
        Self(random_bytes::<32>())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut rng = rand::rng();
    std::array::from_fn(|_| rng.next_u32() as u8)
}

/// Generates a 256-bit URL-safe random token string (43 chars base64url no-pad).
pub fn random_token_b64url() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| anyhow!("invalid base64url: {}", e))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Derives a 256-bit key using HKDF-SHA256.
pub fn hkdf_derive(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<SecretKey> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = random_bytes::<32>();
    hk.expand(info, &mut okm)
        .map_err(|_| anyhow!("HKDF-SHA256 expansion failed"))?;
    Ok(SecretKey(okm))
}

/// Derives a 256-bit key using HKDF-SHA256 with no explicit salt (RFC 5869 §3.1)
/// for uniformly random high-entropy input key material.
pub fn hkdf_derive_no_salt(ikm: &[u8], info: &[u8]) -> Result<SecretKey> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = random_bytes::<32>();
    hk.expand(info, &mut okm)
        .map_err(|_| anyhow!("HKDF-SHA256 expansion failed"))?;
    Ok(SecretKey(okm))
}

/// Derives the per-item key matching `docs/CRYPTO_SPEC.md` section 2.
/// `info = "lascito:v1:item:" || recipient_id || ":" || item_id`
pub fn derive_item_key(
    recipient_dek: &SecretKey,
    salt: &[u8; 16],
    recipient_id: &str,
    item_id: &str,
) -> Result<SecretKey> {
    let info = format!("lascito:v1:item:{}:{}", recipient_id, item_id);
    hkdf_derive(recipient_dek.as_bytes(), salt, info.as_bytes())
}

/// Builds the canonical AAD for `LSCT` v1 chunks and recipient item envelopes.
pub fn build_item_aad(
    recipient_id: &str,
    item_id: &str,
    chunk_index: u64,
    is_final: bool,
) -> Vec<u8> {
    let r_bytes = recipient_id.as_bytes();
    let i_bytes = item_id.as_bytes();
    let mut aad = Vec::with_capacity(1 + 2 + r_bytes.len() + 2 + i_bytes.len() + 8 + 1);
    aad.push(0x01u8);
    aad.extend_from_slice(&(r_bytes.len() as u16).to_le_bytes());
    aad.extend_from_slice(r_bytes);
    aad.extend_from_slice(&(i_bytes.len() as u16).to_le_bytes());
    aad.extend_from_slice(i_bytes);
    aad.extend_from_slice(&chunk_index.to_le_bytes());
    aad.push(if is_final { 0x01u8 } else { 0x00u8 });
    aad
}

/// Encrypted JSON field envelope matching `docs/CRYPTO_SPEC.md` section 4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldEnvelope {
    pub v: u8,
    pub s: String,
    pub n: String,
    pub c: String,
}

pub fn encrypt_with_key(
    key: &SecretKey,
    salt: [u8; 16],
    nonce: [u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<FieldEnvelope> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("AEAD encryption failed"))?;
    Ok(FieldEnvelope {
        v: 1,
        s: b64url_encode(&salt),
        n: b64url_encode(&nonce),
        c: b64url_encode(&ciphertext),
    })
}

pub fn decrypt_with_key(key: &SecretKey, aad: &[u8], env: &FieldEnvelope) -> Result<Vec<u8>> {
    if env.v != 1 {
        bail!("unsupported envelope version: {}", env.v);
    }
    let nonce_vec = b64url_decode(&env.n)?;
    if nonce_vec.len() != 24 {
        bail!("invalid nonce length: {}", nonce_vec.len());
    }
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_vec);
    let ciphertext = b64url_decode(&env.c)?;

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let xnonce = XNonce::from(nonce);
    cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("AEAD decryption failed (invalid key or tampered data)"))
}

/// Encrypts a recipient item field (`letter`, `external_ref`, `intro_message`, `title`).
pub fn encrypt_item_field(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    plaintext: &[u8],
) -> Result<String> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let item_key = derive_item_key(recipient_dek, &salt, recipient_id, item_id)?;
    let aad = build_item_aad(recipient_id, item_id, 0, true);
    let env = encrypt_with_key(&item_key, salt, nonce, &aad, plaintext)?;
    Ok(serde_json::to_string(&env)?)
}

pub fn decrypt_item_field(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    envelope_json: &str,
) -> Result<Vec<u8>> {
    let env: FieldEnvelope = serde_json::from_str(envelope_json)?;
    let salt_vec = b64url_decode(&env.s)?;
    if salt_vec.len() != 16 {
        bail!("invalid salt length");
    }
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| anyhow!("invalid salt length"))?;
    let item_key = derive_item_key(recipient_dek, &salt, recipient_id, item_id)?;
    let aad = build_item_aad(recipient_id, item_id, 0, true);
    decrypt_with_key(&item_key, &aad, &env)
}

/// Encrypts a server-owned DB column (e.g., TOTP secret, SMTP password, Telegram token).
pub fn encrypt_db_field(master_key: &SecretKey, context: &str, plaintext: &[u8]) -> Result<String> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<24>();
    let info = format!("lascito:v1:db:{}", context);
    let derived = hkdf_derive(master_key.as_bytes(), &salt, info.as_bytes())?;
    let env = encrypt_with_key(&derived, salt, nonce, context.as_bytes(), plaintext)?;
    Ok(serde_json::to_string(&env)?)
}

pub fn decrypt_db_field(
    master_key: &SecretKey,
    context: &str,
    envelope_json: &str,
) -> Result<Vec<u8>> {
    let env: FieldEnvelope = serde_json::from_str(envelope_json)?;
    let salt_vec = b64url_decode(&env.s)?;
    if salt_vec.len() != 16 {
        bail!("invalid salt length");
    }
    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| anyhow!("invalid salt length"))?;
    let info = format!("lascito:v1:db:{}", context);
    let derived = hkdf_derive(master_key.as_bytes(), &salt, info.as_bytes())?;
    decrypt_with_key(&derived, context.as_bytes(), &env)
}
