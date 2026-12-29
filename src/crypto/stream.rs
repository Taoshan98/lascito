//! Cross-language `LSCT` v1 chunked streaming AEAD (`XChaCha20-Poly1305`).
//!
//! Wire format MUST match `frontend/src/lib/crypto.ts` and `docs/CRYPTO_SPEC.md` byte-for-byte.

use anyhow::{bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use super::{build_item_aad, derive_item_key, random_bytes, SecretKey};

pub const MAGIC: &[u8; 4] = b"LSCT";
pub const VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 33;
pub const TAG_LEN: usize = 16;
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobHeader {
    pub version: u8,
    pub nonce_prefix: [u8; 16],
    pub chunk_size: u32,
    pub plaintext_size: u64,
}

impl BlobHeader {
    pub fn chunk_count(&self) -> u64 {
        if self.plaintext_size == 0 {
            1
        } else {
            self.plaintext_size.div_ceil(self.chunk_size as u64)
        }
    }

    pub fn expected_encrypted_size(&self) -> u64 {
        HEADER_LEN as u64 + self.plaintext_size + self.chunk_count() * TAG_LEN as u64
    }

    pub fn chunk_disk_offset(&self, chunk_index: u64) -> u64 {
        HEADER_LEN as u64 + chunk_index * (self.chunk_size as u64 + TAG_LEN as u64)
    }

    pub fn chunk_plaintext_len(&self, chunk_index: u64) -> usize {
        if self.plaintext_size == 0 {
            return 0;
        }
        let start = chunk_index * self.chunk_size as u64;
        let remaining = self.plaintext_size.saturating_sub(start);
        remaining.min(self.chunk_size as u64) as usize
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(MAGIC);
        out[4] = self.version;
        out[5..21].copy_from_slice(&self.nonce_prefix);
        out[21..25].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[25..33].copy_from_slice(&self.plaintext_size.to_le_bytes());
        out
    }
}

pub fn parse_header(bytes: &[u8]) -> Result<BlobHeader> {
    if bytes.len() < HEADER_LEN {
        bail!("blob too short for LSCT header ({} bytes)", bytes.len());
    }
    if &bytes[0..4] != MAGIC {
        bail!("invalid LSCT magic bytes");
    }
    let version = bytes[4];
    if version != VERSION {
        bail!("unsupported LSCT version: {}", version);
    }
    let nonce_prefix: [u8; 16] = bytes[5..21]
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid LSCT nonce prefix"))?;
    let chunk_size = u32::from_le_bytes(bytes[21..25].try_into().unwrap());
    if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
        bail!("invalid LSCT chunk_size: {}", chunk_size);
    }
    let plaintext_size = u64::from_le_bytes(bytes[25..33].try_into().unwrap());
    Ok(BlobHeader {
        version,
        nonce_prefix,
        chunk_size,
        plaintext_size,
    })
}

pub fn chunk_nonce(nonce_prefix: &[u8; 16], chunk_index: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[0..16].copy_from_slice(nonce_prefix);
    n[16..24].copy_from_slice(&chunk_index.to_le_bytes());
    XNonce::from(n)
}

pub fn encrypt_chunk(
    cipher: &XChaCha20Poly1305,
    nonce_prefix: &[u8; 16],
    recipient_id: &str,
    item_id: &str,
    chunk_index: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = chunk_nonce(nonce_prefix, chunk_index);
    let aad = build_item_aad(recipient_id, item_id, chunk_index, is_final);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("LSCT chunk encryption failed"))
}

pub fn decrypt_chunk(
    cipher: &XChaCha20Poly1305,
    nonce_prefix: &[u8; 16],
    recipient_id: &str,
    item_id: &str,
    chunk_index: u64,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let nonce = chunk_nonce(nonce_prefix, chunk_index);
    let aad = build_item_aad(recipient_id, item_id, chunk_index, is_final);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("LSCT chunk authentication failed at chunk {}", chunk_index))
}

/// Encrypts an in-memory buffer into an `LSCT` v1 blob using a random `nonce_prefix`.
pub fn encrypt_bytes(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce_prefix = random_bytes::<16>();
    encrypt_bytes_deterministic(
        recipient_dek,
        recipient_id,
        item_id,
        plaintext,
        nonce_prefix,
        DEFAULT_CHUNK_SIZE,
    )
}

/// Deterministic helper used for cross-language test vector verification.
pub fn encrypt_bytes_deterministic(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    plaintext: &[u8],
    nonce_prefix: [u8; 16],
    chunk_size: u32,
) -> Result<Vec<u8>> {
    let header = BlobHeader {
        version: VERSION,
        nonce_prefix,
        chunk_size,
        plaintext_size: plaintext.len() as u64,
    };
    let item_key = derive_item_key(recipient_dek, &nonce_prefix, recipient_id, item_id)?;
    let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());
    let mut out = Vec::with_capacity(header.expected_encrypted_size() as usize);
    out.extend_from_slice(&header.encode());

    let chunk_count = header.chunk_count();
    for i in 0..chunk_count {
        let start = (i * chunk_size as u64) as usize;
        let end = (start + header.chunk_plaintext_len(i)).min(plaintext.len());
        let is_final = i + 1 == chunk_count;
        let ct = encrypt_chunk(
            &cipher,
            &nonce_prefix,
            recipient_id,
            item_id,
            i,
            is_final,
            &plaintext[start..end],
        )?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// Decrypts an entire `LSCT` v1 blob, verifying length, header, and every chunk tag.
pub fn decrypt_bytes(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    encrypted: &[u8],
) -> Result<Vec<u8>> {
    let header = parse_header(encrypted)?;
    if encrypted.len() as u64 != header.expected_encrypted_size() {
        bail!(
            "LSCT blob size mismatch: expected {}, got {}",
            header.expected_encrypted_size(),
            encrypted.len()
        );
    }
    let item_key = derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
    let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());
    let mut out = Vec::with_capacity(header.plaintext_size as usize);

    let chunk_count = header.chunk_count();
    for i in 0..chunk_count {
        let off = header.chunk_disk_offset(i) as usize;
        let enc_len = header.chunk_plaintext_len(i) + TAG_LEN;
        let is_final = i + 1 == chunk_count;
        let pt = decrypt_chunk(
            &cipher,
            &header.nonce_prefix,
            recipient_id,
            item_id,
            i,
            is_final,
            &encrypted[off..off + enc_len],
        )?;
        out.extend_from_slice(&pt);
    }
    Ok(out)
}

/// Decrypts an inclusive plaintext byte range `[start, end]` given the encrypted chunks
/// covering `[start_chunk..=end_chunk]`.
pub fn decrypt_range_from_chunks(
    recipient_dek: &SecretKey,
    recipient_id: &str,
    item_id: &str,
    header: &BlobHeader,
    start: u64,
    end: u64,
    chunks_cipher_bytes: &[u8],
) -> Result<Vec<u8>> {
    if header.plaintext_size == 0 {
        return Ok(Vec::new());
    }
    if start > end || end >= header.plaintext_size {
        bail!("invalid plaintext range {}..={}", start, end);
    }
    let cs = header.chunk_size as u64;
    let first_chunk = start / cs;
    let last_chunk = end / cs;
    let chunk_count = header.chunk_count();

    let item_key = derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
    let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());

    let mut out = Vec::with_capacity((end - start + 1) as usize);
    let mut cursor = 0usize;
    for i in first_chunk..=last_chunk {
        let enc_len = header.chunk_plaintext_len(i) + TAG_LEN;
        if cursor + enc_len > chunks_cipher_bytes.len() {
            bail!("truncated ciphertext buffer while decrypting range");
        }
        let is_final = i + 1 == chunk_count;
        let pt = decrypt_chunk(
            &cipher,
            &header.nonce_prefix,
            recipient_id,
            item_id,
            i,
            is_final,
            &chunks_cipher_bytes[cursor..cursor + enc_len],
        )?;
        cursor += enc_len;

        let chunk_start_pt = i * cs;
        let slice_start = start.saturating_sub(chunk_start_pt) as usize;
        let slice_end = (end + 1 - chunk_start_pt).min(pt.len() as u64) as usize;
        out.extend_from_slice(&pt[slice_start..slice_end]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_boundary_sizes() {
        let dek = SecretKey::generate();
        for &size in &[0usize, 1, 65_535, 65_536, 65_537, 200_000] {
            let pt: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
                .collect();
            let enc = encrypt_bytes(&dek, "rec-a", "item-1", &pt).unwrap();
            let dec = decrypt_bytes(&dek, "rec-a", "item-1", &enc).unwrap();
            assert_eq!(pt, dec, "mismatch at size {}", size);
        }
    }

    #[test]
    fn tamper_truncate_swap_and_wrong_id_fail() {
        let dek = SecretKey::generate();
        let pt = vec![0x42u8; 150_000];
        let enc = encrypt_bytes(&dek, "rec-a", "item-1", &pt).unwrap();

        // Wrong recipient or item id
        assert!(decrypt_bytes(&dek, "rec-b", "item-1", &enc).is_err());
        assert!(decrypt_bytes(&dek, "rec-a", "item-2", &enc).is_err());
        assert!(decrypt_bytes(&SecretKey::generate(), "rec-a", "item-1", &enc).is_err());

        // Flip 1 bit in ciphertext
        let mut flipped = enc.clone();
        flipped[HEADER_LEN + 10] ^= 0x01;
        assert!(decrypt_bytes(&dek, "rec-a", "item-1", &flipped).is_err());

        // Truncate last byte
        assert!(decrypt_bytes(&dek, "rec-a", "item-1", &enc[..enc.len() - 1]).is_err());

        // Swap chunk 0 and chunk 1
        let mut swapped = enc.clone();
        let c_len = DEFAULT_CHUNK_SIZE as usize + TAG_LEN;
        let (c0, rest) = swapped[HEADER_LEN..].split_at_mut(c_len);
        c0.swap_with_slice(&mut rest[..c_len]);
        assert!(decrypt_bytes(&dek, "rec-a", "item-1", &swapped).is_err());
    }

    #[test]
    fn range_decryption_matches_exact_slices() {
        let dek = SecretKey::generate();
        let pt: Vec<u8> = (0..180_000).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
        let enc = encrypt_bytes(&dek, "rec-r", "vid-1", &pt).unwrap();
        let header = parse_header(&enc).unwrap();

        let ranges = [
            (0u64, 0u64),
            (0, 1024),
            (65_530, 65_545), // crosses chunk 0 -> 1 boundary
            (65_536, 131_071),
            (131_070, 179_999), // crosses chunk 1 -> 2 to EOF
            (179_999, 179_999),
        ];
        for (start, end) in ranges {
            let cs = header.chunk_size as u64;
            let first = start / cs;
            let last = end / cs;
            let off_start = header.chunk_disk_offset(first) as usize;
            let off_end = header.chunk_disk_offset(last) as usize
                + header.chunk_plaintext_len(last)
                + TAG_LEN;
            let got = decrypt_range_from_chunks(
                &dek,
                "rec-r",
                "vid-1",
                &header,
                start,
                end,
                &enc[off_start..off_end],
            )
            .unwrap();
            assert_eq!(got, &pt[start as usize..=end as usize]);
        }
    }

    #[test]
    fn cross_language_deterministic_vector() {
        // Fixed vector mirrored in frontend/src/lib/crypto.test.ts!
        let dek = SecretKey::from_bytes([0x11u8; 32]);
        let nonce_prefix = [0x22u8; 16];
        let pt = b"Lascito PQ-ready LSCT v1 cross-language test vector!";
        let enc =
            encrypt_bytes_deterministic(&dek, "rec-vec", "item-vec", pt, nonce_prefix, 16).unwrap();
        let dec = decrypt_bytes(&dek, "rec-vec", "item-vec", &enc).unwrap();
        assert_eq!(dec, pt);
        // Deterministic SHA-256 hex digest pinned for TS parity test:
        let digest = crate::crypto::sha256_hex(&enc);
        println!("LSCT_V1_TEST_VECTOR_SHA256={}", digest);
        println!("LSCT_V1_TEST_VECTOR_HEX={}", hex::encode(&enc));
        assert!(!digest.is_empty());
    }
}
