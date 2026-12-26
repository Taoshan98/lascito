use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::XChaCha20Poly1305;
use sha2::{Digest, Sha256};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use uuid::Uuid;

use crate::crypto::stream::{
    decrypt_chunk, encrypt_chunk, parse_header, BlobHeader, BlobHeader as H, DEFAULT_CHUNK_SIZE,
    HEADER_LEN, TAG_LEN, VERSION,
};
use crate::crypto::{derive_item_key, random_bytes, SecretKey};

#[derive(Debug, Clone)]
pub struct StoredBlob {
    pub storage_key: String,
    pub plaintext_size: u64,
    pub encrypted_size: u64,
    pub sha256_cipher: String,
}

/// Abstract blob storage trait (local FS in v1.0; S3/R2/B2 in v1.1).
#[derive(Clone, Debug)]
pub struct LocalEncryptedFsStore {
    root: PathBuf,
}

impl LocalEncryptedFsStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn ensure_root(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        Ok(())
    }

    /// Strict path-traversal protection: accepts only UUID-like flat storage keys.
    fn resolve_key(&self, key: &str) -> Result<PathBuf> {
        if key.is_empty()
            || key.len() > 80
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("invalid storage key");
        }
        Ok(self.root.join(key))
    }

    fn temp_path(&self, key: &str) -> PathBuf {
        self.root.join(format!(".tmp-{}-{}", key, Uuid::new_v4()))
    }

    /// Encrypts plaintext bytes into an `LSCT` v1 blob file atomically (`tmp -> fsync -> rename`).
    pub async fn put_encrypted_bytes(
        &self,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        plaintext: &[u8],
    ) -> Result<StoredBlob> {
        let storage_key = Uuid::new_v4().to_string();
        let target = self.resolve_key(&storage_key)?;
        let tmp = self.temp_path(&storage_key);

        let nonce_prefix = random_bytes::<16>();
        let header = H {
            version: VERSION,
            nonce_prefix,
            chunk_size: DEFAULT_CHUNK_SIZE,
            plaintext_size: plaintext.len() as u64,
        };
        let item_key = derive_item_key(recipient_dek, &nonce_prefix, recipient_id, item_id)?;
        let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());

        let mut file = File::create(&tmp).await?;
        let mut hasher = Sha256::new();
        let hdr_bytes = header.encode();
        file.write_all(&hdr_bytes).await?;
        hasher.update(hdr_bytes);
        let mut enc_size = HEADER_LEN as u64;

        let chunk_count = header.chunk_count();
        for i in 0..chunk_count {
            let start = (i * DEFAULT_CHUNK_SIZE as u64) as usize;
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
            file.write_all(&ct).await?;
            hasher.update(&ct);
            enc_size += ct.len() as u64;
        }
        file.sync_all().await?;
        drop(file);

        fs::rename(&tmp, &target).await?;
        Ok(StoredBlob {
            storage_key,
            plaintext_size: plaintext.len() as u64,
            encrypted_size: enc_size,
            sha256_cipher: hex::encode(hasher.finalize()),
        })
    }

    /// Stores already client-encrypted `LSCT` v1 bytes (Tier 3 Zero-Knowledge uploads),
    /// validating magic, version, and exact expected encrypted length without needing any key.
    pub async fn put_raw_lsct_bytes(&self, ciphertext: &[u8]) -> Result<StoredBlob> {
        let header = parse_header(ciphertext)?;
        let expected = header.expected_encrypted_size();
        if ciphertext.len() as u64 != expected {
            bail!(
                "invalid client-encrypted LSCT size: expected {}, got {}",
                expected,
                ciphertext.len()
            );
        }
        let storage_key = Uuid::new_v4().to_string();
        let target = self.resolve_key(&storage_key)?;
        let tmp = self.temp_path(&storage_key);

        let mut file = File::create(&tmp).await?;
        file.write_all(ciphertext).await?;
        file.sync_all().await?;
        drop(file);
        fs::rename(&tmp, &target).await?;

        let sha256_cipher = crate::crypto::sha256_hex(ciphertext);
        Ok(StoredBlob {
            storage_key,
            plaintext_size: header.plaintext_size,
            encrypted_size: ciphertext.len() as u64,
            sha256_cipher,
        })
    }

    pub async fn read_header(&self, storage_key: &str) -> Result<BlobHeader> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        let mut hdr = [0u8; HEADER_LEN];
        file.read_exact(&mut hdr).await?;
        parse_header(&hdr)
    }

    /// Reads raw bytes from disk in `[offset, offset + len)` (for Tier 3 pass-through streaming).
    pub async fn read_raw_range(
        &self,
        storage_key: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        file.seek(SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf).await?;
        Ok(buf)
    }

    /// Reads and decrypts ONLY the 64 KiB chunks covering plaintext `[start, end]` (inclusive).
    pub async fn read_decrypted_range(
        &self,
        storage_key: &str,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        start: u64,
        end: u64,
    ) -> Result<Vec<u8>> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        let mut hdr = [0u8; HEADER_LEN];
        file.read_exact(&mut hdr).await?;
        let header = parse_header(&hdr)?;

        if header.plaintext_size == 0 {
            return Ok(Vec::new());
        }
        if start > end || end >= header.plaintext_size {
            bail!("requested range out of bounds");
        }

        let cs = header.chunk_size as u64;
        let first_chunk = start / cs;
        let last_chunk = end / cs;
        let chunk_count = header.chunk_count();

        let disk_start = header.chunk_disk_offset(first_chunk);
        file.seek(SeekFrom::Start(disk_start)).await?;

        let item_key = derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
        let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());

        let mut out = Vec::with_capacity((end - start + 1) as usize);
        for i in first_chunk..=last_chunk {
            let enc_len = header.chunk_plaintext_len(i) + TAG_LEN;
            let mut ct = vec![0u8; enc_len];
            file.read_exact(&mut ct).await?;
            let is_final = i + 1 == chunk_count;
            let pt = decrypt_chunk(
                &cipher,
                &header.nonce_prefix,
                recipient_id,
                item_id,
                i,
                is_final,
                &ct,
            )?;
            let chunk_start_pt = i * cs;
            let s = start.saturating_sub(chunk_start_pt) as usize;
            let e = (end + 1 - chunk_start_pt).min(pt.len() as u64) as usize;
            out.extend_from_slice(&pt[s..e]);
        }
        Ok(out)
    }

    pub async fn read_decrypted_all(
        &self,
        storage_key: &str,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
    ) -> Result<Vec<u8>> {
        let header = self.read_header(storage_key).await?;
        if header.plaintext_size == 0 {
            // Still authenticate empty chunk!
            let ct = self
                .read_raw_range(storage_key, HEADER_LEN as u64, TAG_LEN)
                .await?;
            let item_key =
                derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
            let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());
            return decrypt_chunk(
                &cipher,
                &header.nonce_prefix,
                recipient_id,
                item_id,
                0,
                true,
                &ct,
            );
        }
        self.read_decrypted_range(
            storage_key,
            recipient_dek,
            recipient_id,
            item_id,
            0,
            header.plaintext_size - 1,
        )
        .await
    }

    pub async fn delete(&self, storage_key: &str) -> Result<()> {
        let path = self.resolve_key(storage_key)?;
        match fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn exists(&self, storage_key: &str) -> bool {
        self.resolve_key(storage_key)
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_roundtrip_range_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalEncryptedFsStore::new(tmp.path().to_path_buf());
        store.ensure_root().unwrap();

        let dek = SecretKey::generate();
        let pt: Vec<u8> = (0..140_000).map(|i| (i % 251) as u8).collect();
        let stored = store
            .put_encrypted_bytes(&dek, "rec-1", "item-m1", &pt)
            .await
            .unwrap();
        assert_eq!(stored.plaintext_size, 140_000);
        assert!(store.exists(&stored.storage_key).await);

        // Cross-chunk range read
        let slice = store
            .read_decrypted_range(
                &stored.storage_key,
                &dek,
                "rec-1",
                "item-m1",
                65_500,
                65_600,
            )
            .await
            .unwrap();
        assert_eq!(slice, &pt[65_500..=65_600]);

        // Full decrypt
        let full = store
            .read_decrypted_all(&stored.storage_key, &dek, "rec-1", "item-m1")
            .await
            .unwrap();
        assert_eq!(full, pt);

        // Empty file roundtrip
        let empty = store
            .put_encrypted_bytes(&dek, "rec-1", "item-empty", &[])
            .await
            .unwrap();
        let empty_out = store
            .read_decrypted_all(&empty.storage_key, &dek, "rec-1", "item-empty")
            .await
            .unwrap();
        assert!(empty_out.is_empty());

        // Path traversal rejected
        assert!(store.resolve_key("../master.key").is_err());
        assert!(store.resolve_key("a/b").is_err());

        store.delete(&stored.storage_key).await.unwrap();
        assert!(!store.exists(&stored.storage_key).await);
    }
}
