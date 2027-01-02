pub mod s3;

use std::future::Future;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use bytes::Bytes;
use chacha20poly1305::aead::KeyInit;
use chacha20poly1305::XChaCha20Poly1305;
use futures_util::io::AsyncWriteExt as FuturesAsyncWriteExt;
use futures_util::{Stream, StreamExt};
use sha2::{Digest, Sha256};
use tokio::fs::{self, File, OpenOptions};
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

/// Abstract async raw ciphertext object storage trait implemented by both
/// `LocalEncryptedFsStore` (primary) and `S3BlobStore` (encrypted off-site mirror).
pub trait BlobStore: Send + Sync {
    fn put_raw_file(&self, key: &str, local_path: &Path)
        -> impl Future<Output = Result<()>> + Send;
    fn head_object(&self, key: &str) -> impl Future<Output = Result<bool>> + Send;
    fn get_raw_bytes(&self, key: &str) -> impl Future<Output = Result<Vec<u8>>> + Send;
    fn delete_object(&self, key: &str) -> impl Future<Output = Result<()>> + Send;
    fn list_keys(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>>> + Send;
}

impl BlobStore for LocalEncryptedFsStore {
    async fn put_raw_file(&self, key: &str, local_path: &Path) -> Result<()> {
        let target = self.resolve_key(key)?;
        let tmp = self.temp_path(key);
        fs::copy(local_path, &tmp).await?;
        let f = OpenOptions::new().read(true).open(&tmp).await?;
        f.sync_all().await?;
        drop(f);
        fs::rename(&tmp, &target).await?;
        Ok(())
    }

    async fn head_object(&self, key: &str) -> Result<bool> {
        Ok(self.exists(key).await)
    }

    async fn get_raw_bytes(&self, key: &str) -> Result<Vec<u8>> {
        let path = self.resolve_key(key)?;
        Ok(fs::read(&path).await?)
    }

    async fn delete_object(&self, key: &str) -> Result<()> {
        self.delete(key).await
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let mut rd = fs::read_dir(&self.root).await?;
        while let Some(entry) = rd.next_entry().await? {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(".tmp-") {
                continue;
            }
            if prefix.is_empty() || name.starts_with(prefix) {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Primary local encrypted filesystem store (`LSCT` v1 chunked blobs).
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

    /// Streams plaintext chunks from `stream`, encrypting each 64 KiB `LSCT` v1 chunk on the fly
    /// with constant RAM usage, patching `plaintext_size` at offset 0 before `fsync` + atomic `rename`.
    pub async fn put_encrypted_stream<S, E>(
        &self,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        mut stream: S,
    ) -> Result<StoredBlob>
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Unpin,
        E: Into<anyhow::Error>,
    {
        let nonce_prefix = random_bytes::<16>();
        self.put_encrypted_stream_with_nonce(
            recipient_dek,
            recipient_id,
            item_id,
            nonce_prefix,
            &mut stream,
        )
        .await
    }

    async fn put_encrypted_stream_with_nonce<S, E>(
        &self,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        nonce_prefix: [u8; 16],
        stream: &mut S,
    ) -> Result<StoredBlob>
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Unpin,
        E: Into<anyhow::Error>,
    {
        let storage_key = Uuid::new_v4().to_string();
        let target = self.resolve_key(&storage_key)?;
        let tmp = self.temp_path(&storage_key);

        let res: Result<StoredBlob> = async {
            let chunk_sz = DEFAULT_CHUNK_SIZE as usize;
            let item_key = derive_item_key(recipient_dek, &nonce_prefix, recipient_id, item_id)?;
            let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());

            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&tmp)
                .await?;

            // Write 33-byte placeholder header; patched once EOF reveals total plaintext size.
            let placeholder = H {
                version: VERSION,
                nonce_prefix,
                chunk_size: DEFAULT_CHUNK_SIZE,
                plaintext_size: 0,
            };
            file.write_all(&placeholder.encode()).await?;

            let mut pending: Vec<u8> = Vec::with_capacity(chunk_sz * 2);
            let mut chunk_index: u64 = 0;
            let mut total_plaintext: u64 = 0;
            let mut enc_size: u64 = HEADER_LEN as u64;

            while let Some(item) = stream.next().await {
                let bytes = item.map_err(Into::into)?;
                pending.extend_from_slice(&bytes);

                // Strict `>` guarantees that an exact multiple of `chunk_sz` keeps the final
                // full block in `pending` until EOF so it gets authenticated with `is_final = true`.
                while pending.len() > chunk_sz {
                    let ct = encrypt_chunk(
                        &cipher,
                        &nonce_prefix,
                        recipient_id,
                        item_id,
                        chunk_index,
                        false,
                        &pending[..chunk_sz],
                    )?;
                    file.write_all(&ct).await?;
                    enc_size += ct.len() as u64;
                    total_plaintext += chunk_sz as u64;
                    chunk_index += 1;
                    pending.drain(..chunk_sz);
                }
            }

            // Final chunk (handles empty 0-byte files and exact multiples).
            let final_ct = encrypt_chunk(
                &cipher,
                &nonce_prefix,
                recipient_id,
                item_id,
                chunk_index,
                true,
                &pending,
            )?;
            file.write_all(&final_ct).await?;
            enc_size += final_ct.len() as u64;
            total_plaintext += pending.len() as u64;

            // Patch final LSCT header with exact plaintext_size.
            let final_header = H {
                version: VERSION,
                nonce_prefix,
                chunk_size: DEFAULT_CHUNK_SIZE,
                plaintext_size: total_plaintext,
            };
            file.seek(SeekFrom::Start(0)).await?;
            file.write_all(&final_header.encode()).await?;
            file.flush().await?;

            // Incrementally compute SHA-256 over the full finalized ciphertext file.
            file.seek(SeekFrom::Start(0)).await?;
            let mut hasher = Sha256::new();
            let mut read_buf = vec![0u8; chunk_sz];
            loop {
                let n = file.read(&mut read_buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&read_buf[..n]);
            }

            file.sync_all().await?;
            drop(file);
            fs::rename(&tmp, &target).await?;

            Ok(StoredBlob {
                storage_key,
                plaintext_size: total_plaintext,
                encrypted_size: enc_size,
                sha256_cipher: hex::encode(hasher.finalize()),
            })
        }
        .await;

        if res.is_err() {
            let _ = fs::remove_file(&tmp).await;
        }
        res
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

    /// Streams already client-encrypted `LSCT` v1 bytes directly to disk in constant RAM,
    /// validating the 33-byte header and exact expected ciphertext length before atomic `rename`.
    pub async fn put_raw_lsct_stream<S, E>(&self, mut stream: S) -> Result<StoredBlob>
    where
        S: Stream<Item = std::result::Result<Bytes, E>> + Unpin,
        E: Into<anyhow::Error>,
    {
        let mut initial = Vec::with_capacity(HEADER_LEN);
        while initial.len() < HEADER_LEN {
            match stream.next().await {
                Some(item) => {
                    let bytes = item.map_err(Into::into)?;
                    initial.extend_from_slice(&bytes);
                }
                None => bail!(
                    "client-encrypted LSCT stream too short ({} bytes)",
                    initial.len()
                ),
            }
        }
        let header = parse_header(&initial[..HEADER_LEN])?;
        let expected = header.expected_encrypted_size();
        if initial.len() as u64 > expected {
            bail!(
                "invalid client-encrypted LSCT size: expected {}, got at least {}",
                expected,
                initial.len()
            );
        }

        let storage_key = Uuid::new_v4().to_string();
        let target = self.resolve_key(&storage_key)?;
        let tmp = self.temp_path(&storage_key);

        let res: Result<StoredBlob> = async {
            let mut file = File::create(&tmp).await?;
            let mut hasher = Sha256::new();
            file.write_all(&initial).await?;
            hasher.update(&initial);
            let mut written = initial.len() as u64;

            while let Some(item) = stream.next().await {
                let bytes = item.map_err(Into::into)?;
                written = written
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| anyhow::anyhow!("LSCT stream overflow"))?;
                if written > expected {
                    bail!(
                        "invalid client-encrypted LSCT size: expected {}, exceeded limit",
                        expected
                    );
                }
                file.write_all(&bytes).await?;
                hasher.update(&bytes);
            }

            if written != expected {
                bail!(
                    "invalid client-encrypted LSCT size: expected {}, got {}",
                    expected,
                    written
                );
            }

            file.sync_all().await?;
            drop(file);
            fs::rename(&tmp, &target).await?;

            Ok(StoredBlob {
                storage_key,
                plaintext_size: header.plaintext_size,
                encrypted_size: written,
                sha256_cipher: hex::encode(hasher.finalize()),
            })
        }
        .await;

        if res.is_err() {
            let _ = fs::remove_file(&tmp).await;
        }
        res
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

    /// Streams raw ciphertext bytes `[offset, offset + len)` into a `tokio::io::AsyncWrite` sink.
    pub async fn stream_raw_range_to<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        storage_key: &str,
        offset: u64,
        mut len: u64,
        writer: &mut W,
    ) -> Result<()> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        file.seek(SeekFrom::Start(offset)).await?;
        let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE as usize];
        while len > 0 {
            let to_read = len.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..to_read]).await?;
            if n == 0 {
                bail!("unexpected EOF while streaming raw blob range");
            }
            writer.write_all(&buf[..n]).await?;
            len -= n as u64;
        }
        writer.flush().await?;
        Ok(())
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
        let mut out = Vec::with_capacity((end.saturating_sub(start) + 1) as usize);
        self.stream_decrypted_range_to(
            storage_key,
            recipient_dek,
            recipient_id,
            item_id,
            start,
            end,
            &mut out,
        )
        .await?;
        Ok(out)
    }

    /// Streams and decrypts ONLY the 64 KiB chunks covering plaintext `[start, end]` (inclusive)
    /// into a `tokio::io::AsyncWrite` sink using constant RAM.
    #[allow(clippy::too_many_arguments)]
    pub async fn stream_decrypted_range_to<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        storage_key: &str,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        start: u64,
        end: u64,
        writer: &mut W,
    ) -> Result<()> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        let mut hdr = [0u8; HEADER_LEN];
        file.read_exact(&mut hdr).await?;
        let header = parse_header(&hdr)?;

        if header.plaintext_size == 0 {
            let mut ct = [0u8; TAG_LEN];
            file.read_exact(&mut ct).await?;
            let item_key =
                derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
            let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());
            let _ = decrypt_chunk(
                &cipher,
                &header.nonce_prefix,
                recipient_id,
                item_id,
                0,
                true,
                &ct,
            )?;
            writer.flush().await?;
            return Ok(());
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

        let mut ct = Vec::with_capacity(header.chunk_size as usize + TAG_LEN);
        for i in first_chunk..=last_chunk {
            let enc_len = header.chunk_plaintext_len(i) + TAG_LEN;
            ct.resize(enc_len, 0u8);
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
            writer.write_all(&pt[s..e]).await?;
        }
        writer.flush().await?;
        Ok(())
    }

    /// Streams the full decrypted plaintext into a `futures_util::io::AsyncWrite` sink
    /// (used directly with `async_zip::EntryStreamWriter`) using constant RAM.
    pub async fn stream_decrypted_to<W: futures_util::io::AsyncWrite + Unpin>(
        &self,
        storage_key: &str,
        recipient_dek: &SecretKey,
        recipient_id: &str,
        item_id: &str,
        writer: &mut W,
    ) -> Result<()> {
        let path = self.resolve_key(storage_key)?;
        let mut file = File::open(&path).await?;
        let mut hdr = [0u8; HEADER_LEN];
        file.read_exact(&mut hdr).await?;
        let header = parse_header(&hdr)?;

        let item_key = derive_item_key(recipient_dek, &header.nonce_prefix, recipient_id, item_id)?;
        let cipher = XChaCha20Poly1305::new(item_key.as_bytes().into());
        let chunk_count = header.chunk_count();
        let mut ct = Vec::with_capacity(header.chunk_size as usize + TAG_LEN);

        for i in 0..chunk_count {
            let enc_len = header.chunk_plaintext_len(i) + TAG_LEN;
            ct.resize(enc_len, 0u8);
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
            if !pt.is_empty() {
                writer.write_all(&pt).await?;
            }
        }
        writer.flush().await?;
        Ok(())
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

    /// Streams an existing `LSCT` v1 blob, decrypting each chunk under `(src_dek, src_recipient_id, src_item_id)`
    /// and re-encrypting it on the fly into an independent blob with a fresh `storage_key`, fresh `nonce_prefix`,
    /// and destination AAD `(dst_recipient_id, dst_item_id)` in constant RAM.
    #[allow(clippy::too_many_arguments)]
    pub async fn reencrypt_stream_blob(
        &self,
        src_storage_key: &str,
        src_dek: &SecretKey,
        src_recipient_id: &str,
        src_item_id: &str,
        dst_dek: &SecretKey,
        dst_recipient_id: &str,
        dst_item_id: &str,
    ) -> Result<StoredBlob> {
        let src_path = self.resolve_key(src_storage_key)?;
        let dst_storage_key = Uuid::new_v4().to_string();
        let dst_target = self.resolve_key(&dst_storage_key)?;
        let dst_tmp = self.temp_path(&dst_storage_key);

        let res: Result<StoredBlob> = async {
            let mut src_file = File::open(&src_path).await?;
            let mut hdr_buf = [0u8; HEADER_LEN];
            src_file.read_exact(&mut hdr_buf).await?;
            let src_hdr = parse_header(&hdr_buf)?;

            let dst_nonce_prefix = random_bytes::<16>();
            let dst_hdr = H {
                version: VERSION,
                nonce_prefix: dst_nonce_prefix,
                chunk_size: src_hdr.chunk_size,
                plaintext_size: src_hdr.plaintext_size,
            };

            let src_item_key = derive_item_key(
                src_dek,
                &src_hdr.nonce_prefix,
                src_recipient_id,
                src_item_id,
            )?;
            let src_cipher = XChaCha20Poly1305::new(src_item_key.as_bytes().into());

            let dst_item_key =
                derive_item_key(dst_dek, &dst_nonce_prefix, dst_recipient_id, dst_item_id)?;
            let dst_cipher = XChaCha20Poly1305::new(dst_item_key.as_bytes().into());

            let mut dst_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dst_tmp)
                .await?;

            let mut hasher = Sha256::new();
            let dst_hdr_bytes = dst_hdr.encode();
            dst_file.write_all(&dst_hdr_bytes).await?;
            hasher.update(dst_hdr_bytes);
            let mut enc_size = HEADER_LEN as u64;

            let chunk_count = src_hdr.chunk_count();
            let mut ct_in = Vec::with_capacity(src_hdr.chunk_size as usize + TAG_LEN);
            for i in 0..chunk_count {
                let pt_len = src_hdr.chunk_plaintext_len(i);
                let is_final = i + 1 == chunk_count;
                ct_in.resize(pt_len + TAG_LEN, 0u8);
                src_file.read_exact(&mut ct_in).await?;
                let pt = decrypt_chunk(
                    &src_cipher,
                    &src_hdr.nonce_prefix,
                    src_recipient_id,
                    src_item_id,
                    i,
                    is_final,
                    &ct_in,
                )?;
                let ct_out = encrypt_chunk(
                    &dst_cipher,
                    &dst_nonce_prefix,
                    dst_recipient_id,
                    dst_item_id,
                    i,
                    is_final,
                    &pt,
                )?;
                dst_file.write_all(&ct_out).await?;
                hasher.update(&ct_out);
                enc_size += ct_out.len() as u64;
            }

            dst_file.sync_all().await?;
            drop(dst_file);
            fs::rename(&dst_tmp, &dst_target).await?;

            Ok(StoredBlob {
                storage_key: dst_storage_key,
                plaintext_size: src_hdr.plaintext_size,
                encrypted_size: enc_size,
                sha256_cipher: hex::encode(hasher.finalize()),
            })
        }
        .await;

        if res.is_err() {
            let _ = fs::remove_file(&dst_tmp).await;
        }
        res
    }

    pub async fn exists(&self, storage_key: &str) -> bool {
        self.resolve_key(storage_key)
            .map(|p| p.exists())
            .unwrap_or(false)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, storage_key: &str) -> Result<PathBuf> {
        self.resolve_key(storage_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::stream::encrypt_bytes;
    use futures_util::stream;

    fn chunk_stream(data: &[u8], piece_size: usize) -> impl Stream<Item = Result<Bytes>> {
        let parts: Vec<Result<Bytes>> = if data.is_empty() {
            vec![]
        } else {
            data.chunks(piece_size)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect()
        };
        stream::iter(parts)
    }

    fn count_tmp_files(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp-"))
            .count()
    }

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

    #[tokio::test]
    async fn streaming_encrypt_matches_bytes_across_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalEncryptedFsStore::new(tmp.path().to_path_buf());
        store.ensure_root().unwrap();

        let dek = SecretKey::generate();
        let sizes = [0usize, 1, 65_535, 65_536, 65_537, 131_072, 200_000];
        let nonce_prefix = [0x5Au8; 16];

        for size in sizes {
            let pt: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(29) & 0xFF) as u8)
                .collect();
            let mut st = chunk_stream(&pt, 1000);
            let streamed = store
                .put_encrypted_stream_with_nonce(&dek, "rec-s", "item-s", nonce_prefix, &mut st)
                .await
                .unwrap();
            assert_eq!(streamed.plaintext_size, size as u64);

            let disk_bytes = std::fs::read(tmp.path().join(&streamed.storage_key)).unwrap();
            assert_eq!(disk_bytes.len() as u64, streamed.encrypted_size);
            assert_eq!(
                crate::crypto::sha256_hex(&disk_bytes),
                streamed.sha256_cipher
            );

            let dec = store
                .read_decrypted_all(&streamed.storage_key, &dek, "rec-s", "item-s")
                .await
                .unwrap();
            assert_eq!(dec, pt, "mismatch at boundary size {}", size);

            // Compare exact byte-for-byte against deterministic in-memory encoder
            let expected = crate::crypto::stream::encrypt_bytes_deterministic(
                &dek,
                "rec-s",
                "item-s",
                &pt,
                nonce_prefix,
                DEFAULT_CHUNK_SIZE,
            )
            .unwrap();
            assert_eq!(disk_bytes, expected, "wire mismatch at size {}", size);

            // Stream decrypted into futures AsyncWrite sink
            let mut sink = Vec::new();
            store
                .stream_decrypted_to(&streamed.storage_key, &dek, "rec-s", "item-s", &mut sink)
                .await
                .unwrap();
            assert_eq!(sink, pt);
        }

        assert_eq!(count_tmp_files(tmp.path()), 0);
    }

    #[tokio::test]
    async fn streaming_raw_lsct_validates_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalEncryptedFsStore::new(tmp.path().to_path_buf());
        store.ensure_root().unwrap();

        let dek = SecretKey::generate();
        let pt: Vec<u8> = (0..140_000).map(|i| (i % 199) as u8).collect();
        let enc = encrypt_bytes(&dek, "rec-e2ee", "item-e2ee", &pt).unwrap();

        // Valid upload in tiny 17-byte fragments (splits even the 33-byte header)
        let ok = store
            .put_raw_lsct_stream(chunk_stream(&enc, 17))
            .await
            .unwrap();
        assert_eq!(ok.plaintext_size, pt.len() as u64);
        assert_eq!(ok.encrypted_size, enc.len() as u64);
        assert_eq!(ok.sha256_cipher, crate::crypto::sha256_hex(&enc));

        // Truncated rejected + no leftover .tmp files
        assert!(store
            .put_raw_lsct_stream(chunk_stream(&enc[..enc.len() - 1], 4096))
            .await
            .is_err());

        // Oversized rejected + no leftover .tmp files
        let mut big = enc.clone();
        big.push(0xFF);
        assert!(store
            .put_raw_lsct_stream(chunk_stream(&big, 4096))
            .await
            .is_err());

        // Invalid magic rejected
        let mut bad_magic = enc.clone();
        bad_magic[0] = b'X';
        assert!(store
            .put_raw_lsct_stream(chunk_stream(&bad_magic, 4096))
            .await
            .is_err());

        // Header too short rejected
        assert!(store
            .put_raw_lsct_stream(chunk_stream(&enc[..10], 5))
            .await
            .is_err());

        assert_eq!(count_tmp_files(tmp.path()), 0);
    }

    #[tokio::test]
    async fn reencrypt_stream_blob_isolates_keys_and_aad() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalEncryptedFsStore::new(tmp.path().to_path_buf());
        store.ensure_root().unwrap();

        let src_dek = SecretKey::generate();
        let dst_dek = SecretKey::generate();
        for size in [0usize, 1, 65_536, 150_000] {
            let pt: Vec<u8> = (0..size)
                .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
                .collect();
            let src_blob = store
                .put_encrypted_bytes(&src_dek, "rec-a", "item-a", &pt)
                .await
                .unwrap();

            let dst_blob = store
                .reencrypt_stream_blob(
                    &src_blob.storage_key,
                    &src_dek,
                    "rec-a",
                    "item-a",
                    &dst_dek,
                    "rec-b",
                    "item-b",
                )
                .await
                .unwrap();

            assert_ne!(src_blob.storage_key, dst_blob.storage_key);
            assert_eq!(dst_blob.plaintext_size, src_blob.plaintext_size);
            assert_eq!(dst_blob.encrypted_size, src_blob.encrypted_size);

            let src_raw = std::fs::read(tmp.path().join(&src_blob.storage_key)).unwrap();
            let dst_raw = std::fs::read(tmp.path().join(&dst_blob.storage_key)).unwrap();
            assert_ne!(src_raw, dst_raw);

            // Decrypts cleanly under destination key + AAD
            let dec = store
                .read_decrypted_all(&dst_blob.storage_key, &dst_dek, "rec-b", "item-b")
                .await
                .unwrap();
            assert_eq!(dec, pt);

            // Fails under source key or source AAD
            assert!(store
                .read_decrypted_all(&dst_blob.storage_key, &src_dek, "rec-a", "item-a")
                .await
                .is_err());
            assert!(store
                .read_decrypted_all(&dst_blob.storage_key, &dst_dek, "rec-a", "item-b")
                .await
                .is_err());
        }
        assert_eq!(count_tmp_files(tmp.path()), 0);
    }
}
