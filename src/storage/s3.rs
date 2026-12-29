//! Pure-Rust S3-compatible off-site encrypted mirror (`AWS Signature V4`).
//!
//! Works with AWS S3, Cloudflare R2, Backblaze B2, and MinIO using only
//! `reqwest` (`rustls`), `hmac`, `sha2`, and `chrono` — zero heavy AWS SDKs or OpenSSL.
//! Objects uploaded to S3 are already encrypted `LSCT` v1 ciphertexts (zero plaintext leaves the server).

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use chacha20poly1305::aead::KeyInit;
use chrono::Utc;
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, HOST};
use reqwest::Method;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tracing::{info, warn};
use uuid::Uuid;

use crate::crypto::{decrypt_db_field, encrypt_db_field, hkdf_derive, SecretKey};
use crate::storage::{BlobStore, LocalEncryptedFsStore};

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024; // 5 MiB (S3 minimum)

#[derive(Debug, Clone)]
pub struct S3Settings {
    pub enabled: bool,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub prefix: String,
    pub force_path_style: bool,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub sync_blobs: bool,
    pub sync_db_snapshots: bool,
    pub last_sync_at: Option<i64>,
    pub last_error: Option<String>,
}

impl S3Settings {
    pub fn has_credentials(&self) -> bool {
        self.access_key
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
            && self
                .secret_key
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false)
    }

    pub fn normalize_prefix(&self) -> String {
        self.prefix.trim().trim_matches('/').to_string()
    }

    pub fn blob_object_key(&self, storage_key: &str) -> String {
        let p = self.normalize_prefix();
        if p.is_empty() {
            format!("blobs/{storage_key}.lsct")
        } else {
            format!("{p}/blobs/{storage_key}.lsct")
        }
    }

    pub fn blobs_prefix(&self) -> String {
        let p = self.normalize_prefix();
        if p.is_empty() {
            "blobs/".to_string()
        } else {
            format!("{p}/blobs/")
        }
    }

    pub fn snapshot_object_key(&self, timestamp_slug: &str) -> String {
        let p = self.normalize_prefix();
        if p.is_empty() {
            format!("snapshots/vault-{timestamp_slug}.lsct")
        } else {
            format!("{p}/snapshots/vault-{timestamp_slug}.lsct")
        }
    }
}

pub struct S3Update<'a> {
    pub enabled: bool,
    pub endpoint: &'a str,
    pub region: &'a str,
    pub bucket: &'a str,
    pub prefix: &'a str,
    pub force_path_style: bool,
    pub access_key: Option<&'a str>,
    pub secret_key: Option<&'a str>,
    pub sync_blobs: bool,
    pub sync_db_snapshots: bool,
}

pub async fn load_s3_config(pool: &SqlitePool, master_key: &SecretKey) -> Result<S3Settings> {
    let row = sqlx::query(
        "SELECT enabled, endpoint, region, bucket, prefix, force_path_style,
                access_key_enc, secret_key_enc, sync_blobs, sync_db_snapshots,
                last_sync_at, last_error
         FROM s3_config WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;

    let ak_enc: Option<String> = row.get("access_key_enc");
    let sk_enc: Option<String> = row.get("secret_key_enc");
    let access_key = match ak_enc {
        Some(enc) if !enc.is_empty() => Some(String::from_utf8(decrypt_db_field(
            master_key,
            "s3:access_key",
            &enc,
        )?)?),
        _ => None,
    };
    let secret_key = match sk_enc {
        Some(enc) if !enc.is_empty() => Some(String::from_utf8(decrypt_db_field(
            master_key,
            "s3:secret_key",
            &enc,
        )?)?),
        _ => None,
    };

    Ok(S3Settings {
        enabled: row.get::<i64, _>("enabled") != 0,
        endpoint: row.get("endpoint"),
        region: row.get("region"),
        bucket: row.get("bucket"),
        prefix: row.get("prefix"),
        force_path_style: row.get::<i64, _>("force_path_style") != 0,
        access_key,
        secret_key,
        sync_blobs: row.get::<i64, _>("sync_blobs") != 0,
        sync_db_snapshots: row.get::<i64, _>("sync_db_snapshots") != 0,
        last_sync_at: row.get("last_sync_at"),
        last_error: row.get("last_error"),
    })
}

pub async fn save_s3_config(
    pool: &SqlitePool,
    master_key: &SecretKey,
    upd: S3Update<'_>,
    now: i64,
) -> Result<()> {
    let access_key_enc: Option<String> = match upd.access_key {
        Some(v) if !v.trim().is_empty() => Some(encrypt_db_field(
            master_key,
            "s3:access_key",
            v.trim().as_bytes(),
        )?),
        Some(_) => None,
        None => {
            sqlx::query_scalar("SELECT access_key_enc FROM s3_config WHERE id = 1")
                .fetch_one(pool)
                .await?
        }
    };
    let secret_key_enc: Option<String> = match upd.secret_key {
        Some(v) if !v.trim().is_empty() => Some(encrypt_db_field(
            master_key,
            "s3:secret_key",
            v.trim().as_bytes(),
        )?),
        Some(_) => None,
        None => {
            sqlx::query_scalar("SELECT secret_key_enc FROM s3_config WHERE id = 1")
                .fetch_one(pool)
                .await?
        }
    };

    let region = if upd.region.trim().is_empty() {
        "us-east-1"
    } else {
        upd.region.trim()
    };

    sqlx::query(
        "UPDATE s3_config
         SET enabled = ?, endpoint = ?, region = ?, bucket = ?, prefix = ?,
             force_path_style = ?, access_key_enc = ?, secret_key_enc = ?,
             sync_blobs = ?, sync_db_snapshots = ?, updated_at = ?
         WHERE id = 1",
    )
    .bind(if upd.enabled { 1 } else { 0 })
    .bind(upd.endpoint.trim().trim_end_matches('/'))
    .bind(region)
    .bind(upd.bucket.trim())
    .bind(upd.prefix.trim().trim_matches('/'))
    .bind(if upd.force_path_style { 1 } else { 0 })
    .bind(access_key_enc)
    .bind(secret_key_enc)
    .bind(if upd.sync_blobs { 1 } else { 0 })
    .bind(if upd.sync_db_snapshots { 1 } else { 0 })
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Clone)]
pub struct S3BlobStore {
    client: reqwest::Client,
    endpoint: String,
    region: String,
    bucket: String,
    force_path_style: bool,
    access_key: String,
    secret_key: String,
    multipart_part_size: usize,
}

impl S3BlobStore {
    pub fn from_settings(s: &S3Settings) -> Result<Self> {
        let endpoint = s.endpoint.trim().trim_end_matches('/').to_string();
        if endpoint.is_empty()
            || (!endpoint.starts_with("https://") && !endpoint.starts_with("http://"))
        {
            bail!("S3 endpoint must start with http:// or https://");
        }
        let bucket = s.bucket.trim().to_string();
        if bucket.is_empty() {
            bail!("S3 bucket is required");
        }
        let access_key = s
            .access_key
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("S3 access key is required"))?
            .to_string();
        let secret_key = s
            .secret_key
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| anyhow::anyhow!("S3 secret key is required"))?
            .to_string();
        let region = if s.region.trim().is_empty() {
            "us-east-1".to_string()
        } else {
            s.region.trim().to_string()
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()?;

        Ok(Self {
            client,
            endpoint,
            region,
            bucket,
            force_path_style: s.force_path_style,
            access_key,
            secret_key,
            multipart_part_size: DEFAULT_MULTIPART_PART_SIZE,
        })
    }

    pub fn with_multipart_part_size(mut self, part_size: usize) -> Self {
        self.multipart_part_size = part_size.max(1);
        self
    }

    fn parse_endpoint_host_and_scheme(&self) -> Result<(&str, &str)> {
        if let Some(rest) = self.endpoint.strip_prefix("https://") {
            Ok(("https", rest.split('/').next().unwrap_or(rest)))
        } else if let Some(rest) = self.endpoint.strip_prefix("http://") {
            Ok(("http", rest.split('/').next().unwrap_or(rest)))
        } else {
            bail!("invalid S3 endpoint scheme");
        }
    }

    fn build_target(
        &self,
        key: &str,
        query: &[(String, String)],
    ) -> Result<(String, String, String)> {
        let (scheme, base_host) = self.parse_endpoint_host_and_scheme()?;
        let base_path = self
            .endpoint
            .strip_prefix(&format!("{scheme}://{base_host}"))
            .unwrap_or("")
            .trim_end_matches('/');

        let encoded_key = encode_path(key.trim_start_matches('/'));
        let (host, canonical_uri) = if self.force_path_style {
            let uri = if encoded_key.is_empty() {
                format!("{base_path}/{}", encode_segment(&self.bucket))
            } else {
                format!("{base_path}/{}/{encoded_key}", encode_segment(&self.bucket))
            };
            (base_host.to_string(), uri)
        } else {
            let host = format!("{}.{base_host}", self.bucket);
            let uri = if encoded_key.is_empty() {
                if base_path.is_empty() {
                    "/".to_string()
                } else {
                    format!("{base_path}/")
                }
            } else {
                format!("{base_path}/{encoded_key}")
            };
            (host, uri)
        };

        let mut sorted_q = query.to_vec();
        sorted_q.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let canonical_qs = sorted_q
            .iter()
            .map(|(k, v)| format!("{}={}", encode_segment(k), encode_segment(v)))
            .collect::<Vec<_>>()
            .join("&");

        let url = if canonical_qs.is_empty() {
            format!("{scheme}://{host}{canonical_uri}")
        } else {
            format!("{scheme}://{host}{canonical_uri}?{canonical_qs}")
        };
        Ok((host, canonical_uri, format!("{url}|{canonical_qs}")))
    }

    async fn signed_request(
        &self,
        method: Method,
        key: &str,
        query: &[(String, String)],
        body: Vec<u8>,
        extra_headers: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        let (host, canonical_uri, url_and_qs) = self.build_target(key, query)?;
        let (url, canonical_qs) = url_and_qs
            .split_once('|')
            .ok_or_else(|| anyhow::anyhow!("internal URL split error"))?;

        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(&body));

        let mut canon_headers = vec![
            ("host".to_string(), host.clone()),
            ("x-amz-content-sha256".to_string(), payload_hash.clone()),
            ("x-amz-date".to_string(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            canon_headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
        canon_headers.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers_str = canon_headers
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let signed_headers_str = canon_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_qs,
            canonical_headers_str,
            signed_headers_str,
            payload_hash
        );

        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{req_hash}");

        let signing_key = derive_signing_key(&self.secret_key, &date_stamp, &self.region, "s3")?;
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes())?);
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_str}, Signature={signature}",
            self.access_key
        );

        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_str(&host)?);
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&payload_hash)?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date)?,
        );
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_str(&authorization)?,
        );
        for (k, v) in extra_headers {
            headers.insert(
                HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes())?,
                HeaderValue::from_str(v)?,
            );
        }

        let resp = self
            .client
            .request(method, url)
            .headers(headers)
            .body(body)
            .send()
            .await?;
        Ok(resp)
    }

    async fn put_single_bytes(&self, key: &str, bytes: Vec<u8>) -> Result<()> {
        let resp = self
            .signed_request(
                Method::PUT,
                key,
                &[],
                bytes,
                &[("content-type", "application/octet-stream")],
            )
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            bail!("S3 PUT failed with HTTP {status}");
        }
        Ok(())
    }

    async fn put_multipart_file(&self, key: &str, local_path: &Path) -> Result<()> {
        let init = self
            .signed_request(
                Method::POST,
                key,
                &[("uploads".to_string(), String::new())],
                Vec::new(),
                &[("content-type", "application/octet-stream")],
            )
            .await?;
        if !init.status().is_success() {
            bail!(
                "S3 CreateMultipartUpload failed with HTTP {}",
                init.status()
            );
        }
        let init_xml = init.text().await?;
        let upload_id = extract_xml_tag(&init_xml, "UploadId")
            .ok_or_else(|| anyhow::anyhow!("missing UploadId in S3 multipart response"))?;

        let upload_res: Result<()> = async {
            let mut file = File::open(local_path).await?;
            let mut parts: Vec<(u32, String)> = Vec::new();
            let mut part_num: u32 = 1;
            let mut buf = vec![0u8; self.multipart_part_size];

            loop {
                let mut filled = 0usize;
                while filled < buf.len() {
                    let n = file.read(&mut buf[filled..]).await?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                }
                if filled == 0 {
                    break;
                }
                let part_bytes = buf[..filled].to_vec();
                let resp = self
                    .signed_request(
                        Method::PUT,
                        key,
                        &[
                            ("partNumber".to_string(), part_num.to_string()),
                            ("uploadId".to_string(), upload_id.clone()),
                        ],
                        part_bytes,
                        &[],
                    )
                    .await?;
                if !resp.status().is_success() {
                    bail!(
                        "S3 UploadPart {part_num} failed with HTTP {}",
                        resp.status()
                    );
                }
                let etag = resp
                    .headers()
                    .get("etag")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("\"\"")
                    .to_string();
                parts.push((part_num, etag));
                part_num += 1;
            }

            let mut xml = String::from("<CompleteMultipartUpload>");
            for (n, etag) in &parts {
                xml.push_str(&format!(
                    "<Part><PartNumber>{n}</PartNumber><ETag>{}</ETag></Part>",
                    escape_xml(etag)
                ));
            }
            xml.push_str("</CompleteMultipartUpload>");

            let complete = self
                .signed_request(
                    Method::POST,
                    key,
                    &[("uploadId".to_string(), upload_id.clone())],
                    xml.into_bytes(),
                    &[("content-type", "application/xml")],
                )
                .await?;
            if !complete.status().is_success() {
                bail!(
                    "S3 CompleteMultipartUpload failed with HTTP {}",
                    complete.status()
                );
            }
            Ok(())
        }
        .await;

        if upload_res.is_err() {
            let _ = self
                .signed_request(
                    Method::DELETE,
                    key,
                    &[("uploadId".to_string(), upload_id)],
                    Vec::new(),
                    &[],
                )
                .await;
        }
        upload_res
    }
}

impl BlobStore for S3BlobStore {
    async fn put_raw_file(&self, key: &str, local_path: &Path) -> Result<()> {
        let meta = tokio::fs::metadata(local_path).await?;
        if meta.len() > self.multipart_part_size as u64 {
            self.put_multipart_file(key, local_path).await
        } else {
            let bytes = tokio::fs::read(local_path).await?;
            self.put_single_bytes(key, bytes).await
        }
    }

    async fn head_object(&self, key: &str) -> Result<bool> {
        let resp = self
            .signed_request(Method::HEAD, key, &[], Vec::new(), &[])
            .await?;
        if resp.status().is_success() {
            Ok(true)
        } else if resp.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(false)
        } else {
            bail!("S3 HEAD failed with HTTP {}", resp.status());
        }
    }

    async fn get_raw_bytes(&self, key: &str) -> Result<Vec<u8>> {
        let resp = self
            .signed_request(Method::GET, key, &[], Vec::new(), &[])
            .await?;
        if !resp.status().is_success() {
            bail!("S3 GET failed with HTTP {}", resp.status());
        }
        Ok(resp.bytes().await?.to_vec())
    }

    async fn delete_object(&self, key: &str) -> Result<()> {
        let resp = self
            .signed_request(Method::DELETE, key, &[], Vec::new(), &[])
            .await?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            bail!("S3 DELETE failed with HTTP {}", resp.status());
        }
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            let mut query = vec![("list-type".to_string(), "2".to_string())];
            if !prefix.is_empty() {
                query.push(("prefix".to_string(), prefix.to_string()));
            }
            if let Some(ref tok) = continuation {
                query.push(("continuation-token".to_string(), tok.clone()));
            }

            let resp = self
                .signed_request(Method::GET, "", &query, Vec::new(), &[])
                .await?;
            if !resp.status().is_success() {
                bail!("S3 ListObjectsV2 failed with HTTP {}", resp.status());
            }
            let xml = resp.text().await?;
            keys.extend(extract_all_xml_tags(&xml, "Key"));

            let truncated = extract_xml_tag(&xml, "IsTruncated")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if truncated {
                continuation = extract_xml_tag(&xml, "NextContinuationToken");
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(keys)
    }
}

impl S3BlobStore {
    /// Streams an S3 object directly to `dest` in constant RAM, computing SHA-256 on the fly
    /// and atomically renaming into place once complete. Returns `(bytes_written, sha256_hex)`.
    pub async fn get_object_to_file(&self, key: &str, dest: &Path) -> Result<(u64, String)> {
        use tokio::io::AsyncWriteExt;

        let mut resp = self
            .signed_request(Method::GET, key, &[], Vec::new(), &[])
            .await?;
        if !resp.status().is_success() {
            bail!("S3 GET failed with HTTP {}", resp.status());
        }

        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let tmp_dest = dest.with_file_name(format!(".dl-{}.tmp", Uuid::new_v4()));
        let res: Result<(u64, String)> = async {
            let mut file = File::create(&tmp_dest).await?;
            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            while let Some(chunk) = resp.chunk().await? {
                hasher.update(&chunk);
                file.write_all(&chunk).await?;
                total += chunk.len() as u64;
            }
            file.flush().await?;
            file.sync_all().await?;
            Ok((total, hex::encode(hasher.finalize())))
        }
        .await;

        match res {
            Ok(summary) => {
                tokio::fs::rename(&tmp_dest, dest).await?;
                Ok(summary)
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp_dest).await;
                Err(e)
            }
        }
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).context("invalid HMAC key")?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn derive_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>> {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

fn encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_path(input: &str) -> String {
    input
        .split('/')
        .filter(|s| !s.is_empty())
        .map(encode_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn unescape_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(unescape_xml(&xml[start..end]))
}

fn extract_all_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(pos) = rest.find(&open) {
        let after_open = &rest[pos + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        out.push(unescape_xml(&after_open[..end]));
        rest = &after_open[end + close.len()..];
    }
    out
}

// ---------------------------------------------------------------------------
// Mirror & Encrypted SQLite Snapshot Orchestration
// ---------------------------------------------------------------------------

async fn set_sync_status(pool: &SqlitePool, now: Option<i64>, err: Option<&str>) {
    if let Some(ts) = now {
        let _ = sqlx::query("UPDATE s3_config SET last_sync_at = ?, last_error = ? WHERE id = 1")
            .bind(ts)
            .bind(err)
            .execute(pool)
            .await;
    } else {
        let _ = sqlx::query("UPDATE s3_config SET last_error = ? WHERE id = 1")
            .bind(err)
            .execute(pool)
            .await;
    }
}

pub fn spawn_mirror_blob(
    pool: SqlitePool,
    master_key: std::sync::Arc<SecretKey>,
    store: LocalEncryptedFsStore,
    storage_key: String,
    now: i64,
) {
    tokio::spawn(async move {
        if let Err(e) = mirror_blob_if_enabled(&pool, &master_key, &store, &storage_key, now).await
        {
            let msg = e.to_string();
            warn!(storage_key = %storage_key, error = %msg, "S3 blob mirror failed");
            set_sync_status(&pool, None, Some(&msg)).await;
        }
    });
}

pub async fn mirror_blob_if_enabled(
    pool: &SqlitePool,
    master_key: &SecretKey,
    store: &LocalEncryptedFsStore,
    storage_key: &str,
    now: i64,
) -> Result<bool> {
    let cfg = load_s3_config(pool, master_key).await?;
    if !cfg.enabled || !cfg.sync_blobs {
        return Ok(false);
    }
    let s3 = S3BlobStore::from_settings(&cfg)?;
    let local_path = store.blob_path(storage_key)?;
    let remote_key = cfg.blob_object_key(storage_key);
    s3.put_raw_file(&remote_key, &local_path).await?;
    set_sync_status(pool, Some(now), None).await;
    Ok(true)
}

pub fn spawn_delete_mirrored_blob(
    pool: SqlitePool,
    master_key: std::sync::Arc<SecretKey>,
    storage_key: String,
) {
    tokio::spawn(async move {
        if let Ok(cfg) = load_s3_config(&pool, &master_key).await {
            if cfg.enabled && cfg.sync_blobs {
                if let Ok(s3) = S3BlobStore::from_settings(&cfg) {
                    let remote_key = cfg.blob_object_key(&storage_key);
                    if let Err(e) = s3.delete_object(&remote_key).await {
                        warn!(storage_key = %storage_key, error = ?e, "S3 mirrored blob delete failed");
                    }
                }
            }
        }
    });
}

/// Creates a consistent SQLite snapshot via `VACUUM INTO`, encrypts it as `LSCT` v1
/// using a domain-separated key derived from `master_key`, uploads it to S3, and removes temp files.
pub async fn create_and_upload_db_snapshot(
    pool: &SqlitePool,
    master_key: &SecretKey,
    data_dir: &Path,
    cfg: &S3Settings,
    s3: &S3BlobStore,
) -> Result<String> {
    let tmp_dir = data_dir.join(".tmp-snapshots");
    tokio::fs::create_dir_all(&tmp_dir).await?;
    let snap_id = Uuid::new_v4().to_string();
    let tmp_db = tmp_dir.join(format!("vault-{snap_id}.db"));
    let enc_store = LocalEncryptedFsStore::new(tmp_dir.clone());

    let vac_res = sqlx::query("VACUUM INTO ?")
        .bind(tmp_db.to_string_lossy().to_string())
        .execute(pool)
        .await;
    if let Err(e) = vac_res {
        let _ = tokio::fs::remove_file(&tmp_db).await;
        return Err(e.into());
    }

    let snap_key = hkdf_derive(
        master_key.as_bytes(),
        b"lascito-db-snapshot-salt-v1",
        b"lascito:v1:db-snapshot",
    )?;

    let upload_res: Result<String> = async {
        let file = File::open(&tmp_db).await?;
        let reader_stream = tokio_util::io::ReaderStream::with_capacity(file, 64 * 1024);
        let stored = enc_store
            .put_encrypted_stream(&snap_key, "vault", "snapshot", reader_stream)
            .await?;
        let enc_path = enc_store.blob_path(&stored.storage_key)?;
        let ts_slug = Utc::now().format("%Y%m%d-%H%M%S").to_string();
        let remote_key = cfg.snapshot_object_key(&ts_slug);
        let put_res = s3.put_raw_file(&remote_key, &enc_path).await;
        let _ = enc_store.delete(&stored.storage_key).await;
        put_res?;
        Ok(remote_key)
    }
    .await;

    let _ = tokio::fs::remove_file(&tmp_db).await;
    upload_res
}

pub async fn run_scheduled_db_snapshot_if_enabled(
    pool: &SqlitePool,
    master_key: &SecretKey,
    data_dir: &Path,
    now: i64,
) -> Result<Option<String>> {
    let cfg = load_s3_config(pool, master_key).await?;
    if !cfg.enabled || !cfg.sync_db_snapshots {
        return Ok(None);
    }
    let s3 = S3BlobStore::from_settings(&cfg)?;
    match create_and_upload_db_snapshot(pool, master_key, data_dir, &cfg, &s3).await {
        Ok(key) => {
            info!(snapshot_key = %key, "uploaded encrypted SQLite snapshot to S3");
            set_sync_status(pool, Some(now), None).await;
            Ok(Some(key))
        }
        Err(e) => {
            let msg = e.to_string();
            warn!(error = %msg, "scheduled S3 DB snapshot failed");
            set_sync_status(pool, None, Some(&msg)).await;
            Err(e)
        }
    }
}

pub struct S3SyncSummary {
    pub uploaded_blobs: usize,
    pub skipped_blobs: usize,
    pub snapshot_key: Option<String>,
}

pub async fn reconcile_s3(
    pool: &SqlitePool,
    master_key: &SecretKey,
    store: &LocalEncryptedFsStore,
    data_dir: &Path,
    now: i64,
) -> Result<S3SyncSummary> {
    let cfg = load_s3_config(pool, master_key).await?;
    if !cfg.enabled {
        bail!("S3 mirror is disabled");
    }
    let s3 = S3BlobStore::from_settings(&cfg)?;

    let res: Result<S3SyncSummary> = async {
        let mut uploaded = 0usize;
        let mut skipped = 0usize;
        if cfg.sync_blobs {
            let remote_keys = s3.list_keys(&cfg.blobs_prefix()).await?;
            let remote_set: std::collections::HashSet<String> = remote_keys.into_iter().collect();
            let local_keys = store.list_keys("").await?;
            for lk in local_keys {
                let rk = cfg.blob_object_key(&lk);
                if remote_set.contains(&rk) {
                    skipped += 1;
                    continue;
                }
                let local_path = store.blob_path(&lk)?;
                s3.put_raw_file(&rk, &local_path).await?;
                uploaded += 1;
            }
        }
        let snapshot_key = if cfg.sync_db_snapshots {
            Some(create_and_upload_db_snapshot(pool, master_key, data_dir, &cfg, &s3).await?)
        } else {
            None
        };
        Ok(S3SyncSummary {
            uploaded_blobs: uploaded,
            skipped_blobs: skipped,
            snapshot_key,
        })
    }
    .await;

    match &res {
        Ok(_) => set_sync_status(pool, Some(now), None).await,
        Err(e) => set_sync_status(pool, None, Some(&e.to_string())).await,
    }
    res
}
