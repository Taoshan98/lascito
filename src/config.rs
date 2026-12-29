use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use rand::Rng;
use tracing::{info, warn};

use crate::crypto::SecretKey;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub data_dir: PathBuf,
    pub blobs_dir: PathBuf,
    pub db_path: PathBuf,
    pub master_key_file: PathBuf,
    pub public_url: String,
    pub secure_cookies: bool,
    pub scheduler_secs: u64,
    pub smtp_health_secs: u64,
    pub max_upload_bytes: usize,
    pub webauthn_rp_id: String,
    pub webauthn_rp_origin: String,
    pub metrics_token: Option<String>,
    pub github_releases_api_url: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let bind_addr = env::var("LASCITO_BIND").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
        let data_dir =
            PathBuf::from(env::var("LASCITO_DATA_DIR").unwrap_or_else(|_| "./data".to_string()));
        let master_key_file = env::var("LASCITO_MASTER_KEY_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| data_dir.join("master.key"));
        let public_url = env::var("LASCITO_PUBLIC_URL")
            .unwrap_or_else(|_| "http://localhost:8080".to_string())
            .trim_end_matches('/')
            .to_string();
        let secure_cookies = env::var("LASCITO_SECURE_COOKIES")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or_else(|| default_secure_cookies_for_url(&public_url));
        let scheduler_secs = env::var("LASCITO_SCHEDULER_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(30);
        let smtp_health_secs = env::var("LASCITO_SMTP_HEALTH_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 60)
            .unwrap_or(86_400);
        let max_upload_bytes = env::var("LASCITO_MAX_UPLOAD_MB")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(2048)
            .saturating_mul(1024 * 1024);

        let (derived_rp_id, derived_rp_origin) = derive_webauthn_rp(&public_url);
        let webauthn_rp_id = env::var("LASCITO_WEBAUTHN_RP_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(derived_rp_id);
        let webauthn_rp_origin = env::var("LASCITO_WEBAUTHN_RP_ORIGIN")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(derived_rp_origin);
        let metrics_token = env::var("LASCITO_METRICS_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let github_releases_api_url = env::var("LASCITO_GITHUB_RELEASES_API_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                "https://api.github.com/repos/Taoshan98/lascito/releases/latest".to_string()
            });

        let blobs_dir = data_dir.join("blobs");
        let db_path = data_dir.join("vault.db");

        Ok(Self {
            bind_addr,
            data_dir,
            blobs_dir,
            db_path,
            master_key_file,
            public_url,
            secure_cookies,
            scheduler_secs,
            smtp_health_secs,
            max_upload_bytes,
            webauthn_rp_id,
            webauthn_rp_origin,
            metrics_token,
            github_releases_api_url,
        })
    }

    pub fn for_tests(data_dir: &Path) -> Self {
        Self {
            bind_addr: "127.0.0.1:0".to_string(),
            data_dir: data_dir.to_path_buf(),
            blobs_dir: data_dir.join("blobs"),
            db_path: data_dir.join("vault.db"),
            master_key_file: data_dir.join("master.key"),
            public_url: "http://localhost:8080".to_string(),
            secure_cookies: false,
            scheduler_secs: 60,
            smtp_health_secs: 86_400,
            max_upload_bytes: 64 * 1024 * 1024,
            webauthn_rp_id: "localhost".to_string(),
            webauthn_rp_origin: "http://localhost:8080".to_string(),
            metrics_token: None,
            github_releases_api_url:
                "https://api.github.com/repos/Taoshan98/lascito/releases/latest".to_string(),
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.blobs_dir)
            .with_context(|| format!("failed to create blobs dir {:?}", self.blobs_dir))?;
        if let Some(parent) = self.master_key_file.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create master key parent {:?}", parent))?;
            }
        }
        Ok(())
    }
}

fn default_secure_cookies_for_url(public_url: &str) -> bool {
    public_url.trim_start().starts_with("https://")
}

fn derive_webauthn_rp(public_url: &str) -> (String, String) {
    if let Ok(parsed) = url::Url::parse(public_url) {
        let host = parsed.host_str().unwrap_or("localhost").to_string();
        let origin = parsed.origin().ascii_serialization();
        (host, origin)
    } else {
        ("localhost".to_string(), "http://localhost:8080".to_string())
    }
}

/// Loads the 32-byte server master key from `path`, or creates it with mode `0600` if absent.
/// On Unix, verifies that group/other permission bits are not set.
pub fn load_or_create_master_key(path: &Path) -> Result<SecretKey> {
    if path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(path)
                .with_context(|| format!("failed to stat master key file {:?}", path))?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                warn!(
                    mode = format!("{:04o}", mode),
                    path = ?path,
                    "master key file had overly permissive mode; tightening to 0600"
                );
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                fs::set_permissions(path, perms)
                    .with_context(|| format!("failed to chmod 0600 on {:?}", path))?;
            }
        }

        let bytes =
            fs::read(path).with_context(|| format!("failed to read master key file {:?}", path))?;
        if bytes.len() != 32 {
            bail!(
                "master key file {:?} must be exactly 32 raw bytes, found {}",
                path,
                bytes.len()
            );
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        Ok(SecretKey::from_bytes(key))
    } else {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);

        write_file_0600(path, &key)?;
        info!(path = ?path, "generated new 256-bit server master key (mode 0600)");
        Ok(SecretKey::from_bytes(key))
    }
}

fn write_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("failed to create master key file {:?}", path))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::default_secure_cookies_for_url;

    #[test]
    fn defaults_secure_cookies_from_public_url_scheme() {
        assert!(default_secure_cookies_for_url("https://vault.example"));
        assert!(!default_secure_cookies_for_url("http://localhost:8080"));
    }
}
