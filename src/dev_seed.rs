//! Development-only database reset and fake data seeder (`#[cfg(debug_assertions)]`).
//!
//! Never compiled into `--release` or production Docker images.
//! Run via: `LASCITO_DATA_DIR=./data cargo run -- dev-seed --reset`

use anyhow::{bail, Result};
use serde_json::json;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::auth::hash_password;
use crate::config::Config;
use crate::crypto::envelope::{wrap_dek_tier1, wrap_dek_tier2};
use crate::crypto::{
    b64url_encode, encrypt_db_field, encrypt_item_field, random_bytes, random_token_b64url,
    sha256_hex, SecretKey,
};
use crate::state_machine::{append_audit, Clock, SystemClock, SECS_PER_DAY};
use crate::storage::LocalEncryptedFsStore;

pub const DEV_OWNER_USERNAME: &str = "devadmin";
pub const DEV_OWNER_PASSWORD: &str = "DevPassword123!";
pub const DEV_OWNER_EMAIL: &str = "dev@lascito.local";
pub const DEV_SIMULATION_EMAIL: &str = "sim@lascito.local";
pub const DEV_TIER1_PIN: &str = "2468";

#[derive(Debug, Clone)]
pub struct DevSeedSummary {
    pub username: String,
    pub password: String,
    pub email: String,
    pub simulation_email: String,
    pub tier1_recipient_name: String,
    pub tier1_pin: String,
    pub tier2_recipient_name: String,
    pub tier2_part_b: String,
    pub recipients_count: usize,
    pub guardians_count: usize,
    pub heartbeats_count: usize,
    pub channels_count: usize,
}

/// Deletes the local SQLite database (plus WAL/SHM sidecars), master key, and blob files.
pub async fn reset_data_dir(config: &Config) -> Result<()> {
    for path in [
        &config.db_path,
        &config.master_key_file,
        &config.data_dir.join("vault.db-wal"),
        &config.data_dir.join("vault.db-shm"),
    ] {
        if path.exists() {
            tokio::fs::remove_file(path).await?;
        }
    }
    if config.blobs_dir.exists() {
        tokio::fs::remove_dir_all(&config.blobs_dir).await?;
    }
    tokio::fs::create_dir_all(&config.blobs_dir).await?;
    Ok(())
}

/// Populates a freshly migrated SQLite database with realistic fake development data
/// using the exact production encryption helpers.
pub async fn seed_dev_vault(
    pool: &SqlitePool,
    store: &LocalEncryptedFsStore,
    master_key: &SecretKey,
) -> Result<DevSeedSummary> {
    let existing: Option<i64> = sqlx::query_scalar("SELECT id FROM owner_account WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    if existing.is_some() {
        bail!("database already initialized; run with `dev-seed --reset` to wipe and re-seed");
    }

    let now = SystemClock.now_utc();
    let pw_hash = hash_password(DEV_OWNER_PASSWORD)?;

    // 1. Owner account (no 2FA enabled so dev login is immediate)
    sqlx::query(
        "INSERT INTO owner_account (id, username, password_hash, email, simulation_email, totp_enabled, locale, created_at, updated_at)
         VALUES (1, ?, ?, ?, ?, 0, 'it', ?, ?)",
    )
    .bind(DEV_OWNER_USERNAME)
    .bind(&pw_hash)
    .bind(DEV_OWNER_EMAIL)
    .bind(DEV_SIMULATION_EMAIL)
    .bind(now - 30 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 2. Switch config & ARMED state (periodic guardian ping enabled)
    sqlx::query(
        "UPDATE switch_config
         SET check_in_interval_days = 30,
             reminder_count = 3,
             reminder_interval_days = 7,
             grace_days = 7,
             guardian_wait_days = 7,
             guardian_pause_days = 30,
             guardian_max_pauses = 3,
             max_passive_ext_days = 60,
             guardian_ping_enabled = 1,
             guardian_ping_interval_days = 180,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .execute(pool)
    .await?;

    sqlx::query(
        "UPDATE switch_state
         SET state = 'ARMED',
             last_active_checkin_at = ?,
             last_passive_hb_at = ?,
             next_transition_at = ?,
             reminder_sent_count = 0,
             guardian_pause_count = 0,
             snoozed_until = NULL,
             snooze_reason = NULL,
             updated_at = ?
         WHERE id = 1",
    )
    .bind(now - 2 * SECS_PER_DAY)
    .bind(now - 3600)
    .bind(now + 28 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 3. Recipient 1 — Elena Rossi (Tier 1 silent_link, email_direct, PIN 2468, letter + ref + media)
    let r1_id = Uuid::new_v4().to_string();
    let r1_dek = SecretKey::generate();
    let r1_pin_hash = hash_password(DEV_TIER1_PIN)?;
    let r1_env = wrap_dek_tier1(master_key, &r1_id, &r1_dek, Some(r1_pin_hash))?;
    let r1_intro = encrypt_item_field(
        &r1_dek,
        &r1_id,
        "intro",
        "Ciao Elena, qui trovi i riferimenti principali e una nota personale (dati di esempio dev)."
            .as_bytes(),
    )?;
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, intro_message_enc, status, created_at, updated_at)
         VALUES (?, ?, ?, 'it', 'silent_link', 'email_direct', 0, ?, ?, 'active', ?, ?)",
    )
    .bind(&r1_id)
    .bind("Elena Rossi")
    .bind("elena.rossi@example.invalid")
    .bind(serde_json::to_string(&r1_env)?)
    .bind(&r1_intro)
    .bind(now - 20 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let r1_letter_id = Uuid::new_v4().to_string();
    let r1_letter_md = r#"# Riepilogo famiglia e documenti (DEV)

> [!NOTE]
> Tutti i contenuti di questa busta sono **dati fittizi** generati dal seeder di sviluppo.

> [!IMPORTANT]
> Prima di chiudere qualsiasi servizio, esporta l’archivio foto e controlla le scadenze assicurative.

## Conti e contatti di esempio

| Servizio | Riferimento | Note |
| --- | --- | --- |
| Banca Esempio | `IT00X0000000000000000001234` | Filiale centrale (fake) |
| Polizza casa | `POL-2026-0042` | Agente fittizio: Mario Verdi |

## Checklist rapida
- [x] Configurare archivio foto locale
- [ ] Verificare rinnovo assicurazione annuale
- [ ] Contattare il commercialista fittizio (`studio@example.invalid`)
"#;
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'letter', 0, ?, ?, 1, 0, ?, ?)",
    )
    .bind(&r1_letter_id)
    .bind(&r1_id)
    .bind(encrypt_item_field(&r1_dek, &r1_id, &format!("{r1_letter_id}:title"), b"Riepilogo famiglia")?)
    .bind(encrypt_item_field(&r1_dek, &r1_id, &r1_letter_id, json!({ "markdown": r1_letter_md }).to_string().as_bytes())?)
    .bind(now - 18 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let r1_ref_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'external_ref', 1, ?, ?, 1, 0, ?, ?)",
    )
    .bind(&r1_ref_id)
    .bind(&r1_id)
    .bind(encrypt_item_field(&r1_dek, &r1_id, &format!("{r1_ref_id}:title"), b"Archivio foto famiglia")?)
    .bind(encrypt_item_field(
        &r1_dek,
        &r1_id,
        &r1_ref_id,
        json!({
            "url": "https://photos.example.invalid/album-famiglia",
            "notes": "Link e credenziali fittizi solo per anteprima portale ed email.",
            "secret": "DEMO-ARCHIVE-KEY-9876"
        })
        .to_string()
        .as_bytes(),
    )?)
    .bind(now - 17 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // Encrypted LSCT v1 media blob for Elena
    let r1_media_id = Uuid::new_v4().to_string();
    let media_bytes = b"Lascito Dev Seed - Allegato di esempio cifrato con LSCT v1.\nContenuto completamente fittizio per testare anteprima, download e ZIP.\n";
    let stored = store
        .put_encrypted_bytes(&r1_dek, &r1_id, &r1_media_id, media_bytes)
        .await?;
    let blob_id = Uuid::new_v4().to_string();
    let orig_name_enc = encrypt_item_field(
        &r1_dek,
        &r1_id,
        &format!("{r1_media_id}:filename"),
        b"note-importanti.txt",
    )?;
    sqlx::query(
        "INSERT INTO blobs (id, storage_backend, storage_key, original_name_enc, content_type, plaintext_size, encrypted_size, sha256_cipher, is_client_encrypted, created_at)
         VALUES (?, 'local_fs', ?, ?, 'text/plain', ?, ?, ?, 0, ?)",
    )
    .bind(&blob_id)
    .bind(&stored.storage_key)
    .bind(&orig_name_enc)
    .bind(stored.plaintext_size as i64)
    .bind(stored.encrypted_size as i64)
    .bind(&stored.sha256_cipher)
    .bind(now)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, blob_id, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'managed_media', 2, ?, ?, ?, 0, 0, ?, ?)",
    )
    .bind(&r1_media_id)
    .bind(&r1_id)
    .bind(encrypt_item_field(&r1_dek, &r1_id, &format!("{r1_media_id}:title"), b"note-importanti.txt")?)
    .bind(encrypt_item_field(&r1_dek, &r1_id, &r1_media_id, json!({ "filename": "note-importanti.txt" }).to_string().as_bytes())?)
    .bind(&blob_id)
    .bind(now - 15 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 4. Recipient 2 — Marco Bianchi (Tier 1 silent_link, portal only, +7d delay)
    let r2_id = Uuid::new_v4().to_string();
    let r2_dek = SecretKey::generate();
    let r2_env = wrap_dek_tier1(master_key, &r2_id, &r2_dek, None)?;
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, created_at, updated_at)
         VALUES (?, ?, ?, 'en', 'silent_link', 'portal', 7, ?, 'active', ?, ?)",
    )
    .bind(&r2_id)
    .bind("Marco Bianchi")
    .bind("marco.bianchi@example.invalid")
    .bind(serde_json::to_string(&r2_env)?)
    .bind(now - 14 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let r2_letter_id = Uuid::new_v4().to_string();
    let r2_letter_md = r#"# Home-Lab Shutdown Notes (DEV)

> [!WARNING]
> Fake infrastructure guide created solely for local testing.

| Host | Role | Action |
| --- | --- | --- |
| `nas-demo.local` | Backups | Export family archive first |
| `server-demo.local` | Docker stacks | Stop non-essential containers |

```bash
# Example command (fake)
docker compose down
```
"#;
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'letter', 0, ?, ?, 0, 0, ?, ?)",
    )
    .bind(&r2_letter_id)
    .bind(&r2_id)
    .bind(encrypt_item_field(&r2_dek, &r2_id, &format!("{r2_letter_id}:title"), b"Home-Lab Shutdown Guide")?)
    .bind(encrypt_item_field(&r2_dek, &r2_id, &r2_letter_id, json!({ "markdown": r2_letter_md }).to_string().as_bytes())?)
    .bind(now - 13 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let r2_ref_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'external_ref', 1, ?, ?, 0, 0, ?, ?)",
    )
    .bind(&r2_ref_id)
    .bind(&r2_id)
    .bind(encrypt_item_field(&r2_dek, &r2_id, &format!("{r2_ref_id}:title"), b"Domain Registrar (Fake)")?)
    .bind(encrypt_item_field(
        &r2_dek,
        &r2_id,
        &r2_ref_id,
        json!({
            "url": "https://registrar.example.invalid",
            "notes": "Demo domain entry for testing external references."
        })
        .to_string()
        .as_bytes(),
    )?)
    .bind(now - 12 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 5. Recipient 3 — Sofia Conti (Tier 2 split_channel, Spanish locale)
    let r3_id = Uuid::new_v4().to_string();
    let r3_dek = SecretKey::generate();
    let part_a = random_bytes::<32>();
    let part_b = random_bytes::<32>();
    let part_a_b64 = b64url_encode(&part_a);
    let part_b_b64 = b64url_encode(&part_b);
    let r3_env = wrap_dek_tier2(
        &part_a,
        &part_b,
        &r3_id,
        &r3_dek,
        Some("Dev seed console code".into()),
    )?;
    let r3_part_a_enc = encrypt_db_field(
        master_key,
        &format!("recipient:split_a:{r3_id}"),
        part_a_b64.as_bytes(),
    )?;
    let r3_intro = encrypt_item_field(
        &r3_dek,
        &r3_id,
        "intro",
        b"Hola Sofia, este sobre usa doble clave (datos ficticios de desarrollo).",
    )?;
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, split_part_a_enc, intro_message_enc, status, created_at, updated_at)
         VALUES (?, ?, ?, 'es', 'split_channel', 'portal', 0, ?, ?, ?, 'active', ?, ?)",
    )
    .bind(&r3_id)
    .bind("Sofia Conti")
    .bind("sofia.conti@example.invalid")
    .bind(serde_json::to_string(&r3_env)?)
    .bind(&r3_part_a_enc)
    .bind(&r3_intro)
    .bind(now - 10 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let r3_letter_id = Uuid::new_v4().to_string();
    let r3_letter_md = "# Carta protegida (Doble clave — DEV)\n\nSi ves este texto, desbloqueaste correctamente el sobre Tier 2 con la **Parte B**.\n\n- [x] Verificar apertura en el editor\n- [ ] Probar vista previa del portal\n";
    sqlx::query(
        "INSERT INTO envelope_items (id, recipient_id, item_type, sort_order, title_enc, payload_enc, include_in_email, is_client_encrypted, created_at, updated_at)
         VALUES (?, ?, 'letter', 0, ?, ?, 0, 0, ?, ?)",
    )
    .bind(&r3_letter_id)
    .bind(&r3_id)
    .bind(encrypt_item_field(&r3_dek, &r3_id, &format!("{r3_letter_id}:title"), b"Carta de ejemplo Tier 2")?)
    .bind(encrypt_item_field(&r3_dek, &r3_id, &r3_letter_id, json!({ "markdown": r3_letter_md }).to_string().as_bytes())?)
    .bind(now - 9 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 6. Recipient 4 — Kenji Sato (Tier 3b e2ee_invite_xwing, pending_invite, Japanese locale)
    let r4_id = Uuid::new_v4().to_string();
    let r4_env = json!({
        "v": 1,
        "tier": "e2ee_invite_xwing",
        "kem": "ml_kem768_x25519",
        "public_key": "",
        "mode": "per_item"
    });
    sqlx::query(
        "INSERT INTO recipients (id, name, email, locale, security_tier, delivery_mode, delivery_delay_days, key_envelope_json, status, created_at, updated_at)
         VALUES (?, ?, ?, 'ja', 'e2ee_invite_xwing', 'portal', 14, ?, 'pending_invite', ?, ?)",
    )
    .bind(&r4_id)
    .bind("Kenji Sato")
    .bind("kenji.sato@example.invalid")
    .bind(r4_env.to_string())
    .bind(now - 5 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 7. Guardians (one confirmed, one pending)
    let g1_id = Uuid::new_v4().to_string();
    let g2_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO guardians (id, name, email, telegram_chat_id, locale, enabled, last_ping_sent_at, last_confirmed_at, created_at, updated_at)
         VALUES (?, 'Giulia Ferri', 'giulia.ferri@example.invalid', '123456789', 'it', 1, ?, ?, ?, ?)",
    )
    .bind(&g1_id)
    .bind(now - 12 * SECS_PER_DAY)
    .bind(now - 10 * SECS_PER_DAY)
    .bind(now - 25 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO guardians (id, name, email, telegram_chat_id, locale, enabled, last_ping_sent_at, last_confirmed_at, created_at, updated_at)
         VALUES (?, 'Alex Meyer', 'alex.meyer@example.invalid', NULL, 'de', 1, ?, NULL, ?, ?)",
    )
    .bind(&g2_id)
    .bind(now - 5 * SECS_PER_DAY)
    .bind(now - 20 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 8. Heartbeat clients & recent events
    let hb1_id = Uuid::new_v4().to_string();
    let hb2_id = Uuid::new_v4().to_string();
    let hb1_hash = sha256_hex(random_token_b64url().as_bytes());
    let hb2_hash = sha256_hex(random_token_b64url().as_bytes());
    sqlx::query(
        "INSERT INTO heartbeat_clients (id, name, kind, token_hash, enabled, last_seen_at, last_seen_ip, created_at)
         VALUES (?, 'Home Assistant (Dev)', 'passive_automation', ?, 1, ?, '127.0.0.1', ?)",
    )
    .bind(&hb1_id)
    .bind(&hb1_hash)
    .bind(now - 3600)
    .bind(now - 20 * SECS_PER_DAY)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO heartbeat_clients (id, name, kind, token_hash, enabled, last_seen_at, last_seen_ip, created_at)
         VALUES (?, 'iPhone Shortcut (Dev)', 'active_human', ?, 1, ?, '127.0.0.1', ?)",
    )
    .bind(&hb2_id)
    .bind(&hb2_hash)
    .bind(now - 2 * SECS_PER_DAY)
    .bind(now - 15 * SECS_PER_DAY)
    .execute(pool)
    .await?;

    for (cid, src, kind, act, ts) in [
        (
            &hb1_id,
            "Home Assistant (Dev)",
            "passive_automation",
            "passive_extended",
            now - 3600,
        ),
        (
            &hb2_id,
            "iPhone Shortcut (Dev)",
            "active_human",
            "active_reset",
            now - 2 * SECS_PER_DAY,
        ),
        (
            &hb1_id,
            "Home Assistant (Dev)",
            "passive_automation",
            "passive_extended",
            now - 4 * SECS_PER_DAY,
        ),
    ] {
        sqlx::query(
            "INSERT INTO heartbeat_events (client_id, source, kind, ip_addr, applied_action, created_at)
             VALUES (?, ?, ?, '127.0.0.1', ?, ?)",
        )
        .bind(cid)
        .bind(src)
        .bind(kind)
        .bind(act)
        .bind(ts)
        .execute(pool)
        .await?;
    }

    // 9. Disabled SMTP & multi-channel notification examples
    sqlx::query(
        "UPDATE smtp_config
         SET enabled = 0, host = '127.0.0.1', port = 1025, username = 'dev',
             from_email = 'lascito@example.invalid', from_name = 'Lascito Dev', tls_mode = 'none', updated_at = ?
         WHERE id = 1",
    )
    .bind(now)
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO smtp_health_log (ok, latency_ms, error_message, checked_at)
         VALUES (1, 12, NULL, ?)",
    )
    .bind(now - 7200)
    .execute(pool)
    .await?;

    let ch1_id = Uuid::new_v4().to_string();
    let ch1_cfg = encrypt_db_field(
        master_key,
        &format!("notify_channel:{ch1_id}"),
        json!({
            "server_url": "https://ntfy.example.invalid",
            "topic": "lascito-dev-demo",
            "priority": 3
        })
        .to_string()
        .as_bytes(),
    )?;
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, enabled, config_enc, events_json, created_at, updated_at)
         VALUES (?, 'ntfy Demo (disabled)', 'ntfy', 0, ?, ?, ?, ?)",
    )
    .bind(&ch1_id)
    .bind(&ch1_cfg)
    .bind(json!(["checkin_reminder", "grace_urgent"]).to_string())
    .bind(now - 10 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    let ch2_id = Uuid::new_v4().to_string();
    let ch2_cfg = encrypt_db_field(
        master_key,
        &format!("notify_channel:{ch2_id}"),
        json!({
            "url": "https://hooks.example.invalid/lascito-dev",
            "hmac_secret": "dev-fake-hmac-secret"
        })
        .to_string()
        .as_bytes(),
    )?;
    sqlx::query(
        "INSERT INTO notification_channels (id, name, kind, enabled, config_enc, events_json, created_at, updated_at)
         VALUES (?, 'Webhook Demo (disabled)', 'webhook', 0, ?, ?, ?, ?)",
    )
    .bind(&ch2_id)
    .bind(&ch2_cfg)
    .bind(json!(["guardian_alert", "delivery_started"]).to_string())
    .bind(now - 8 * SECS_PER_DAY)
    .bind(now)
    .execute(pool)
    .await?;

    // 10. Audit log entries
    for (cat, act, actor, ts) in [
        (
            "auth",
            "owner_setup",
            DEV_OWNER_USERNAME,
            now - 30 * SECS_PER_DAY,
        ),
        (
            "switch",
            "armed",
            DEV_OWNER_USERNAME,
            now - 28 * SECS_PER_DAY,
        ),
        (
            "recipient",
            "created",
            DEV_OWNER_USERNAME,
            now - 20 * SECS_PER_DAY,
        ),
        (
            "guardian",
            "confirm_ping_sent",
            "scheduler",
            now - 12 * SECS_PER_DAY,
        ),
        (
            "guardian",
            "contact_confirmed",
            &g1_id,
            now - 10 * SECS_PER_DAY,
        ),
        (
            "checkin",
            "active_reset",
            "iPhone Shortcut (Dev)",
            now - 2 * SECS_PER_DAY,
        ),
    ] {
        append_audit(pool, cat, act, actor, None, ts).await?;
    }

    Ok(DevSeedSummary {
        username: DEV_OWNER_USERNAME.to_string(),
        password: DEV_OWNER_PASSWORD.to_string(),
        email: DEV_OWNER_EMAIL.to_string(),
        simulation_email: DEV_SIMULATION_EMAIL.to_string(),
        tier1_recipient_name: "Elena Rossi".to_string(),
        tier1_pin: DEV_TIER1_PIN.to_string(),
        tier2_recipient_name: "Sofia Conti".to_string(),
        tier2_part_b: part_b_b64,
        recipients_count: 4,
        guardians_count: 2,
        heartbeats_count: 2,
        channels_count: 2,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_password;
    use crate::config::load_or_create_master_key;
    use crate::crypto::decrypt_item_field;
    use crate::crypto::envelope::{unwrap_dek_tier1, KeyEnvelope};
    use crate::db::open_and_migrate;
    use sqlx::Row;

    #[tokio::test]
    async fn dev_seed_populates_valid_encrypted_vault() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_tests(dir.path());
        cfg.ensure_dirs().unwrap();
        let mk = load_or_create_master_key(&cfg.master_key_file).unwrap();
        let pool = open_and_migrate(&cfg.db_path).await.unwrap();
        let store = LocalEncryptedFsStore::new(cfg.blobs_dir.clone());
        store.ensure_root().unwrap();

        let summary = seed_dev_vault(&pool, &store, &mk).await.unwrap();
        assert_eq!(summary.username, DEV_OWNER_USERNAME);
        assert_eq!(summary.recipients_count, 4);

        let fk_errors = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(fk_errors.is_empty());

        let pw_hash: String =
            sqlx::query_scalar("SELECT password_hash FROM owner_account WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(verify_password(DEV_OWNER_PASSWORD, &pw_hash));

        // Verify Tier 1 recipient envelope and encrypted letter roundtrip cleanly
        let r1 =
            sqlx::query("SELECT id, key_envelope_json FROM recipients WHERE name = 'Elena Rossi'")
                .fetch_one(&pool)
                .await
                .unwrap();
        let r1_id: String = r1.get("id");
        let env: KeyEnvelope =
            serde_json::from_str(&r1.get::<String, _>("key_envelope_json")).unwrap();
        let dek = unwrap_dek_tier1(&mk, &r1_id, &env).unwrap();
        let title_row = sqlx::query(
            "SELECT id, title_enc FROM envelope_items WHERE recipient_id = ? AND item_type = 'letter'",
        )
        .bind(&r1_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let iid: String = title_row.get("id");
        let title = decrypt_item_field(
            &dek,
            &r1_id,
            &format!("{iid}:title"),
            &title_row.get::<String, _>("title_enc"),
        )
        .unwrap();
        assert_eq!(String::from_utf8(title).unwrap(), "Riepilogo famiglia");

        // Re-seeding without reset is refused
        assert!(seed_dev_vault(&pool, &store, &mk).await.is_err());
    }
}
