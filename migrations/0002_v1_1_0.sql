-- Lascito v1.1.0 migration:
-- 1. Widen locale CHECK constraints on owner_account, guardians, and recipients
--    to support 8 languages: it, en, es, zh, de, fr, pt, ja.
--    Note: Executed by src/db.rs on a dedicated connection with foreign_keys = OFF,
--    followed by PRAGMA foreign_key_check before opening the app pool with foreign_keys = ON.
-- 2. Add notification_channels table (native multi-channel + Apprise API).
-- 3. Add s3_config singleton table (encrypted off-site mirror + DB snapshots).

-- Rebuild owner_account
CREATE TABLE owner_account_v2 (
    id                       INTEGER PRIMARY KEY CHECK (id = 1),
    username                 TEXT NOT NULL UNIQUE,
    password_hash            TEXT NOT NULL,
    email                    TEXT NOT NULL,
    simulation_email         TEXT NOT NULL,
    totp_secret_enc          TEXT,
    totp_enabled             INTEGER NOT NULL DEFAULT 0,
    recovery_codes_hash_json TEXT,
    locale                   TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en', 'es', 'zh', 'de', 'fr', 'pt', 'ja')),
    created_at               INTEGER NOT NULL,
    updated_at               INTEGER NOT NULL
);

INSERT INTO owner_account_v2 (
    id, username, password_hash, email, simulation_email,
    totp_secret_enc, totp_enabled, recovery_codes_hash_json,
    locale, created_at, updated_at
)
SELECT
    id, username, password_hash, email, simulation_email,
    totp_secret_enc, totp_enabled, recovery_codes_hash_json,
    locale, created_at, updated_at
FROM owner_account;

DROP TABLE owner_account;
ALTER TABLE owner_account_v2 RENAME TO owner_account;

-- Rebuild guardians
CREATE TABLE guardians_v2 (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    email            TEXT NOT NULL,
    telegram_chat_id TEXT,
    locale           TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en', 'es', 'zh', 'de', 'fr', 'pt', 'ja')),
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

INSERT INTO guardians_v2 (
    id, name, email, telegram_chat_id, locale, enabled, created_at, updated_at
)
SELECT
    id, name, email, telegram_chat_id, locale, enabled, created_at, updated_at
FROM guardians;

DROP TABLE guardians;
ALTER TABLE guardians_v2 RENAME TO guardians;

-- Rebuild recipients
CREATE TABLE recipients_v2 (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL,
    email               TEXT NOT NULL,
    locale              TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en', 'es', 'zh', 'de', 'fr', 'pt', 'ja')),
    security_tier       TEXT NOT NULL CHECK (security_tier IN (
                            'silent_link',
                            'split_channel',
                            'e2ee_passphrase',
                            'e2ee_invite_xwing',
                            'shamir_threshold'
                        )),
    delivery_mode       TEXT NOT NULL DEFAULT 'portal' CHECK (delivery_mode IN ('portal', 'email_direct')),
    delivery_delay_days INTEGER NOT NULL DEFAULT 0,
    key_envelope_json   TEXT NOT NULL,
    split_part_a_enc    TEXT,
    intro_message_enc   TEXT,
    status              TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_invite', 'disabled', 'delivered')),
    deliver_after_at    INTEGER,
    delivered_at        INTEGER,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);

INSERT INTO recipients_v2 (
    id, name, email, locale, security_tier, delivery_mode, delivery_delay_days,
    key_envelope_json, split_part_a_enc, intro_message_enc, status,
    deliver_after_at, delivered_at, created_at, updated_at
)
SELECT
    id, name, email, locale, security_tier, delivery_mode, delivery_delay_days,
    key_envelope_json, split_part_a_enc, intro_message_enc, status,
    deliver_after_at, delivered_at, created_at, updated_at
FROM recipients;

DROP TABLE recipients;
ALTER TABLE recipients_v2 RENAME TO recipients;

CREATE INDEX IF NOT EXISTS idx_recipients_status ON recipients(status);

-- Universal multi-channel notifications + Apprise API
CREATE TABLE IF NOT EXISTS notification_channels (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('ntfy','gotify','discord','slack','pushover','webhook','apprise_api')),
    enabled      INTEGER NOT NULL DEFAULT 1,
    config_enc   TEXT NOT NULL,
    events_json  TEXT NOT NULL,
    last_test_ok INTEGER,
    last_test_at INTEGER,
    last_error   TEXT,
    created_at   INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);

-- Encrypted off-site S3/R2/B2/MinIO mirror configuration
CREATE TABLE IF NOT EXISTS s3_config (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    enabled           INTEGER NOT NULL DEFAULT 0,
    endpoint          TEXT NOT NULL DEFAULT '',
    region            TEXT NOT NULL DEFAULT 'us-east-1',
    bucket            TEXT NOT NULL DEFAULT '',
    prefix            TEXT NOT NULL DEFAULT '',
    force_path_style  INTEGER NOT NULL DEFAULT 1,
    access_key_enc    TEXT,
    secret_key_enc    TEXT,
    sync_blobs        INTEGER NOT NULL DEFAULT 1,
    sync_db_snapshots INTEGER NOT NULL DEFAULT 0,
    last_sync_at      INTEGER,
    last_error        TEXT,
    updated_at        INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO s3_config (id, updated_at) VALUES (1, 0);
