-- Lascito v1.2.0 migration:
-- 1. Vacation mode (snooze) columns on switch_state.
-- 2. Periodic guardian check-in columns on switch_config and guardians.
-- 3. Rebuild delivery_tokens (FK-safe under src/db.rs mig_pool with foreign_keys = OFF)
--    to include 'guardian_confirm' in purpose CHECK constraint.
-- 4. Create owner_passkeys table (WebAuthn / Passkeys, encrypted credential JSON).
-- 5. Create oidc_config singleton table (OIDC / SSO with strict single-owner pinning).

ALTER TABLE switch_state ADD COLUMN snoozed_until INTEGER;
ALTER TABLE switch_state ADD COLUMN snooze_reason TEXT;

ALTER TABLE switch_config ADD COLUMN guardian_ping_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE switch_config ADD COLUMN guardian_ping_interval_days INTEGER NOT NULL DEFAULT 180;

ALTER TABLE guardians ADD COLUMN last_ping_sent_at INTEGER;
ALTER TABLE guardians ADD COLUMN last_confirmed_at INTEGER;
ALTER TABLE guardians ADD COLUMN unconfirmed_alerted_at INTEGER;

-- Rebuild delivery_tokens to widen purpose CHECK constraint
CREATE TABLE delivery_tokens_v2 (
    id                TEXT PRIMARY KEY,
    token_hash        TEXT NOT NULL UNIQUE,
    purpose           TEXT NOT NULL CHECK (
        purpose IN (
            'portal_live',
            'portal_preview',
            'portal_simulation',
            'guardian_live',
            'guardian_simulation',
            'guardian_confirm',
            'quick_checkin',
            'xwing_invite'
        )
    ),
    recipient_id      TEXT REFERENCES recipients(id) ON DELETE CASCADE,
    guardian_id       TEXT REFERENCES guardians(id) ON DELETE CASCADE,
    simulation_run_id TEXT,
    created_at        INTEGER NOT NULL,
    expires_at        INTEGER,
    used_at           INTEGER,
    revoked_at        INTEGER
);

INSERT INTO delivery_tokens_v2 (
    id, token_hash, purpose, recipient_id, guardian_id,
    simulation_run_id, created_at, expires_at, used_at, revoked_at
)
SELECT
    id, token_hash, purpose, recipient_id, guardian_id,
    simulation_run_id, created_at, expires_at, used_at, revoked_at
FROM delivery_tokens;

DROP TABLE delivery_tokens;
ALTER TABLE delivery_tokens_v2 RENAME TO delivery_tokens;

CREATE INDEX IF NOT EXISTS idx_delivery_tokens_hash ON delivery_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_delivery_tokens_recipient ON delivery_tokens(recipient_id);

-- WebAuthn / Passkeys credentials (encrypted passkey JSON, zero plaintext secrets)
CREATE TABLE IF NOT EXISTS owner_passkeys (
    id                 TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    credential_id_hash TEXT NOT NULL UNIQUE,
    credential_id_b64  TEXT NOT NULL,
    passkey_json_enc   TEXT NOT NULL,
    aaguid             TEXT NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    created_at         INTEGER NOT NULL,
    last_used_at       INTEGER
);

-- OIDC / SSO singleton configuration (strict single-owner pinning, zero auto-registration)
CREATE TABLE IF NOT EXISTS oidc_config (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    enabled           INTEGER NOT NULL DEFAULT 0,
    provider_name     TEXT NOT NULL DEFAULT 'SSO',
    issuer_url        TEXT NOT NULL DEFAULT '',
    client_id         TEXT NOT NULL DEFAULT '',
    client_secret_enc TEXT,
    scopes            TEXT NOT NULL DEFAULT 'openid email profile',
    linked_subject    TEXT,
    linked_issuer     TEXT,
    allow_email_match INTEGER NOT NULL DEFAULT 1,
    updated_at        INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO oidc_config (id, updated_at) VALUES (1, 0);
