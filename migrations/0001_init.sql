-- Lascito initial SQLite WAL schema (v1)
-- All timestamps are Unix UTC epoch seconds (INTEGER).
-- All tokens, recovery codes, and API keys are stored ONLY as SHA-256 hex hashes.
-- Master Key is NEVER stored in SQLite (lives in LASCITO_MASTER_KEY_FILE with chmod 0600).

CREATE TABLE IF NOT EXISTS owner_account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT NOT NULL,
    simulation_email TEXT NOT NULL,
    totp_secret_enc TEXT,
    totp_enabled INTEGER NOT NULL DEFAULT 0,
    recovery_codes_hash_json TEXT,
    locale TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en')),
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    csrf_token TEXT NOT NULL,
    user_agent TEXT,
    ip_addr TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS switch_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    check_in_interval_days INTEGER NOT NULL DEFAULT 30,
    reminder_count INTEGER NOT NULL DEFAULT 3,
    reminder_interval_days INTEGER NOT NULL DEFAULT 7,
    grace_days INTEGER NOT NULL DEFAULT 7,
    guardian_wait_days INTEGER NOT NULL DEFAULT 7,
    guardian_pause_days INTEGER NOT NULL DEFAULT 30,
    guardian_max_pauses INTEGER NOT NULL DEFAULT 3,
    max_passive_ext_days INTEGER NOT NULL DEFAULT 60,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS switch_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL DEFAULT 'DRAFT' CHECK (
        state IN (
            'DRAFT',
            'ARMED',
            'REMINDER_N',
            'GRACE',
            'GUARDIAN_PINGED',
            'PAUSED_BY_GUARDIAN',
            'DELIVERING',
            'DELIVERED_LOCKED'
        )
    ),
    last_active_checkin_at INTEGER,
    last_passive_hb_at INTEGER,
    next_transition_at INTEGER,
    reminder_sent_count INTEGER NOT NULL DEFAULT 0,
    guardian_pause_count INTEGER NOT NULL DEFAULT 0,
    delivering_started_at INTEGER,
    locked_at INTEGER,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS heartbeat_clients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('active_human', 'passive_automation')),
    token_hash TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_seen_at INTEGER,
    last_seen_ip TEXT,
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_heartbeat_clients_token_hash ON heartbeat_clients(token_hash);

CREATE TABLE IF NOT EXISTS heartbeat_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id TEXT REFERENCES heartbeat_clients(id) ON DELETE SET NULL,
    source TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('active_human', 'passive_automation')),
    ip_addr TEXT,
    applied_action TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_heartbeat_events_created_at ON heartbeat_events(created_at DESC);

CREATE TABLE IF NOT EXISTS guardians (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    telegram_chat_id TEXT,
    locale TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en')),
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recipients (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    locale TEXT NOT NULL DEFAULT 'it' CHECK (locale IN ('it', 'en')),
    security_tier TEXT NOT NULL CHECK (
        security_tier IN (
            'silent_link',
            'split_channel',
            'e2ee_passphrase',
            'e2ee_invite_xwing',
            'shamir_threshold'
        )
    ),
    delivery_mode TEXT NOT NULL DEFAULT 'portal' CHECK (delivery_mode IN ('portal', 'email_direct')),
    delivery_delay_days INTEGER NOT NULL DEFAULT 0,
    key_envelope_json TEXT NOT NULL,
    -- Server-side only for Tier 2 convenience when owner wants auto email fragment generation (never stored for Tier 3!)
    split_part_a_enc TEXT,
    intro_message_enc TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_invite', 'disabled', 'delivered')),
    deliver_after_at INTEGER,
    delivered_at INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blobs (
    id TEXT PRIMARY KEY,
    storage_backend TEXT NOT NULL DEFAULT 'local_fs',
    storage_key TEXT NOT NULL UNIQUE,
    original_name_enc TEXT,
    content_type TEXT NOT NULL,
    plaintext_size INTEGER NOT NULL,
    encrypted_size INTEGER NOT NULL,
    sha256_cipher TEXT NOT NULL,
    is_client_encrypted INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS envelope_items (
    id TEXT PRIMARY KEY,
    recipient_id TEXT NOT NULL REFERENCES recipients(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL CHECK (item_type IN ('letter', 'managed_media', 'external_ref')),
    sort_order INTEGER NOT NULL DEFAULT 0,
    title_enc TEXT NOT NULL,
    payload_enc TEXT NOT NULL,
    blob_id TEXT REFERENCES blobs(id) ON DELETE SET NULL,
    include_in_email INTEGER NOT NULL DEFAULT 0,
    is_client_encrypted INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_envelope_items_recipient ON envelope_items(recipient_id, sort_order);

CREATE TABLE IF NOT EXISTS delivery_tokens (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL CHECK (
        purpose IN (
            'portal_live',
            'portal_preview',
            'portal_simulation',
            'guardian_live',
            'guardian_simulation',
            'quick_checkin',
            'xwing_invite'
        )
    ),
    recipient_id TEXT REFERENCES recipients(id) ON DELETE CASCADE,
    guardian_id TEXT REFERENCES guardians(id) ON DELETE CASCADE,
    simulation_run_id TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    used_at INTEGER,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_delivery_tokens_hash ON delivery_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_delivery_tokens_recipient ON delivery_tokens(recipient_id);

CREATE TABLE IF NOT EXISTS smtp_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 587,
    username TEXT NOT NULL DEFAULT '',
    password_enc TEXT,
    from_email TEXT NOT NULL DEFAULT '',
    from_name TEXT NOT NULL DEFAULT 'Lascito',
    tls_mode TEXT NOT NULL DEFAULT 'starttls' CHECK (tls_mode IN ('starttls', 'smtps', 'none')),
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS smtp_health_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ok INTEGER NOT NULL,
    latency_ms INTEGER,
    error_message TEXT,
    checked_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_smtp_health_checked_at ON smtp_health_log(checked_at DESC);

CREATE TABLE IF NOT EXISTS email_outbox (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('live', 'simulation_only')),
    to_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_text TEXT NOT NULL,
    body_html TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    next_retry_at INTEGER NOT NULL,
    sent_at INTEGER,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_email_outbox_pending ON email_outbox(status, next_retry_at);

CREATE TABLE IF NOT EXISTS telegram_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    bot_token_enc TEXT,
    owner_chat_id TEXT NOT NULL DEFAULT '',
    last_update_id INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    reminder_sent_count INTEGER NOT NULL DEFAULT 0,
    guardian_pause_count INTEGER NOT NULL DEFAULT 0,
    send_emails INTEGER NOT NULL DEFAULT 0,
    started_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    completed_at INTEGER
);

CREATE TABLE IF NOT EXISTS simulation_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES simulation_runs(id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    target_email TEXT NOT NULL,
    subject TEXT NOT NULL,
    body_preview TEXT NOT NULL,
    portal_url TEXT,
    guardian_url TEXT,
    dispatched_via_smtp INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    details_json TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log(created_at DESC);

-- Ensure singleton rows exist with safe defaults
INSERT OR IGNORE INTO switch_config (id, updated_at) VALUES (1, 0);
INSERT OR IGNORE INTO switch_state (id, state, updated_at) VALUES (1, 'DRAFT', 0);
INSERT OR IGNORE INTO smtp_config (id, updated_at) VALUES (1, 0);
INSERT OR IGNORE INTO telegram_config (id, updated_at) VALUES (1, 0);
