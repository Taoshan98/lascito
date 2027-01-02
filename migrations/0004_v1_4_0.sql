-- Lascito v1.4.0 migration (additive, FK-safe under src/db.rs mig_pool):
-- Multi-recipient content sharing with strict Zero Blast Radius.
-- Each recipient keeps an independent encrypted row in envelope_items (and its own LSCT v1 blob).
-- Never insert placeholder rows into envelope_items for locked Zero-Knowledge recipients.

CREATE TABLE IF NOT EXISTS shared_groups (
    id                 TEXT PRIMARY KEY,
    item_type          TEXT NOT NULL CHECK (item_type IN ('letter', 'managed_media', 'external_ref')),
    current_revision   INTEGER NOT NULL DEFAULT 1,
    show_co_recipients INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS shared_group_assignments (
    shared_group_id TEXT NOT NULL REFERENCES shared_groups(id) ON DELETE CASCADE,
    recipient_id    TEXT NOT NULL REFERENCES recipients(id) ON DELETE CASCADE,
    item_id         TEXT REFERENCES envelope_items(id) ON DELETE SET NULL,
    synced_revision INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (shared_group_id, recipient_id)
);

CREATE INDEX IF NOT EXISTS idx_sga_recipient ON shared_group_assignments(recipient_id);
CREATE INDEX IF NOT EXISTS idx_sga_item ON shared_group_assignments(item_id);
