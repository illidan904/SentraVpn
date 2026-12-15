-- ============================================================================
-- Migration 019: Multi-Panel Donation Engine (PasarGuard, 3x-ui, Marzban, Hiddify)
-- Idempotent tables for donated_panels, usage_tiers, and provisioned_accounts.
-- ============================================================================

CREATE TABLE IF NOT EXISTS donated_panels (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    panel_type              TEXT NOT NULL CHECK(panel_type IN ('pasarguard', '3x-ui', 'marzban', 'hiddify')),
    base_url                TEXT NOT NULL,
    encrypted_credentials   TEXT NOT NULL,
    donor_tg_id             INTEGER NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'auth_failed', 'offline', 'paused')),
    detected_inbounds_json  TEXT NOT NULL DEFAULT '[]',
    active_users_count      INTEGER NOT NULL DEFAULT 0,
    last_checked_at         TEXT DEFAULT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_donated_panels_status ON donated_panels(status, active_users_count ASC, id ASC);
CREATE INDEX IF NOT EXISTS idx_donated_panels_donor ON donated_panels(donor_tg_id, created_at DESC);

CREATE TABLE IF NOT EXISTS usage_tiers (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    slug                    TEXT NOT NULL UNIQUE CHECK(slug IN ('browsing', 'gaming', 'download', 'general')),
    display_name            TEXT NOT NULL,
    quota_gb                REAL NOT NULL CHECK(quota_gb > 0),
    duration_days           INTEGER NOT NULL DEFAULT 30 CHECK(duration_days >= 1),
    max_devices             INTEGER NOT NULL DEFAULT 3 CHECK(max_devices >= 1 AND max_devices <= 3),
    routing_profile         TEXT NOT NULL CHECK(routing_profile IN ('direct_ir', 'low_jitter_game', 'high_throughput'))
);

INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES
    ('browsing', 'وب‌گردی / Browsing', 15, 30, 3, 'direct_ir'),
    ('gaming', 'گیمینگ / Gaming', 20, 30, 3, 'low_jitter_game'),
    ('download', 'دانلود / Download', 60, 30, 3, 'high_throughput'),
    ('general', 'عمومی / General', 30, 30, 3, 'direct_ir');

CREATE TABLE IF NOT EXISTS provisioned_accounts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    panel_id                INTEGER NOT NULL,
    sentra_user_id          TEXT NOT NULL,
    tier_slug               TEXT NOT NULL CHECK(tier_slug IN ('browsing', 'gaming', 'download', 'general')),
    sub_token               TEXT NOT NULL UNIQUE,
    remote_username_or_uuid TEXT NOT NULL,
    remote_sub_url          TEXT NOT NULL DEFAULT '',
    max_devices             INTEGER NOT NULL DEFAULT 3,
    bound_device_ids_json   TEXT NOT NULL DEFAULT '[]',
    quota_bytes             INTEGER NOT NULL DEFAULT 0,
    used_upload_bytes       INTEGER NOT NULL DEFAULT 0,
    used_download_bytes     INTEGER NOT NULL DEFAULT 0,
    expire_at               TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'quota_exceeded', 'revoked', 'expired')),
    last_synced_at          TEXT DEFAULT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (panel_id) REFERENCES donated_panels(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_token ON provisioned_accounts(sub_token);
CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_user ON provisioned_accounts(sentra_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_panel_status ON provisioned_accounts(panel_id, status);
