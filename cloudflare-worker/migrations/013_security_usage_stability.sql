-- Migration 013: Telegram 2FA Pending Logins, Per-Device Session Tokens/Revocation,
-- Node Reliability/Uptime & Metered Panel Accounting, and External Subscription Policy

-- 1. Telegram 2FA Pending Logins for 8-digit code login approval
CREATE TABLE IF NOT EXISTS pending_logins (
    id                  TEXT PRIMARY KEY,
    subscription_id     INTEGER NOT NULL,
    user_id             INTEGER NOT NULL,
    subscription_code   TEXT NOT NULL,
    device_id           TEXT NOT NULL,
    device_name         TEXT NOT NULL DEFAULT 'Sentra Device',
    device_os           TEXT NOT NULL DEFAULT 'web',
    app_version         TEXT NOT NULL DEFAULT '1.0.0',
    device_info         TEXT NOT NULL DEFAULT '',
    ip                  TEXT NOT NULL DEFAULT '0.0.0.0',
    country             TEXT NOT NULL DEFAULT 'XX',
    status              TEXT NOT NULL DEFAULT 'pending'
                        CHECK(status IN ('pending', 'approved', 'denied', 'expired')),
    approved_at         TEXT DEFAULT NULL,
    denied_at           TEXT DEFAULT NULL,
    telegram_message_id INTEGER DEFAULT NULL,
    expires_at          TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_pending_logins_status_exp ON pending_logins(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_pending_logins_user ON pending_logins(user_id, created_at DESC);

-- 2. Per-device session token & instant revocation columns on device_sessions
ALTER TABLE device_sessions ADD COLUMN session_token TEXT DEFAULT NULL;
ALTER TABLE device_sessions ADD COLUMN revoked_at TEXT DEFAULT NULL;

CREATE INDEX IF NOT EXISTS idx_device_sessions_token ON device_sessions(session_token);
CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_revoked ON device_sessions(subscription_id, device_identifier, revoked_at);

-- 3. Active probe reliability/uptime & upstream metered panel accounting on donated_outbounds
ALTER TABLE donated_outbounds ADD COLUMN reliability_score INTEGER NOT NULL DEFAULT 100;
ALTER TABLE donated_outbounds ADD COLUMN uptime_score REAL NOT NULL DEFAULT 100.0;
ALTER TABLE donated_outbounds ADD COLUMN probe_success_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN probe_total_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN is_metered INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN panel_type TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN panel_api_url TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN panel_credentials_json TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN panel_inbound_id TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN last_panel_usage_bytes INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_donated_reliability ON donated_outbounds(status, reliability_score);
CREATE INDEX IF NOT EXISTS idx_donated_metered ON donated_outbounds(is_metered, panel_type);

-- 4. Idempotent cursor table for external panel client usage deltas (Hiddify/3x-ui/Marzban)
CREATE TABLE IF NOT EXISTS external_usage_sync_cursors (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    outbound_id         INTEGER NOT NULL,
    client_identifier   TEXT NOT NULL,
    last_upload_bytes   INTEGER NOT NULL DEFAULT 0,
    last_download_bytes INTEGER NOT NULL DEFAULT 0,
    last_total_bytes    INTEGER NOT NULL DEFAULT 0,
    updated_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (outbound_id) REFERENCES donated_outbounds(id) ON DELETE CASCADE,
    UNIQUE(outbound_id, client_identifier)
);

CREATE INDEX IF NOT EXISTS idx_ext_usage_cursors_outbound ON external_usage_sync_cursors(outbound_id);

-- 5. Default external subscription policy ('all' | 'metered_only' | 'pro_only' | 'disabled')
INSERT OR IGNORE INTO system_settings (key, value) VALUES ('external_sub_policy', 'all');
