-- Migration 017: Multi-Panel Core Management (PasarGuard, Marzban, 3x-ui, Hiddify)
-- Adds `core_panels` table and binds per-user / per-subscription provisioned panel accounts.

CREATE TABLE IF NOT EXISTS core_panels (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    panel_type      TEXT NOT NULL CHECK(panel_type IN ('pasarguard', 'marzban', '3xui', 'hiddify')),
    base_url        TEXT NOT NULL,
    username        TEXT,
    secret          TEXT NOT NULL,
    inbound_id      INTEGER NOT NULL DEFAULT 1,
    is_active       INTEGER NOT NULL DEFAULT 1,
    priority        INTEGER NOT NULL DEFAULT 10,
    last_health_ms  INTEGER DEFAULT NULL,
    created_at      INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_core_panels_active_priority
    ON core_panels(is_active, priority, id);

ALTER TABLE users ADD COLUMN panel_id INTEGER DEFAULT NULL;
ALTER TABLE users ADD COLUMN core_username TEXT DEFAULT NULL;
ALTER TABLE users ADD COLUMN core_sub_url TEXT DEFAULT NULL;

ALTER TABLE subscriptions ADD COLUMN panel_id INTEGER DEFAULT NULL;
ALTER TABLE subscriptions ADD COLUMN core_username TEXT DEFAULT NULL;
ALTER TABLE subscriptions ADD COLUMN core_sub_url TEXT DEFAULT NULL;

CREATE INDEX IF NOT EXISTS idx_users_panel_id ON users(panel_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_panel_id ON subscriptions(panel_id);
