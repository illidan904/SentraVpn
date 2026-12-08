-- Migration 015: Gaming Access Tiers (24h Trial & 80,000 Toman Gaming DNS Plan),
-- WireGuard Gaming Feature Flag (locked by default), and Dedicated WireGuard Gaming Nodes.

-- 1. User/Subscription Gaming Entitlements (Unix epoch seconds)
ALTER TABLE subscriptions ADD COLUMN gaming_trial_started_at INTEGER DEFAULT NULL;
ALTER TABLE subscriptions ADD COLUMN gaming_dns_expires_at INTEGER DEFAULT NULL;
ALTER TABLE subscriptions ADD COLUMN plan_type TEXT NOT NULL DEFAULT 'free'
    CHECK(plan_type IN ('free', 'gaming_dns', 'pro', 'flow_plus'));

CREATE INDEX IF NOT EXISTS idx_subscriptions_plan_type
    ON subscriptions(plan_type);
CREATE INDEX IF NOT EXISTS idx_subscriptions_gaming_dns_exp
    ON subscriptions(gaming_dns_expires_at);

-- Backfill plan_type for existing Pro / Flow+ subscriptions
UPDATE subscriptions
SET plan_type = CASE
    WHEN plan_tier = 'flow_plus' THEN 'flow_plus'
    WHEN plan_tier = 'pro' THEN 'pro'
    ELSE 'free'
END
WHERE plan_type = 'free' AND plan_tier IN ('pro', 'flow_plus');

-- 2. Global System Feature Flag: WireGuard Gaming Mode (0 = strictly locked by default)
CREATE TABLE IF NOT EXISTS system_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO system_settings (key, value)
VALUES ('wg_gaming_enabled', '0');

-- 3. Dedicated Admin-Managed WireGuard Gaming Nodes
CREATE TABLE IF NOT EXISTS wg_gaming_nodes (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    name                    TEXT NOT NULL,
    region                  TEXT NOT NULL DEFAULT 'DE',
    endpoint                TEXT NOT NULL,
    public_key              TEXT NOT NULL,
    private_key_or_template TEXT NOT NULL,
    allowed_ips             TEXT NOT NULL DEFAULT '0.0.0.0/0, ::/0',
    mtu                     INTEGER NOT NULL DEFAULT 1320 CHECK(mtu >= 1280 AND mtu <= 1420),
    supported_games         TEXT NOT NULL DEFAULT 'all',
    is_active               INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_wg_gaming_nodes_active
    ON wg_gaming_nodes(is_active, region);

-- 4. Allow 'gaming_dns' receipts in payments table (safe SQLite CHECK upgrade)
CREATE TABLE IF NOT EXISTS payments_v15 (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan                    TEXT NOT NULL CHECK(plan IN ('pro', 'flow_plus', 'gaming_dns')),
    amount                  INTEGER NOT NULL,
    receipt_file_id         TEXT NOT NULL,
    file_unique_id          TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
    reviewed_by             INTEGER,
    reviewed_at             TEXT,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT INTO payments_v15 (id, user_id, plan, amount, receipt_file_id, file_unique_id, status, reviewed_by, reviewed_at, created_at)
SELECT id, user_id, plan, amount, receipt_file_id, file_unique_id, status, reviewed_by, reviewed_at, created_at
FROM payments;

DROP TABLE payments;
ALTER TABLE payments_v15 RENAME TO payments;

CREATE INDEX IF NOT EXISTS idx_payments_status_created ON payments(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payments_user_created ON payments(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payments_file_unique_id ON payments(file_unique_id);
