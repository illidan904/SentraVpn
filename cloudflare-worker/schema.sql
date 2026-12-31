-- ============================================================================
-- Sentra Platform — Cloudflare D1 (SQLite) Complete Schema (Zero-VPS Serverless)
-- Compatible with `wrangler d1 execute sentra-db --remote --file=./schema.sql`
-- (No PRAGMA or TRIGGER statements)
-- ============================================================================

-- 1. USERS
CREATE TABLE IF NOT EXISTS users (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_uuid               TEXT NOT NULL UNIQUE,
    telegram_id             INTEGER UNIQUE,
    username                TEXT UNIQUE,
    email                   TEXT,
    password_hash           TEXT,
    first_name              TEXT NOT NULL,
    last_name               TEXT,
    role                    TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin', 'reseller')),
    status                  TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'suspended', 'banned')),
    auth_code               TEXT,
    auth_code_expires_at    TEXT,
    link_code               TEXT,
    link_code_expires_at    TEXT,
    outbound_reward_banned  INTEGER NOT NULL DEFAULT 0,
    referral_code           TEXT,
    referred_by             INTEGER,
    referral_count          INTEGER NOT NULL DEFAULT 0,
    referral_bonus_days     INTEGER NOT NULL DEFAULT 0,
    referral_rewarded_at    DATETIME,
    panel_id                INTEGER DEFAULT NULL,
    core_username           TEXT DEFAULT NULL,
    core_sub_url            TEXT DEFAULT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_uuid ON users(user_uuid);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(LOWER(username));
CREATE INDEX IF NOT EXISTS idx_users_email ON users(LOWER(email));
CREATE INDEX IF NOT EXISTS idx_users_telegram_id ON users(telegram_id);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_auth_code ON users(auth_code);
CREATE INDEX IF NOT EXISTS idx_users_link_code ON users(link_code);
CREATE INDEX IF NOT EXISTS idx_users_panel_id ON users(panel_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_referral_code ON users(referral_code) WHERE referral_code IS NOT NULL;

-- 2. SUBSCRIPTIONS
CREATE TABLE IF NOT EXISTS subscriptions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL,
    tier                    TEXT NOT NULL DEFAULT 'Sentra Lite'
                            CHECK(tier IN ('Sentra Lite', 'Sentra Gaming', 'Sentra Static IP', 'Sentra Pro', 'Sentra Flow+', 'Sentra Unified', 'اشتراک جامع سنترا')),
    plan_tier               TEXT NOT NULL DEFAULT 'free'
                            CHECK(plan_tier IN ('free', 'pro', 'flow_plus', 'sentra_unified')),
    plan_type               TEXT NOT NULL DEFAULT 'free'
                            CHECK(plan_type IN ('free', 'gaming_dns', 'pro', 'flow_plus', 'sentra_unified')),
    gaming_trial_started_at INTEGER DEFAULT NULL,
    gaming_dns_expires_at   INTEGER DEFAULT NULL,
    connect_code            TEXT UNIQUE,
    token                   TEXT NOT NULL UNIQUE,
    status                  TEXT NOT NULL DEFAULT 'active'
                            CHECK(status IN ('active', 'expired', 'depleted', 'disabled')),
    upload_bytes            INTEGER NOT NULL DEFAULT 0,
    download_bytes          INTEGER NOT NULL DEFAULT 0,
    used_bytes              INTEGER NOT NULL DEFAULT 0,
    quota_bytes             INTEGER NOT NULL DEFAULT 0,
    used_static_bytes       INTEGER NOT NULL DEFAULT 0,
    quota_static_bytes      INTEGER NOT NULL DEFAULT 53687091200,
    used_gaming_bytes       INTEGER NOT NULL DEFAULT 0,
    quota_gaming_bytes      INTEGER NOT NULL DEFAULT 21474836480,
    traffic_limit_bytes     INTEGER NOT NULL DEFAULT 53687091200,
    speed_limit_bps         INTEGER NOT NULL DEFAULT 0,
    max_concurrent_devices  INTEGER NOT NULL DEFAULT 3,
    web_browsing_used_mb    INTEGER NOT NULL DEFAULT 0,
    download_used_mb        INTEGER NOT NULL DEFAULT 0,
    static_ip_used_mb       INTEGER NOT NULL DEFAULT 0,
    web_used_bytes          INTEGER NOT NULL DEFAULT 0,
    download_used_bytes     INTEGER NOT NULL DEFAULT 0,
    special_quota_bytes     INTEGER NOT NULL DEFAULT 0,
    special_used_bytes      INTEGER NOT NULL DEFAULT 0,
    has_used_special_trial  INTEGER NOT NULL DEFAULT 0,
    account_rev             INTEGER NOT NULL DEFAULT 1,
    expiry_warned_at        TEXT,
    quota_warned_at         TEXT,
    quota_exceeded_warned_at TEXT,
    last_devices_reset_at   TEXT DEFAULT NULL,
    last_quota_reset        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    panel_id                INTEGER DEFAULT NULL,
    core_username           TEXT DEFAULT NULL,
    core_sub_url            TEXT DEFAULT NULL,
    starts_at               TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at              TEXT NOT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_subscriptions_token ON subscriptions(token);
CREATE UNIQUE INDEX IF NOT EXISTS idx_subscriptions_connect_code ON subscriptions(connect_code);
CREATE INDEX IF NOT EXISTS idx_subscriptions_user_id ON subscriptions(user_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_user_status ON subscriptions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_subscriptions_tier ON subscriptions(tier);
CREATE INDEX IF NOT EXISTS idx_subscriptions_plan_tier ON subscriptions(plan_tier);
CREATE INDEX IF NOT EXISTS idx_subscriptions_plan_type ON subscriptions(plan_type);
CREATE INDEX IF NOT EXISTS idx_subscriptions_gaming_dns_exp ON subscriptions(gaming_dns_expires_at);
CREATE INDEX IF NOT EXISTS idx_subscriptions_panel_id ON subscriptions(panel_id);

-- 3. DEVICE_SESSIONS
CREATE TABLE IF NOT EXISTS device_sessions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id         INTEGER NOT NULL,
    subscription_code       TEXT DEFAULT NULL,
    device_identifier       TEXT NOT NULL,
    device_name             TEXT NOT NULL,
    os                      TEXT NOT NULL DEFAULT 'web',
    platform                TEXT DEFAULT NULL,
    user_agent              TEXT DEFAULT NULL,
    client_version          TEXT NOT NULL DEFAULT '1.0.0',
    app_version             TEXT NOT NULL DEFAULT '1.0.0',
    ip_address              TEXT NOT NULL DEFAULT '0.0.0.0',
    use_warp                INTEGER NOT NULL DEFAULT 0,
    is_active               INTEGER NOT NULL DEFAULT 1,
    is_trusted              INTEGER NOT NULL DEFAULT 0,
    session_token           TEXT DEFAULT NULL,
    revoked_at              TEXT DEFAULT NULL,
    last_seen_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE,
    UNIQUE(subscription_id, device_identifier)
);

CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_id ON device_sessions(subscription_id);
CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_active ON device_sessions(subscription_id, is_active);
CREATE INDEX IF NOT EXISTS idx_device_sessions_last_seen ON device_sessions(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_seen ON device_sessions(subscription_id, is_active, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_sessions_token ON device_sessions(session_token);
CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_revoked ON device_sessions(subscription_id, device_identifier, revoked_at);
CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_device_trusted ON device_sessions(subscription_id, device_identifier, is_trusted, is_active, revoked_at);

-- 4. OUTBOUNDS (Core Static Outbounds)
CREATE TABLE IF NOT EXISTS outbounds (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    tag                     TEXT NOT NULL,
    protocol                TEXT NOT NULL
                            CHECK(protocol IN ('socks', 'http', 'vless', 'vmess', 'trojan', 'hysteria2', 'shadowsocks', 'tuic', 'wireguard', 'openvpn')),
    mode_category           TEXT NOT NULL DEFAULT 'all'
                            CHECK(mode_category IN ('web_browsing', 'download', 'gaming', 'static_ip', 'all')),
    server_address          TEXT NOT NULL,
    server_port             INTEGER NOT NULL,
    uuid                    TEXT,
    password                TEXT,
    network_transport       TEXT NOT NULL DEFAULT 'tcp'
                            CHECK(network_transport IN ('tcp', 'ws', 'grpc', 'httpupgrade', 'quic')),
    tls_enabled             INTEGER NOT NULL DEFAULT 0,
    tls_sni                 TEXT,
    reality_public_key      TEXT,
    reality_short_id        TEXT,
    min_tier                TEXT NOT NULL DEFAULT 'Sentra Lite'
                            CHECK(min_tier IN ('Sentra Lite', 'Sentra Gaming', 'Sentra Static IP', 'Sentra Pro', 'Sentra Flow+')),
    country_code            TEXT NOT NULL DEFAULT 'XX',
    is_active               INTEGER NOT NULL DEFAULT 1,
    weight                  INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_outbounds_mode ON outbounds(mode_category);
CREATE INDEX IF NOT EXISTS idx_outbounds_active_mode ON outbounds(is_active, mode_category);
CREATE INDEX IF NOT EXISTS idx_outbounds_min_tier ON outbounds(min_tier);

-- 4.1. DONATED_OUTBOUNDS (Official Admin + Community Ecosystem Outbounds)
CREATE TABLE IF NOT EXISTS donated_outbounds (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    donor_user_id           INTEGER,
    tag                     TEXT NOT NULL,
    protocol                TEXT NOT NULL,
    server_address          TEXT NOT NULL,
    server_port             INTEGER NOT NULL,
    config_json             TEXT NOT NULL,
    compiled_outbound_json  TEXT,
    validation_error        TEXT,
    latency_ms              INTEGER NOT NULL DEFAULT 9999,
    speed_mbps              REAL NOT NULL DEFAULT 0.0,
    assigned_tier           TEXT NOT NULL DEFAULT 'web_browsing'
                            CHECK(assigned_tier IN ('web_browsing', 'download', 'gaming', 'static_ip', 'rejected')),
    health_score            INTEGER NOT NULL DEFAULT 100,
    status                  TEXT NOT NULL DEFAULT 'active'
                            CHECK(status IN ('pending', 'active', 'inactive', 'rejected', 'quarantined')),
    fail_count              INTEGER NOT NULL DEFAULT 0,
    consecutive_failures    INTEGER NOT NULL DEFAULT 0,
    quarantine_until        TEXT DEFAULT NULL,
    score_history_json      TEXT NOT NULL DEFAULT '[]',
    client_fail_reports     INTEGER NOT NULL DEFAULT 0,
    reward_granted          INTEGER NOT NULL DEFAULT 0,
    raw_link                TEXT,
    rejection_reason        TEXT,
    declared_or_detected_gb INTEGER NOT NULL DEFAULT 0,
    bytes_served            INTEGER NOT NULL DEFAULT 0,
    first_used_at           TEXT,
    monthly_reward_granted  INTEGER NOT NULL DEFAULT 0,
    fingerprint_sha256      TEXT,
    offline_since           TEXT,
    clawback_executed       INTEGER NOT NULL DEFAULT 0,
    is_official             INTEGER NOT NULL DEFAULT 0,
    label                   TEXT,
    display_name            TEXT,
    country_code            TEXT NOT NULL DEFAULT 'XX',
    country_name            TEXT NOT NULL DEFAULT 'جهانی 🌍',
    allow_web               INTEGER NOT NULL DEFAULT 1,
    allow_download          INTEGER NOT NULL DEFAULT 1,
    allow_gaming            INTEGER NOT NULL DEFAULT 0,
    allow_static_ip         INTEGER NOT NULL DEFAULT 0,
    gemini_ok               INTEGER NOT NULL DEFAULT 0,
    trading_safe            INTEGER NOT NULL DEFAULT 0,
    speed_score             INTEGER NOT NULL DEFAULT 50,
    jitter_ms               INTEGER NOT NULL DEFAULT 0,
    last_online_at          TEXT,
    allocation_mode         TEXT NOT NULL DEFAULT 'auto',
    bypass_conditions       INTEGER NOT NULL DEFAULT 0,
    reliability_score       INTEGER NOT NULL DEFAULT 100,
    uptime_score            REAL NOT NULL DEFAULT 100.0,
    probe_success_count     INTEGER NOT NULL DEFAULT 0,
    probe_total_count       INTEGER NOT NULL DEFAULT 0,
    is_metered              INTEGER NOT NULL DEFAULT 0,
    panel_type              TEXT DEFAULT NULL,
    panel_api_url           TEXT DEFAULT NULL,
    panel_credentials_json  TEXT DEFAULT NULL,
    panel_inbound_id        TEXT DEFAULT NULL,
    last_panel_usage_bytes  INTEGER NOT NULL DEFAULT 0,
    is_harvested            INTEGER NOT NULL DEFAULT 0,
    consecutive_passes      INTEGER NOT NULL DEFAULT 0,
    avg_latency_ms          INTEGER NOT NULL DEFAULT 0,
    quality_score           INTEGER NOT NULL DEFAULT 0,
    last_verified_at        TEXT DEFAULT NULL,
    last_checked_at         TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (donor_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_donated_status ON donated_outbounds(status);
CREATE INDEX IF NOT EXISTS idx_donated_assigned_tier ON donated_outbounds(assigned_tier);
CREATE INDEX IF NOT EXISTS idx_donated_server ON donated_outbounds(server_address, server_port);
CREATE INDEX IF NOT EXISTS idx_donated_is_official ON donated_outbounds(is_official);
CREATE INDEX IF NOT EXISTS idx_donated_country_code ON donated_outbounds(country_code);
CREATE INDEX IF NOT EXISTS idx_donated_speed_score ON donated_outbounds(speed_score);
CREATE INDEX IF NOT EXISTS idx_donated_allow_static ON donated_outbounds(allow_static_ip);
CREATE INDEX IF NOT EXISTS idx_donated_allow_gaming ON donated_outbounds(allow_gaming);
CREATE INDEX IF NOT EXISTS idx_donated_allow_web ON donated_outbounds(allow_web);
CREATE INDEX IF NOT EXISTS idx_donated_allow_dl ON donated_outbounds(allow_download);
CREATE INDEX IF NOT EXISTS idx_donated_status_official_health ON donated_outbounds(status, is_official, health_score);
CREATE INDEX IF NOT EXISTS idx_donated_status_updated_at ON donated_outbounds(status, updated_at);
CREATE INDEX IF NOT EXISTS idx_donated_quarantine_until ON donated_outbounds(status, quarantine_until);
CREATE INDEX IF NOT EXISTS idx_donated_reliability ON donated_outbounds(status, reliability_score);
CREATE INDEX IF NOT EXISTS idx_donated_metered ON donated_outbounds(is_metered, panel_type);
CREATE INDEX IF NOT EXISTS idx_donated_harvested_verified ON donated_outbounds(status, is_harvested, consecutive_passes, last_verified_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_donated_fingerprint ON donated_outbounds(fingerprint_sha256);

-- 4.2. SUBSCRIPTION_SOURCES (Admin & Community-Submitted Subscription URLs)
CREATE TABLE IF NOT EXISTS subscription_sources (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    category                TEXT NOT NULL CHECK(category IN ('web_browsing', 'download', 'gaming', 'static_ip')),
    sub_url                 TEXT NOT NULL,
    tag                     TEXT,
    submitted_by_user_id    INTEGER,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'active', 'rejected')),
    bypass_conditions       INTEGER NOT NULL DEFAULT 0,
    total_nodes             INTEGER NOT NULL DEFAULT 0,
    healthy_nodes           INTEGER NOT NULL DEFAULT 0,
    last_sync_at            TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (submitted_by_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_sub_sources_category ON subscription_sources(category);
CREATE INDEX IF NOT EXISTS idx_sub_sources_status ON subscription_sources(status);
CREATE INDEX IF NOT EXISTS idx_sub_sources_bypass_conditions ON subscription_sources(bypass_conditions);
CREATE INDEX IF NOT EXISTS idx_sub_sources_user_created ON subscription_sources(submitted_by_user_id, created_at);

-- 4.3. DONATIONS (Financial Receipts)
CREATE TABLE IF NOT EXISTS donations (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL,
    amount                  INTEGER NOT NULL,
    receipt_file_id         TEXT NOT NULL,
    file_unique_id          TEXT,
    image_sha256            TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
    subscription_granted    INTEGER NOT NULL DEFAULT 0,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_donations_user_id ON donations(user_id);
CREATE INDEX IF NOT EXISTS idx_donations_status ON donations(status);
CREATE INDEX IF NOT EXISTS idx_donations_status_user ON donations(status, user_id);
CREATE INDEX IF NOT EXISTS idx_donations_file_unique_id ON donations(file_unique_id);
CREATE INDEX IF NOT EXISTS idx_donations_image_sha256 ON donations(image_sha256);

-- 4.4. IP_REGISTRATIONS (Anti-Abuse Rate Limit Table)
CREATE TABLE IF NOT EXISTS ip_registrations (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    ip                      TEXT NOT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ip_registrations_lookup ON ip_registrations(ip, created_at);

-- 4.5. WARP_ACCOUNTS (Optional Cloudflare WARP Credentials)
CREATE TABLE IF NOT EXISTS warp_accounts (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id              TEXT NOT NULL,
    private_key             TEXT NOT NULL,
    public_key              TEXT NOT NULL,
    ipv4_address            TEXT NOT NULL,
    ipv6_address            TEXT NOT NULL,
    reserved                TEXT NOT NULL,
    license_key             TEXT,
    is_active               INTEGER NOT NULL DEFAULT 1,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_warp_accounts_active ON warp_accounts(is_active);

-- 5. TRAFFIC_LOGS
CREATE TABLE IF NOT EXISTS traffic_logs (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id         INTEGER NOT NULL,
    outbound_id             INTEGER,
    bytes_sent              INTEGER NOT NULL DEFAULT 0,
    bytes_received          INTEGER NOT NULL DEFAULT 0,
    recorded_at             TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE,
    FOREIGN KEY (outbound_id) REFERENCES outbounds(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_traffic_logs_sub ON traffic_logs(subscription_id);
CREATE INDEX IF NOT EXISTS idx_traffic_logs_recorded ON traffic_logs(recorded_at);

-- 6. SUPPORT_TICKETS
CREATE TABLE IF NOT EXISTS support_tickets (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_number           TEXT NOT NULL UNIQUE,
    user_id                 INTEGER NOT NULL,
    subscription_id         INTEGER,
    category                TEXT NOT NULL DEFAULT 'connection'
                            CHECK(category IN ('connection', 'billing', 'device_setup', 'performance', 'other')),
    subject                 TEXT NOT NULL,
    description             TEXT NOT NULL,
    priority                TEXT NOT NULL DEFAULT 'medium'
                            CHECK(priority IN ('low', 'medium', 'high', 'urgent')),
    status                  TEXT NOT NULL DEFAULT 'open'
                            CHECK(status IN ('open', 'awaiting_user', 'investigating', 'resolved', 'closed')),
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_tickets_user_id ON support_tickets(user_id);
CREATE INDEX IF NOT EXISTS idx_tickets_status ON support_tickets(status);
CREATE INDEX IF NOT EXISTS idx_tickets_user_status ON support_tickets(user_id, status);

-- 7. APP_RELEASES
CREATE TABLE IF NOT EXISTS app_releases (
    platform                TEXT PRIMARY KEY CHECK(platform IN ('windows', 'android')),
    version                 TEXT NOT NULL,
    telegram_file_id        TEXT NOT NULL,
    file_name               TEXT NOT NULL,
    file_size_mb            REAL NOT NULL DEFAULT 0.0,
    changelog               TEXT NOT NULL DEFAULT '',
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 8. CLIENT_STATES (Cross-Device Personal Configs & Preferences Sync)
CREATE TABLE IF NOT EXISTS client_states (
    user_id                 INTEGER PRIMARY KEY,
    personal_configs_json   TEXT NOT NULL DEFAULT '[]',
    preferences_json        TEXT NOT NULL DEFAULT '{}',
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

-- 9. TELEGRAM_STATES (Stateless Webhook Conversation FSM Persistence)
CREATE TABLE IF NOT EXISTS telegram_states (
    telegram_id             INTEGER PRIMARY KEY,
    state_type              TEXT NOT NULL,
    payload_json            TEXT NOT NULL DEFAULT '{}',
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_telegram_states_telegram_id ON telegram_states(telegram_id);
CREATE INDEX IF NOT EXISTS idx_telegram_states_updated_at ON telegram_states(updated_at);

-- 10. SYSTEM_SETTINGS (Telegram Forum Group & Topic IDs + Dynamic Free Quota Config)
CREATE TABLE IF NOT EXISTS system_settings (
    key                     TEXT PRIMARY KEY,
    value                   TEXT NOT NULL,
    updated_at              DATETIME DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO system_settings (key, value) VALUES ('free_web_quota_gb', '2');
INSERT OR IGNORE INTO system_settings (key, value) VALUES ('free_download_quota_gb', '3');
INSERT OR IGNORE INTO system_settings (key, value) VALUES ('external_sub_policy', 'all');
INSERT OR IGNORE INTO system_settings (key, value) VALUES ('wg_gaming_enabled', '1');

-- 11. APP_RELEASE_FILES (Automated GitHub Release + Telegram file_id Sync)
CREATE TABLE IF NOT EXISTS app_release_files (
    platform                TEXT PRIMARY KEY CHECK(platform IN ('android', 'windows')),
    version                 TEXT NOT NULL,
    github_url              TEXT NOT NULL,
    telegram_file_id        TEXT,
    updated_at              DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 12. SUPPORT_SESSIONS (One-Click Reply + Dedicated Support Forum Topics)
CREATE TABLE IF NOT EXISTS support_sessions (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL,
    topic_thread_id         INTEGER,
    message_count           INTEGER NOT NULL DEFAULT 0,
    last_user_message_id    INTEGER,
    status                  TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'closed')),
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_support_sessions_user_status ON support_sessions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_support_sessions_topic_status ON support_sessions(topic_thread_id, status);

-- 13. BROADCAST_PINS (Pinned Telegram Broadcast Messages for Batch Unpin)
CREATE TABLE IF NOT EXISTS broadcast_pins (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id                 INTEGER NOT NULL,
    message_id              INTEGER NOT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(chat_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_broadcast_pins_created ON broadcast_pins(created_at);

-- 14. BOT_ADMINS (Multi-Level Role-Based Access Control for Sub-Admins)
CREATE TABLE IF NOT EXISTS bot_admins (
    telegram_id             INTEGER PRIMARY KEY,
    name                    TEXT NOT NULL DEFAULT '',
    permissions             TEXT NOT NULL DEFAULT '[]',
    added_by                INTEGER,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- 15. PROMO_CODES (Discount Codes for Subscription Upgrades)
CREATE TABLE IF NOT EXISTS promo_codes (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    code                    TEXT NOT NULL UNIQUE,
    discount_percent        INTEGER NOT NULL CHECK(discount_percent >= 1 AND discount_percent <= 100),
    max_uses                INTEGER NOT NULL CHECK(max_uses >= 1),
    used_count              INTEGER NOT NULL DEFAULT 0,
    expires_at              TEXT NOT NULL,
    created_by              INTEGER,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_promo_codes_code ON promo_codes(code);

-- 16. LICENSE_KEYS (Redeemable Subscription License Keys SENTRA-XXXX-XXXX)
CREATE TABLE IF NOT EXISTS license_keys (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    license_key             TEXT NOT NULL UNIQUE,
    plan_tier               TEXT NOT NULL CHECK(plan_tier IN ('pro', 'flow_plus')),
    duration_days           INTEGER NOT NULL CHECK(duration_days >= 1),
    status                  TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'redeemed', 'revoked')),
    redeemed_by_user_id     INTEGER,
    redeemed_at             TEXT,
    created_by              INTEGER,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (redeemed_by_user_id) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_license_keys_key ON license_keys(license_key);
CREATE INDEX IF NOT EXISTS idx_license_keys_status ON license_keys(status);

-- 17. USAGE_SYNC_RECEIPTS (Idempotent Real-Time Client Traffic Telemetry Receipts)
CREATE TABLE IF NOT EXISTS usage_sync_receipts (
    session_id              TEXT NOT NULL,
    seq                     INTEGER NOT NULL,
    code                    TEXT NOT NULL,
    delta_bytes             INTEGER NOT NULL,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (session_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_usage_sync_receipts_created ON usage_sync_receipts(created_at);

-- 18. PAYMENTS (Telegram Card-to-Card Payment Receipts & Admin Approval)
CREATE TABLE IF NOT EXISTS payments (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id                 INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    plan                    TEXT NOT NULL CHECK(plan IN ('pro', 'flow_plus', 'gaming_dns', 'sentra_unified_1m', 'sentra_unified_3m')),
    amount                  INTEGER NOT NULL,
    receipt_file_id         TEXT NOT NULL,
    file_unique_id          TEXT,
    status                  TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
    reviewed_by             INTEGER,
    reviewed_at             TEXT,
    created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_payments_status_created ON payments(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payments_user_created ON payments(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_payments_file_unique_id ON payments(file_unique_id);

-- 19. PENDING_LOGINS (Telegram 2FA Approval for 8-Digit Code Logins)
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

-- 20. EXTERNAL_USAGE_SYNC_CURSORS (Idempotent Panel Traffic Accounting Cursors)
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

-- 21. GAMING_ISP_TELEMETRY (Crowdsourced Latency Benchmarks per Iranian ISP & Game)
CREATE TABLE IF NOT EXISTS gaming_isp_telemetry (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    isp_name            TEXT NOT NULL,
    game_id             TEXT NOT NULL,
    dns_id              TEXT NOT NULL,
    avg_ping_ms         REAL NOT NULL DEFAULT 0,
    success_count       INTEGER NOT NULL DEFAULT 1,
    updated_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(isp_name, game_id, dns_id)
);

CREATE INDEX IF NOT EXISTS idx_gaming_isp_telemetry_lookup ON gaming_isp_telemetry(isp_name, game_id);

-- 22. WG_GAMING_NODES (Admin-Controlled Dedicated WireGuard Gaming Nodes)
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

CREATE INDEX IF NOT EXISTS idx_wg_gaming_nodes_active ON wg_gaming_nodes(is_active, region);

-- 23. CORE_PANELS (Multi-Panel Core Orchestrator: PasarGuard, Marzban, 3x-ui, Hiddify)
CREATE TABLE IF NOT EXISTS core_panels (
    id                      INTEGER PRIMARY KEY AUTOINCREMENT,
    name                    TEXT NOT NULL,
    panel_type              TEXT NOT NULL CHECK(panel_type IN ('pasarguard', 'marzban', '3xui', 'hiddify')),
    base_url                TEXT NOT NULL,
    username                TEXT,
    secret                  TEXT NOT NULL,
    inbound_id              INTEGER NOT NULL DEFAULT 1,
    is_active               INTEGER NOT NULL DEFAULT 1,
    priority                INTEGER NOT NULL DEFAULT 10,
    last_health_ms          INTEGER DEFAULT NULL,
    created_at              INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_core_panels_active_priority ON core_panels(is_active, priority, id);

-- 24. DONATED_PANELS (Multi-Panel Donation Engine: PasarGuard, 3x-ui, Marzban, Hiddify)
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

-- 25. USAGE_TIERS (Configurable Tiered Quotas & Routing Profiles)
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

-- 26. PROVISIONED_ACCOUNTS (Per-User 3-Device Tiered Accounts on Donated Panels)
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

