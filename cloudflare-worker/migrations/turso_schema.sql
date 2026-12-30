-- ============================================================================
-- SentraVPN Turso (libSQL) Schema — High-Write Pool & Async Telemetry Layer
-- Offloads high-frequency writes (30-min harvester syncs, gaming telemetry,
-- and security audit logs) away from Cloudflare D1's daily write quota.
-- ============================================================================

-- 1. Offloaded 30-minute Node Harvester Pool
CREATE TABLE IF NOT EXISTS harvested_nodes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  tag TEXT NOT NULL,
  label TEXT,
  display_name TEXT,
  protocol TEXT NOT NULL,
  server_address TEXT NOT NULL,
  server_port INTEGER NOT NULL,
  config_json TEXT NOT NULL,
  compiled_outbound_json TEXT,
  raw_link TEXT,
  country_code TEXT NOT NULL DEFAULT 'XX',
  country_name TEXT NOT NULL DEFAULT 'Global 🌐',
  source_id TEXT,
  source_type TEXT NOT NULL DEFAULT 'feed',
  source_channel TEXT,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  avg_latency_ms INTEGER NOT NULL DEFAULT 0,
  jitter_ms INTEGER NOT NULL DEFAULT 0,
  speed_mbps REAL NOT NULL DEFAULT 0,
  speed_score INTEGER NOT NULL DEFAULT 50,
  quality_score INTEGER NOT NULL DEFAULT 80,
  health_score INTEGER NOT NULL DEFAULT 80,
  status TEXT NOT NULL DEFAULT 'active',
  consecutive_passes INTEGER NOT NULL DEFAULT 1,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  allow_web INTEGER NOT NULL DEFAULT 1,
  allow_download INTEGER NOT NULL DEFAULT 1,
  allow_gaming INTEGER NOT NULL DEFAULT 0,
  allow_static_ip INTEGER NOT NULL DEFAULT 0,
  last_verified_at TEXT NOT NULL,
  last_online_at TEXT,
  last_checked_at TEXT NOT NULL,
  offline_since TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_harvested_nodes_status_verified
  ON harvested_nodes(status, last_verified_at DESC);

CREATE INDEX IF NOT EXISTS idx_harvested_nodes_host
  ON harvested_nodes(protocol, server_address, server_port);

-- 2. Harvester Sync Metrics per 30-Minute Run
CREATE TABLE IF NOT EXISTS harvester_run_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  runner TEXT NOT NULL DEFAULT 'node-harvester',
  checked_at TEXT NOT NULL,
  input_count INTEGER NOT NULL DEFAULT 0,
  synced_count INTEGER NOT NULL DEFAULT 0,
  inserted_count INTEGER NOT NULL DEFAULT 0,
  updated_count INTEGER NOT NULL DEFAULT 0,
  pruned_count INTEGER NOT NULL DEFAULT 0,
  missed_marked_count INTEGER NOT NULL DEFAULT 0,
  rejected_count INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_harvester_run_history_checked
  ON harvester_run_history(checked_at DESC);

-- 3. Gaming Telemetry Logs (ISP ASN, game, ping, jitter, packet loss, timestamp)
CREATE TABLE IF NOT EXISTS gaming_telemetry_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  isp_id TEXT,
  isp_name TEXT NOT NULL,
  isp_asn INTEGER,
  game_id TEXT NOT NULL DEFAULT 'all',
  dns_id TEXT,
  ping_ms INTEGER NOT NULL,
  jitter_ms INTEGER NOT NULL DEFAULT 0,
  packet_loss_pct REAL NOT NULL DEFAULT 0,
  country TEXT DEFAULT 'XX',
  recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_gaming_telemetry_isp_game
  ON gaming_telemetry_logs(isp_name, game_id, recorded_at DESC);

-- 4. Security Audit Logs (unauthorized login alerts, failed auth attempts, panel errors)
CREATE TABLE IF NOT EXISTS security_audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'warn',
  actor TEXT,
  ip_address TEXT,
  country TEXT,
  route TEXT,
  details_json TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_security_audit_type_time
  ON security_audit_logs(event_type, created_at DESC);

-- 5. Configurable Public Telegram Channel Sources for Node Harvester
CREATE TABLE IF NOT EXISTS telegram_sources (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 1,
  max_nodes INTEGER NOT NULL DEFAULT 150,
  last_scraped_at TEXT,
  last_status TEXT,
  last_fetched_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_telegram_sources_enabled_priority
  ON telegram_sources(enabled, priority ASC, username ASC);

INSERT OR IGNORE INTO telegram_sources (username, display_name, enabled, priority, max_nodes)
VALUES
  ('meliproxyy', 'MeliProxyy Public Channel', 1, 1, 150),
  ('v2rayng_org', 'V2RayNG Org Public Channel', 1, 1, 150),
  ('PrivateVPNs', 'PrivateVPNs Public Channel', 1, 2, 150),
  ('DirectVPN', 'DirectVPN Public Channel', 1, 2, 150),
  ('v2ray_outlineir', 'V2Ray OutlineIR Public Channel', 1, 2, 150),
  ('ShadowProxy66', 'ShadowProxy66 Public Channel', 1, 2, 150);

-- 6. Multi-Panel Donation Engine (PasarGuard, 3x-ui, Marzban, Hiddify)
CREATE TABLE IF NOT EXISTS donated_panels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  panel_type TEXT NOT NULL CHECK(panel_type IN ('pasarguard', '3x-ui', 'marzban', 'hiddify')),
  base_url TEXT NOT NULL,
  encrypted_credentials TEXT NOT NULL,
  donor_tg_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'auth_failed', 'offline', 'paused')),
  detected_inbounds_json TEXT NOT NULL DEFAULT '[]',
  active_users_count INTEGER NOT NULL DEFAULT 0,
  last_checked_at TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_donated_panels_status
  ON donated_panels(status, active_users_count ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_donated_panels_donor
  ON donated_panels(donor_tg_id, created_at DESC);

CREATE TABLE IF NOT EXISTS usage_tiers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE CHECK(slug IN ('browsing', 'gaming', 'download', 'general')),
  display_name TEXT NOT NULL,
  quota_gb REAL NOT NULL CHECK(quota_gb > 0),
  duration_days INTEGER NOT NULL DEFAULT 30 CHECK(duration_days >= 1),
  max_devices INTEGER NOT NULL DEFAULT 3 CHECK(max_devices >= 1 AND max_devices <= 3),
  routing_profile TEXT NOT NULL CHECK(routing_profile IN ('direct_ir', 'low_jitter_game', 'high_throughput'))
);

INSERT OR IGNORE INTO usage_tiers (slug, display_name, quota_gb, duration_days, max_devices, routing_profile) VALUES
  ('browsing', 'وب‌گردی / Browsing', 15, 30, 3, 'direct_ir'),
  ('gaming', 'گیمینگ / Gaming', 20, 30, 3, 'low_jitter_game'),
  ('download', 'دانلود / Download', 60, 30, 3, 'high_throughput'),
  ('general', 'عمومی / General', 30, 30, 3, 'direct_ir');

CREATE TABLE IF NOT EXISTS provisioned_accounts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  panel_id INTEGER NOT NULL,
  sentra_user_id TEXT NOT NULL,
  tier_slug TEXT NOT NULL CHECK(tier_slug IN ('browsing', 'gaming', 'download', 'general')),
  sub_token TEXT NOT NULL UNIQUE,
  remote_username_or_uuid TEXT NOT NULL,
  remote_sub_url TEXT NOT NULL DEFAULT '',
  max_devices INTEGER NOT NULL DEFAULT 3,
  bound_device_ids_json TEXT NOT NULL DEFAULT '[]',
  quota_bytes INTEGER NOT NULL DEFAULT 0,
  used_upload_bytes INTEGER NOT NULL DEFAULT 0,
  used_download_bytes INTEGER NOT NULL DEFAULT 0,
  expire_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'quota_exceeded', 'revoked', 'expired')),
  last_synced_at TEXT DEFAULT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_token
  ON provisioned_accounts(sub_token);

CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_user
  ON provisioned_accounts(sentra_user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_provisioned_accounts_panel_status
  ON provisioned_accounts(panel_id, status);


