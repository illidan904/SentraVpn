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
VALUES ('meliproxyy', 'MeliProxyy Public Channel', 1, 1, 150);

