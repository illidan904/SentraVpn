-- Migration 014: Gaming ISP Telemetry & Harvested Node Quality Tracking

-- 1. Crowdsourced Gaming DNS Telemetry per Iranian ISP & Game
CREATE TABLE IF NOT EXISTS gaming_isp_telemetry (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    isp_name        TEXT NOT NULL,
    game_id         TEXT NOT NULL,
    dns_id          TEXT NOT NULL,
    avg_ping_ms     REAL NOT NULL DEFAULT 0,
    success_count   INTEGER NOT NULL DEFAULT 1,
    updated_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(isp_name, game_id, dns_id)
);

CREATE INDEX IF NOT EXISTS idx_gaming_isp_telemetry_lookup
    ON gaming_isp_telemetry(isp_name, game_id);

-- 2. Strict Quality Gate tracking columns for harvested nodes on donated_outbounds
ALTER TABLE donated_outbounds ADD COLUMN is_harvested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN consecutive_passes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN avg_latency_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN quality_score INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN last_verified_at TEXT DEFAULT NULL;

CREATE INDEX IF NOT EXISTS idx_donated_harvested_verified
    ON donated_outbounds(status, is_harvested, consecutive_passes, last_verified_at);
