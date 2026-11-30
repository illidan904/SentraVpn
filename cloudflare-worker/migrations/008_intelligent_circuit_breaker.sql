-- ============================================================================
-- Migration 008: Intelligent Circuit Breaker, Moving-Average Quality History,
-- and Crowd-Sourced Client Telemetry Quarantine on `donated_outbounds`.
-- ============================================================================

ALTER TABLE donated_outbounds ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN quarantine_until TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN score_history_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE donated_outbounds ADD COLUMN client_fail_reports INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_donated_outbounds_quarantine
  ON donated_outbounds(status, quarantine_until);
