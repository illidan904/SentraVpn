-- ============================================================================
-- Migration 008: Phase 3 — Intelligent Circuit Breaker, Moving Average & Client Telemetry
-- ============================================================================
-- Adds moving-average quality history, consecutive failure tracking, temporary
-- quarantine windows (ISO-8601), and real-user client failure counters to
-- `donated_outbounds`.
--
-- Safe to run on existing D1 databases via:
--   npx wrangler d1 migrations apply sentra-db --remote
-- ============================================================================

ALTER TABLE donated_outbounds ADD COLUMN consecutive_failures INTEGER DEFAULT 0;
ALTER TABLE donated_outbounds ADD COLUMN quarantine_until TEXT DEFAULT NULL;
ALTER TABLE donated_outbounds ADD COLUMN score_history_json TEXT DEFAULT '[]';
ALTER TABLE donated_outbounds ADD COLUMN client_fail_reports INTEGER DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_donated_quarantine_until
  ON donated_outbounds(status, quarantine_until);
