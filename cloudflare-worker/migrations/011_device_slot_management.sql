-- ============================================================================
-- Migration 011: Persistent Hardware Device ID & Device Slot Management
-- ============================================================================
-- Tracks per-subscription device reset cooldown timestamps (24h for regular
-- users; unlimited for admins) and explicit app_version metadata on
-- device_sessions for legacy duplicate pruning and device visibility.
-- ============================================================================

ALTER TABLE subscriptions ADD COLUMN last_devices_reset_at TEXT DEFAULT NULL;

ALTER TABLE device_sessions ADD COLUMN app_version TEXT NOT NULL DEFAULT '1.0.0';

CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_seen
  ON device_sessions(subscription_id, is_active, last_seen_at DESC);
