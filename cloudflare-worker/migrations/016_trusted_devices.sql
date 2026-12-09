-- Migration 016: Trusted Web & Client Devices (Once-Per-Device Telegram 2FA)
-- Remembers Telegram-approved devices so subsequent logins from the same browser/device
-- sign in immediately unless explicitly revoked/removed.

ALTER TABLE device_sessions ADD COLUMN is_trusted INTEGER NOT NULL DEFAULT 0;
ALTER TABLE device_sessions ADD COLUMN subscription_code TEXT DEFAULT NULL;
ALTER TABLE device_sessions ADD COLUMN platform TEXT DEFAULT NULL;
ALTER TABLE device_sessions ADD COLUMN user_agent TEXT DEFAULT NULL;

CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_device_trusted
    ON device_sessions(subscription_id, device_identifier, is_trusted, is_active, revoked_at);
