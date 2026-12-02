-- Migration 009: Card-to-Card Payments Table for Telegram Bot Payment Verification
-- Stores pending/approved/rejected bank transfer receipts for Pro & Flow+ upgrades.

CREATE TABLE IF NOT EXISTS payments (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan            TEXT NOT NULL CHECK(plan IN ('pro', 'flow_plus')),
  amount          INTEGER NOT NULL,
  receipt_file_id TEXT NOT NULL,
  file_unique_id  TEXT,
  status          TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'rejected')),
  reviewed_by     INTEGER,
  reviewed_at     TEXT,
  created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_payments_status_created
  ON payments(status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payments_user_created
  ON payments(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_payments_file_unique_id
  ON payments(file_unique_id);
