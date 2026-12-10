-- Migration 018: Telegram Referral System (`referral_code` + `referral_rewarded_at` + unique index)
-- Complements existing `referred_by`, `referral_count`, and `referral_bonus_days` columns on `users`.
-- Every user receives a unique URL-safe `referral_code` for `https://t.me/<bot>?start=ref_<code>`,
-- and each brand-new friend activation atomically awards +5 free days to the referrer.

ALTER TABLE users ADD COLUMN referral_code TEXT;
ALTER TABLE users ADD COLUMN referral_rewarded_at DATETIME;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_referral_code
  ON users(referral_code)
  WHERE referral_code IS NOT NULL;
