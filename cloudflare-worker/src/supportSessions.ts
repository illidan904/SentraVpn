/**
 * Support Sessions persistence & auto-escalation helpers for Cloudflare D1.
 *
 * Tracks active user support conversations (`support_sessions`) and supports
 * one-time isolate-cached schema self-healing (`ensureSchemaColumns`) so
 * support workflows never crash even before migration 006 is manually applied,
 * while incurring zero DDL overhead on hot VPN config/node routes.
 */

import { truncateTelegramText } from './telegramUtf8.ts';

export const SUPPORT_TOPIC_ESCALATION_THRESHOLD = 3; // Escalate after > 2 messages/exchanges

export interface SupportSessionRow {
  id: number;
  user_id: number;
  topic_thread_id: number | null;
  message_count: number;
  last_user_message_id: number | null;
  status: 'open' | 'closed';
  created_at: string;
  updated_at: string;
}

const ensuredDbs = new WeakSet<D1Database>();

export function resetSupportSessionsSchemaCacheForTests(): void {
  // WeakSet cannot be cleared globally; tests pass a fresh D1 adapter instance per test.
  // Keeping this exported hook for symmetry with other Worker cache reset helpers.
}

function isIgnorableSchemaSyncError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err || '');
  return /duplicate column name|already exists|database is locked/i.test(msg);
}

async function runIdempotentSchemaStatement(db: D1Database, sql: string): Promise<void> {
  try {
    await db.prepare(sql).run();
  } catch (err) {
    if (!isIgnorableSchemaSyncError(err)) {
      throw err;
    }
  }
}

async function getTableColumns(db: D1Database, tableName: string): Promise<Set<string>> {
  const info = await db
    .prepare(`SELECT name FROM pragma_table_info('${tableName}')`)
    .all<{ name: string }>();
  return new Set((info.results || []).map((r) => String(r.name)));
}

async function ensureColumnsExist(
  db: D1Database,
  tableName: string,
  cols: Set<string>,
  defs: ReadonlyArray<readonly [string, string, string?]>
): Promise<void> {
  for (const [name, ddl, afterSql] of defs) {
    if (!cols.has(name)) {
      await runIdempotentSchemaStatement(db, `ALTER TABLE ${tableName} ADD COLUMN ${name} ${ddl}`);
      if (afterSql) {
        await runIdempotentSchemaStatement(db, afterSql);
      }
    }
  }
}

async function ensureTableSchema(
  db: D1Database,
  tableName: string,
  spec: {
    createSql: string;
    columns?: ReadonlyArray<readonly [string, string, string?]>;
    indexes?: ReadonlyArray<readonly [string, string]>;
  }
): Promise<boolean> {
  try {
    const cols = await getTableColumns(db, tableName);
    if (cols.size === 0) {
      await runIdempotentSchemaStatement(db, spec.createSql);
      for (const [, idxSql] of spec.indexes || []) {
        await runIdempotentSchemaStatement(db, idxSql);
      }
    } else if (spec.columns?.length) {
      await ensureColumnsExist(db, tableName, cols, spec.columns);
    }
    return true;
  } catch (err) {
    return !isIgnorableSchemaSyncError(err);
  }
}

/**
 * Ensures the `support_sessions` table, required columns, and indexes exist in D1.
 * Cached per D1Database instance in isolate RAM so it runs at most once per isolate
 * and ONLY when a support session operation is invoked.
 */
export async function ensureSchemaColumns(db: D1Database): Promise<void> {
  if (ensuredDbs.has(db)) return;

  try {
    // 1. `support_sessions`
    let supportTableExists = false;
    try {
      const cols = await getTableColumns(db, 'support_sessions');
      if (cols.size > 0) {
        supportTableExists = true;
        await ensureColumnsExist(db, 'support_sessions', cols, [
          ['topic_thread_id', 'INTEGER'],
          ['message_count', 'INTEGER NOT NULL DEFAULT 0'],
          ['last_user_message_id', 'INTEGER'],
          ['status', "TEXT NOT NULL DEFAULT 'open'"],
        ]);
      }
    } catch (err) {
      if (isIgnorableSchemaSyncError(err)) return;
    }
    if (!supportTableExists) {
      await runIdempotentSchemaStatement(
        db,
        `CREATE TABLE IF NOT EXISTS support_sessions (
          id                      INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id                 INTEGER NOT NULL,
          topic_thread_id         INTEGER,
          message_count           INTEGER NOT NULL DEFAULT 0,
          last_user_message_id    INTEGER,
          status                  TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'closed')),
          created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
          updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )`
      );
    }
    let existingSupportIndexes = new Set<string>();
    try {
      const idxRes = await db
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'support_sessions'`)
        .all<{ name: string }>();
      existingSupportIndexes = new Set((idxRes.results || []).map((r) => String(r.name)));
    } catch (err) {
      if (isIgnorableSchemaSyncError(err)) return;
    }
    for (const [idxName, idxSql] of [
      ['idx_support_sessions_user_status', 'CREATE INDEX IF NOT EXISTS idx_support_sessions_user_status ON support_sessions(user_id, status)'],
      ['idx_support_sessions_topic_status', 'CREATE INDEX IF NOT EXISTS idx_support_sessions_topic_status ON support_sessions(topic_thread_id, status)'],
    ] as const) {
      if (!existingSupportIndexes.has(idxName)) {
        await runIdempotentSchemaStatement(db, idxSql);
      }
    }

    // 2. `app_release_files`
    if (
      !(await ensureTableSchema(db, 'app_release_files', {
        createSql: `CREATE TABLE IF NOT EXISTS app_release_files (
          platform                TEXT PRIMARY KEY CHECK(platform IN ('android', 'windows')),
          version                 TEXT NOT NULL,
          github_url              TEXT NOT NULL,
          telegram_file_id        TEXT,
          updated_at              DATETIME DEFAULT CURRENT_TIMESTAMP
        )`,
        columns: [
          ['version', "TEXT NOT NULL DEFAULT 'latest'"],
          ['github_url', "TEXT NOT NULL DEFAULT ''"],
          ['telegram_file_id', 'TEXT'],
          ['updated_at', 'DATETIME DEFAULT CURRENT_TIMESTAMP'],
        ],
      }))
    ) {
      return;
    }

    // 3. `subscriptions` (telemetry/warning + migration 015), `device_sessions`, `usage_sync_receipts`
    try {
      const subCols = await getTableColumns(db, 'subscriptions');
      if (subCols.size > 0) {
        await ensureColumnsExist(db, 'subscriptions', subCols, [
          ['account_rev', 'INTEGER NOT NULL DEFAULT 1'],
          ['expiry_warned_at', 'TEXT'],
          ['quota_warned_at', 'TEXT'],
          ['used_bytes', 'INTEGER NOT NULL DEFAULT 0'],
          ['quota_bytes', 'INTEGER NOT NULL DEFAULT 0'],
          ['quota_exceeded_warned_at', 'TEXT'],
          ['last_devices_reset_at', 'TEXT DEFAULT NULL'],
          ['panel_id', 'INTEGER DEFAULT NULL'],
          ['core_username', 'TEXT DEFAULT NULL'],
          ['core_sub_url', 'TEXT DEFAULT NULL'],
          ['used_static_bytes', 'INTEGER NOT NULL DEFAULT 0'],
          ['quota_static_bytes', 'INTEGER NOT NULL DEFAULT 53687091200'],
          ['used_gaming_bytes', 'INTEGER NOT NULL DEFAULT 0'],
          ['quota_gaming_bytes', 'INTEGER NOT NULL DEFAULT 21474836480'],
          ['gaming_trial_started_at', 'INTEGER DEFAULT NULL'],
          ['gaming_dns_expires_at', 'INTEGER DEFAULT NULL'],
          ['plan_type', "TEXT NOT NULL DEFAULT 'free'"],
        ]);
      }
      const devCols = await getTableColumns(db, 'device_sessions');
      if (devCols.size > 0) {
        await ensureColumnsExist(db, 'device_sessions', devCols, [
          ['app_version', "TEXT NOT NULL DEFAULT '1.0.0'"],
          ['session_token', 'TEXT DEFAULT NULL'],
          ['revoked_at', 'TEXT DEFAULT NULL'],
          ['is_trusted', 'INTEGER NOT NULL DEFAULT 0'],
          ['subscription_code', 'TEXT DEFAULT NULL'],
          ['platform', 'TEXT DEFAULT NULL'],
          ['user_agent', 'TEXT DEFAULT NULL'],
        ]);
        let hasTrustedIdx = false;
        try {
          const idxRow = await db
            .prepare(`SELECT name FROM sqlite_master WHERE type = 'index' AND name = 'idx_device_sessions_sub_device_trusted'`)
            .first<{ name: string }>();
          hasTrustedIdx = Boolean(idxRow?.name);
        } catch {
          hasTrustedIdx = false;
        }
        if (!hasTrustedIdx) {
          await runIdempotentSchemaStatement(
            db,
            `CREATE INDEX IF NOT EXISTS idx_device_sessions_sub_device_trusted ON device_sessions(subscription_id, device_identifier, is_trusted, is_active, revoked_at)`
          );
        }
      }
    } catch (err) {
      if (isIgnorableSchemaSyncError(err)) return;
    }

    const tables: ReadonlyArray<readonly [string, Parameters<typeof ensureTableSchema>[2]]> = [
      [
        'usage_sync_receipts',
        {
          createSql: `CREATE TABLE IF NOT EXISTS usage_sync_receipts (
            session_id TEXT NOT NULL,
            seq INTEGER NOT NULL,
            code TEXT NOT NULL,
            delta_bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (session_id, seq)
          )`,
          indexes: [['idx_usage_sync_receipts_created', 'CREATE INDEX IF NOT EXISTS idx_usage_sync_receipts_created ON usage_sync_receipts(created_at)']],
        },
      ],
      [
        'broadcast_pins',
        {
          createSql: `CREATE TABLE IF NOT EXISTS broadcast_pins (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            chat_id                 INTEGER NOT NULL,
            message_id              INTEGER NOT NULL,
            created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(chat_id, message_id)
          )`,
          indexes: [['idx_broadcast_pins_created', 'CREATE INDEX IF NOT EXISTS idx_broadcast_pins_created ON broadcast_pins(created_at)']],
        },
      ],
      [
        'core_panels',
        {
          createSql: `CREATE TABLE IF NOT EXISTS core_panels (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            name            TEXT NOT NULL,
            panel_type      TEXT NOT NULL CHECK(panel_type IN ('pasarguard', 'marzban', '3xui', 'hiddify')),
            base_url        TEXT NOT NULL,
            username        TEXT,
            secret          TEXT NOT NULL,
            inbound_id      INTEGER NOT NULL DEFAULT 1,
            is_active       INTEGER NOT NULL DEFAULT 1,
            priority        INTEGER NOT NULL DEFAULT 10,
            last_health_ms  INTEGER DEFAULT NULL,
            created_at      INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
          )`,
          indexes: [['idx_core_panels_active_priority', 'CREATE INDEX IF NOT EXISTS idx_core_panels_active_priority ON core_panels(is_active, priority, id)']],
        },
      ],
      [
        'bot_admins',
        {
          createSql: `CREATE TABLE IF NOT EXISTS bot_admins (
            telegram_id             INTEGER PRIMARY KEY,
            name                    TEXT NOT NULL DEFAULT '',
            permissions             TEXT NOT NULL DEFAULT '[]',
            added_by                INTEGER,
            created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
          )`,
          columns: [
            ['name', "TEXT NOT NULL DEFAULT ''"],
            ['permissions', "TEXT NOT NULL DEFAULT '[]'"],
            ['added_by', 'INTEGER'],
            ['updated_at', 'TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP'],
          ],
        },
      ],
      [
        'promo_codes',
        {
          createSql: `CREATE TABLE IF NOT EXISTS promo_codes (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            code                    TEXT NOT NULL UNIQUE,
            discount_percent        INTEGER NOT NULL CHECK(discount_percent >= 1 AND discount_percent <= 100),
            max_uses                INTEGER NOT NULL CHECK(max_uses >= 1),
            used_count              INTEGER NOT NULL DEFAULT 0,
            expires_at              TEXT NOT NULL,
            created_by              INTEGER,
            created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
          )`,
          columns: [
            ['used_count', 'INTEGER NOT NULL DEFAULT 0'],
            ['created_by', 'INTEGER'],
          ],
          indexes: [['idx_promo_codes_code', 'CREATE INDEX IF NOT EXISTS idx_promo_codes_code ON promo_codes(code)']],
        },
      ],
      [
        'license_keys',
        {
          createSql: `CREATE TABLE IF NOT EXISTS license_keys (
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
          )`,
          columns: [
            ['redeemed_by_user_id', 'INTEGER'],
            ['redeemed_at', 'TEXT'],
            ['created_by', 'INTEGER'],
          ],
          indexes: [
            ['idx_license_keys_key', 'CREATE INDEX IF NOT EXISTS idx_license_keys_key ON license_keys(license_key)'],
            ['idx_license_keys_status', 'CREATE INDEX IF NOT EXISTS idx_license_keys_status ON license_keys(status)'],
          ],
        },
      ],
      [
        'payments',
        {
          createSql: `CREATE TABLE IF NOT EXISTS payments (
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
          )`,
          columns: [
            ['file_unique_id', 'TEXT'],
            ['reviewed_by', 'INTEGER'],
            ['reviewed_at', 'TEXT'],
          ],
          indexes: [
            ['idx_payments_status_created', 'CREATE INDEX IF NOT EXISTS idx_payments_status_created ON payments(status, created_at DESC)'],
            ['idx_payments_user_created', 'CREATE INDEX IF NOT EXISTS idx_payments_user_created ON payments(user_id, created_at DESC)'],
            ['idx_payments_file_unique_id', 'CREATE INDEX IF NOT EXISTS idx_payments_file_unique_id ON payments(file_unique_id)'],
          ],
        },
      ],
      [
        'pending_logins',
        {
          createSql: `CREATE TABLE IF NOT EXISTS pending_logins (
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
            status              TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'approved', 'denied', 'expired')),
            approved_at         TEXT DEFAULT NULL,
            denied_at           TEXT DEFAULT NULL,
            telegram_message_id INTEGER DEFAULT NULL,
            expires_at          TEXT NOT NULL,
            created_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (subscription_id) REFERENCES subscriptions(id) ON DELETE CASCADE,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
          )`,
          indexes: [
            ['idx_pending_logins_status_exp', 'CREATE INDEX IF NOT EXISTS idx_pending_logins_status_exp ON pending_logins(status, expires_at)'],
            ['idx_pending_logins_user', 'CREATE INDEX IF NOT EXISTS idx_pending_logins_user ON pending_logins(user_id, created_at DESC)'],
          ],
        },
      ],
      [
        'external_usage_sync_cursors',
        {
          createSql: `CREATE TABLE IF NOT EXISTS external_usage_sync_cursors (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            outbound_id         INTEGER NOT NULL,
            client_identifier   TEXT NOT NULL,
            last_upload_bytes   INTEGER NOT NULL DEFAULT 0,
            last_download_bytes INTEGER NOT NULL DEFAULT 0,
            last_total_bytes    INTEGER NOT NULL DEFAULT 0,
            updated_at          TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (outbound_id) REFERENCES donated_outbounds(id) ON DELETE CASCADE,
            UNIQUE(outbound_id, client_identifier)
          )`,
          indexes: [['idx_ext_usage_cursors_outbound', 'CREATE INDEX IF NOT EXISTS idx_ext_usage_cursors_outbound ON external_usage_sync_cursors(outbound_id)']],
        },
      ],
      [
        'gaming_isp_telemetry',
        {
          createSql: `CREATE TABLE IF NOT EXISTS gaming_isp_telemetry (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            isp_name        TEXT NOT NULL,
            game_id         TEXT NOT NULL,
            dns_id          TEXT NOT NULL,
            avg_ping_ms     REAL NOT NULL DEFAULT 0,
            success_count   INTEGER NOT NULL DEFAULT 1,
            updated_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(isp_name, game_id, dns_id)
          )`,
          indexes: [['idx_gaming_isp_telemetry_lookup', 'CREATE INDEX IF NOT EXISTS idx_gaming_isp_telemetry_lookup ON gaming_isp_telemetry(isp_name, game_id)']],
        },
      ],
      [
        'wg_gaming_nodes',
        {
          createSql: `CREATE TABLE IF NOT EXISTS wg_gaming_nodes (
            id                      INTEGER PRIMARY KEY AUTOINCREMENT,
            name                    TEXT NOT NULL,
            region                  TEXT NOT NULL DEFAULT 'DE',
            endpoint                TEXT NOT NULL,
            public_key              TEXT NOT NULL,
            private_key_or_template TEXT NOT NULL,
            allowed_ips             TEXT NOT NULL DEFAULT '0.0.0.0/0, ::/0',
            mtu                     INTEGER NOT NULL DEFAULT 1320,
            supported_games         TEXT NOT NULL DEFAULT 'all',
            is_active               INTEGER NOT NULL DEFAULT 1,
            created_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at              TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
          )`,
          indexes: [['idx_wg_gaming_nodes_active', 'CREATE INDEX IF NOT EXISTS idx_wg_gaming_nodes_active ON wg_gaming_nodes(is_active, region)']],
        },
      ],
    ];

    // 3b. `users`, `donated_outbounds`, and `subscription_sources` column extensions
    const colExtensions: ReadonlyArray<readonly [string, ReadonlyArray<readonly [string, string, string?]>]> = [
      [
        'users',
        [
          ['referral_code', 'TEXT', 'CREATE UNIQUE INDEX IF NOT EXISTS idx_users_referral_code ON users(referral_code) WHERE referral_code IS NOT NULL'],
          ['referred_by', 'INTEGER'],
          ['referral_count', 'INTEGER NOT NULL DEFAULT 0'],
          ['referral_bonus_days', 'INTEGER NOT NULL DEFAULT 0'],
          ['referral_rewarded_at', 'DATETIME'],
          ['panel_id', 'INTEGER DEFAULT NULL'],
          ['core_username', 'TEXT DEFAULT NULL'],
          ['core_sub_url', 'TEXT DEFAULT NULL'],
        ],
      ],
      [
        'donated_outbounds',
        [
          ['compiled_outbound_json', 'TEXT'],
          ['validation_error', 'TEXT'],
          ['consecutive_failures', 'INTEGER NOT NULL DEFAULT 0'],
          ['quarantine_until', 'TEXT DEFAULT NULL'],
          ['score_history_json', "TEXT NOT NULL DEFAULT '[]'"],
          ['client_fail_reports', 'INTEGER NOT NULL DEFAULT 0'],
          ['bypass_conditions', 'INTEGER NOT NULL DEFAULT 0'],
          ['display_name', 'TEXT'],
          ['reliability_score', 'INTEGER NOT NULL DEFAULT 100'],
          ['uptime_score', 'REAL NOT NULL DEFAULT 100.0'],
          ['probe_success_count', 'INTEGER NOT NULL DEFAULT 0'],
          ['probe_total_count', 'INTEGER NOT NULL DEFAULT 0'],
          ['is_metered', 'INTEGER NOT NULL DEFAULT 0'],
          ['panel_type', 'TEXT DEFAULT NULL'],
          ['panel_api_url', 'TEXT DEFAULT NULL'],
          ['panel_credentials_json', 'TEXT DEFAULT NULL'],
          ['panel_inbound_id', 'TEXT DEFAULT NULL'],
          ['last_panel_usage_bytes', 'INTEGER NOT NULL DEFAULT 0'],
          ['is_harvested', 'INTEGER NOT NULL DEFAULT 0'],
          ['consecutive_passes', 'INTEGER NOT NULL DEFAULT 0'],
          ['avg_latency_ms', 'INTEGER NOT NULL DEFAULT 0'],
          ['quality_score', 'INTEGER NOT NULL DEFAULT 0'],
          ['last_verified_at', 'TEXT DEFAULT NULL'],
        ],
      ],
      ['subscription_sources', [['bypass_conditions', 'INTEGER NOT NULL DEFAULT 0']]],
    ];

    try {
      for (const [tableName, colDefs] of colExtensions) {
        const cols = await getTableColumns(db, tableName);
        if (cols.size > 0) {
          await ensureColumnsExist(db, tableName, cols, colDefs);
        }
      }
    } catch (err) {
      if (isIgnorableSchemaSyncError(err)) return;
    }

    for (const [tableName, spec] of tables) {
      if (!(await ensureTableSchema(db, tableName, spec))) {
        return;
      }
    }

    ensuredDbs.add(db);
  } catch (err) {
    if (!isIgnorableSchemaSyncError(err)) {
      console.warn('[Sentra ensureSchemaColumns warning]', err);
    }
  }
}

/**
 * Increments `subscriptions.account_rev` after any subscription/account change
 * so clients & Telegram Mini App immediately invalidate their cached ETag.
 */
export async function bumpSubscriptionAccountRev(
  db: D1Database,
  subscriptionId: number
): Promise<number> {
  try {
    await ensureSchemaColumns(db);
    await db
      .prepare(
        `UPDATE subscriptions
         SET account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(subscriptionId)
      .run();
    const row = await db
      .prepare('SELECT account_rev FROM subscriptions WHERE id = ? LIMIT 1')
      .bind(subscriptionId)
      .first<{ account_rev?: number }>();
    return Number(row?.account_rev ?? 1);
  } catch {
    // Non-fatal if running on a minimal mock DB without account_rev
    return 1;
  }
}

export async function getOpenSupportSessionByUser(
  db: D1Database,
  userTelegramId: number
): Promise<SupportSessionRow | null> {
  await ensureSchemaColumns(db);
  const row = await db
    .prepare(
      `SELECT id, user_id, topic_thread_id, message_count, last_user_message_id, status, created_at, updated_at
       FROM support_sessions
       WHERE user_id = ? AND status = 'open'
       ORDER BY id DESC
       LIMIT 1`
    )
    .bind(userTelegramId)
    .first<SupportSessionRow>();
  return row ?? null;
}

export async function getOpenSupportSessionByTopic(
  db: D1Database,
  topicThreadId: number
): Promise<SupportSessionRow | null> {
  if (!Number.isSafeInteger(topicThreadId) || topicThreadId <= 0) return null;
  await ensureSchemaColumns(db);
  const row = await db
    .prepare(
      `SELECT id, user_id, topic_thread_id, message_count, last_user_message_id, status, created_at, updated_at
       FROM support_sessions
       WHERE topic_thread_id = ? AND status = 'open'
       ORDER BY id DESC
       LIMIT 1`
    )
    .bind(topicThreadId)
    .first<SupportSessionRow>();
  return row ?? null;
}

/**
 * Increments the message counter on the user's open support session (or creates a
 * fresh open session starting at `message_count = 1`), optionally recording the
 * user's latest Telegram `message_id` for direct private-chat replies.
 */
export async function recordSupportSessionActivity(
  db: D1Database,
  params: {
    userId: number;
    lastUserMessageId?: number | null;
  }
): Promise<SupportSessionRow> {
  await ensureSchemaColumns(db);
  const existing = await getOpenSupportSessionByUser(db, params.userId);
  const nextMsgId =
    typeof params.lastUserMessageId === 'number' && params.lastUserMessageId > 0
      ? params.lastUserMessageId
      : existing?.last_user_message_id ?? null;

  if (existing) {
    const nextCount = Number(existing.message_count || 0) + 1;
    await db
      .prepare(
        `UPDATE support_sessions
         SET message_count = ?,
             last_user_message_id = ?,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(nextCount, nextMsgId, existing.id)
      .run();

    return {
      ...existing,
      message_count: nextCount,
      last_user_message_id: nextMsgId,
      updated_at: new Date().toISOString(),
    };
  }

  const inserted = await db
    .prepare(
      `INSERT INTO support_sessions (user_id, topic_thread_id, message_count, last_user_message_id, status, created_at, updated_at)
       VALUES (?, NULL, 1, ?, 'open', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
    )
    .bind(params.userId, nextMsgId)
    .run();

  const fresh = await getOpenSupportSessionByUser(db, params.userId);
  if (fresh) return fresh;

  return {
    id: Number(inserted.meta?.last_row_id ?? 0),
    user_id: params.userId,
    topic_thread_id: null,
    message_count: 1,
    last_user_message_id: nextMsgId,
    status: 'open',
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
}

export async function attachTopicToSupportSession(
  db: D1Database,
  sessionId: number,
  topicThreadId: number
): Promise<void> {
  await ensureSchemaColumns(db);
  await db
    .prepare(
      `UPDATE support_sessions
       SET topic_thread_id = ?,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
    .bind(topicThreadId, sessionId)
    .run();
}

export async function closeSupportSession(
  db: D1Database,
  params: { userId: number; topicThreadId?: number | null }
): Promise<void> {
  await ensureSchemaColumns(db);
  if (params.topicThreadId && params.topicThreadId > 0) {
    await db
      .prepare(
        `UPDATE support_sessions
         SET status = 'closed',
             updated_at = CURRENT_TIMESTAMP
         WHERE status = 'open' AND (user_id = ? OR topic_thread_id = ?)`
      )
      .bind(params.userId, params.topicThreadId)
      .run();
    return;
  }

  await db
    .prepare(
      `UPDATE support_sessions
       SET status = 'closed',
           updated_at = CURRENT_TIMESTAMP
       WHERE status = 'open' AND user_id = ?`
    )
    .bind(params.userId)
    .run();
}

/**
 * Builds the Telegram Forum Topic title for an escalated user support chat,
 * safely constrained to Telegram's 128-character limit.
 */
export function buildSupportTopicTitle(params: {
  fullName?: string | null;
  username?: string | null;
  userId: number;
}): string {
  const cleanName = (params.fullName || '').replace(/[\r\n]+/g, ' ').trim();
  const cleanUser = (params.username || '').replace(/^@+/, '').trim();
  const display = cleanName || (cleanUser ? `@${cleanUser}` : 'کاربر');
  const suffix = ` (${params.userId})`;
  const prefix = '🎫 پشتیبانی: ';
  const maxNameLen = Math.max(8, 128 - prefix.length - suffix.length);
  const clipped = truncateTelegramText(display, maxNameLen, 'کاربر');
  return `${prefix}${clipped}${suffix}`;
}

export const REFERRAL_BONUS_DAYS = 5;

const REFERRAL_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/**
 * Generates a short, URL-safe, human-friendly referral code (e.g. `S9K4M2PQ`).
 */
export function generateReferralCode(userId: number): string {
  const bytes = new Uint8Array(6);
  crypto.getRandomValues(bytes);
  const idPart = Math.max(1, Math.floor(userId)).toString(36).toUpperCase().slice(-3);
  let randPart = '';
  for (let i = 0; i < bytes.length; i += 1) {
    randPart += REFERRAL_ALPHABET[bytes[i] % REFERRAL_ALPHABET.length];
  }
  return `S${idPart}${randPart}`.slice(0, 10);
}

/**
 * Ensures the given user row has a persisted unique `referral_code` in D1.
 */
export async function ensureUserReferralCode(
  db: D1Database,
  userId: number,
  existingCode?: string | null
): Promise<string> {
  const cleanExisting = typeof existingCode === 'string' ? existingCode.trim() : '';
  if (/^[A-Za-z0-9_-]{4,32}$/.test(cleanExisting)) {
    return cleanExisting;
  }

  await ensureSchemaColumns(db);

  const row = await db
    .prepare('SELECT referral_code FROM users WHERE id = ? LIMIT 1')
    .bind(userId)
    .first<{ referral_code?: string | null }>();
  if (row?.referral_code && /^[A-Za-z0-9_-]{4,32}$/.test(row.referral_code.trim())) {
    return row.referral_code.trim();
  }

  for (let attempt = 0; attempt < 5; attempt += 1) {
    const candidate = generateReferralCode(userId + attempt * 997);
    try {
      await db
        .prepare(
          `UPDATE users
           SET referral_code = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND (referral_code IS NULL OR referral_code = '')`
        )
        .bind(candidate, userId)
        .run();
      const verified = await db
        .prepare('SELECT referral_code FROM users WHERE id = ? LIMIT 1')
        .bind(userId)
        .first<{ referral_code?: string | null }>();
      if (verified?.referral_code) {
        return verified.referral_code;
      }
    } catch {
      // Retry on rare UNIQUE collision
    }
  }

  return generateReferralCode(userId);
}

export function buildReferralDeepLink(botUsername: string, referralCode: string): string {
  const cleanBot = (botUsername || 'sentraconnect_bot').replace(/^@/, '').trim();
  return `https://t.me/${cleanBot}?start=ref_${encodeURIComponent(referralCode)}`;
}

/**
 * Parses either a unique alphanumeric `ref_<CODE>` or legacy numeric `ref_<TG_ID>` start parameter.
 */
export function parseReferralStartToken(
  rawParam?: string | null
): { kind: 'code'; code: string } | { kind: 'telegram_id'; telegramId: number } | null {
  if (!rawParam || typeof rawParam !== 'string') return null;
  const trimmed = rawParam.trim();
  const match = /^ref[_-]([A-Za-z0-9_-]{4,32})$/i.exec(trimmed);
  if (!match) return null;
  const token = match[1];
  if (/^\d{4,20}$/.test(token)) {
    const id = Number(token);
    if (!Number.isSafeInteger(id) || id <= 0) return null;
    return { kind: 'telegram_id', telegramId: id };
  }
  return { kind: 'code', code: token.toUpperCase() };
}

export function parseReferralStartParam(rawParam?: string | null): number | null {
  const parsed = parseReferralStartToken(rawParam);
  return parsed && parsed.kind === 'telegram_id' ? parsed.telegramId : null;
}

export interface ReferralCreditResult {
  credited: boolean;
  reason?: 'invalid_code' | 'self_referral' | 'referrer_not_found' | 'already_claimed';
  referrerTelegramId?: number;
  referrerUserId?: number;
  referrerFirstName?: string;
  newReferralCount?: number;
  newReferralBonusDays?: number;
  bonusDays?: number;
  newExpiresAt?: string;
}

/**
 * Idempotently credits a referrer with +5 days subscription extension when a brand-new user
 * joins via `ref_<REFERRAL_CODE>` or legacy `ref_<REFERRER_TG_ID>`.
 * Strictly guards self-referrals, invalid codes, banned referrers, and duplicate claims.
 */
export async function creditReferralIfEligible(
  db: D1Database,
  params: {
    newUserId: number;
    newUserTelegramId: number;
    rawStartParam?: string | null;
    nowMs?: number;
  }
): Promise<ReferralCreditResult> {
  const parsedToken = parseReferralStartToken(params.rawStartParam);
  if (!parsedToken) {
    return { credited: false, reason: 'invalid_code' };
  }
  if (parsedToken.kind === 'telegram_id' && parsedToken.telegramId === params.newUserTelegramId) {
    return { credited: false, reason: 'self_referral' };
  }

  await ensureSchemaColumns(db);

  const referrer =
    parsedToken.kind === 'telegram_id'
      ? await db
          .prepare(
            `SELECT id, telegram_id, first_name, referral_code, referral_count, referral_bonus_days
             FROM users
             WHERE telegram_id = ? AND status != 'banned'
             LIMIT 1`
          )
          .bind(parsedToken.telegramId)
          .first<{
            id: number;
            telegram_id: number | null;
            first_name: string;
            referral_code?: string | null;
            referral_count?: number;
            referral_bonus_days?: number;
          }>()
      : await db
          .prepare(
            `SELECT id, telegram_id, first_name, referral_code, referral_count, referral_bonus_days
             FROM users
             WHERE UPPER(referral_code) = UPPER(?) AND status != 'banned'
             LIMIT 1`
          )
          .bind(parsedToken.code)
          .first<{
            id: number;
            telegram_id: number | null;
            first_name: string;
            referral_code?: string | null;
            referral_count?: number;
            referral_bonus_days?: number;
          }>();

  if (!referrer) {
    return { credited: false, reason: 'referrer_not_found' };
  }
  if (
    referrer.id === params.newUserId ||
    (referrer.telegram_id != null && referrer.telegram_id === params.newUserTelegramId)
  ) {
    return { credited: false, reason: 'self_referral' };
  }

  const referrerAttributionId = referrer.telegram_id ?? referrer.id;

  // Atomic guard: only credit if this user has never been attributed or rewarded before
  const bindRes = await db
    .prepare(
      `UPDATE users
       SET referred_by = ?,
           referral_rewarded_at = CURRENT_TIMESTAMP,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND referred_by IS NULL AND referral_rewarded_at IS NULL`
    )
    .bind(referrerAttributionId, params.newUserId)
    .run();

  if (Number(bindRes.meta?.changes ?? 0) === 0) {
    return { credited: false, reason: 'already_claimed' };
  }

  const nextCount = Number(referrer.referral_count ?? 0) + 1;
  const nextBonusDays = Number(referrer.referral_bonus_days ?? 0) + REFERRAL_BONUS_DAYS;

  await db
    .prepare(
      `UPDATE users
       SET referral_count = COALESCE(referral_count, 0) + 1,
           referral_bonus_days = COALESCE(referral_bonus_days, 0) + ?,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
    .bind(REFERRAL_BONUS_DAYS, referrer.id)
    .run();

  const refSub = await db
    .prepare('SELECT id, expires_at FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1')
    .bind(referrer.id)
    .first<{ id: number; expires_at: string }>();

  let newExpiresAt: string | undefined;
  if (refSub) {
    const nowMs = params.nowMs ?? Date.now();
    const currentExpMs = Date.parse(refSub.expires_at);
    const baseMs = Number.isFinite(currentExpMs) ? Math.max(nowMs, currentExpMs) : nowMs;
    newExpiresAt = new Date(baseMs + REFERRAL_BONUS_DAYS * 24 * 60 * 60 * 1000).toISOString();
    await db
      .prepare(
        `UPDATE subscriptions
         SET expires_at = ?,
             status = 'active',
             account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(newExpiresAt, refSub.id)
      .run();
  }

  return {
    credited: true,
    referrerTelegramId: referrer.telegram_id ?? undefined,
    referrerUserId: referrer.id,
    referrerFirstName: referrer.first_name,
    newReferralCount: nextCount,
    newReferralBonusDays: nextBonusDays,
    bonusDays: REFERRAL_BONUS_DAYS,
    newExpiresAt,
  };
}
