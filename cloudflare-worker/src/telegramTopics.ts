import {
  normalizeUnknownError,
  reportUnifiedError,
} from './errorReporter.ts';
import {
  DEFAULT_FIREFOX_SUB_ENABLED,
  DEFAULT_FREE_DOWNLOAD_QUOTA_GB,
  DEFAULT_FREE_WEB_QUOTA_GB,
  DEFAULT_WG_GAMING_ENABLED,
  getOrLoadSystemSettingsCache,
  updateSystemSettingsKvCache,
} from './kvCache.ts';
import { resolvePlanTier } from './singboxCompiler.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import { saveD1BackupMirrorToTurso } from './tursoClient.ts';
import {
  safeTruncate,
  sanitizeTelegramPayload,
  sanitizeTelegramText,
} from './telegramUtf8.ts';
import {
  executeD1Batch,
  invalidateNodesCache,
} from './workerCache.ts';
import type { Env } from './types.ts';

export type TopicType = 'logs' | 'backups' | 'support';

export const SYSTEM_SETTING_KEYS = {
  LOG_GROUP_ID: 'log_group_id',
  TOPIC_LOGS_ID: 'topic_logs_id',
  TOPIC_BACKUPS_ID: 'topic_backups_id',
  TOPIC_SUPPORT_ID: 'topic_support_id',
  DONATED_GROUP_ID: 'donated_group_id',
  TOPIC_DONATED_ID: 'topic_donated_id',
  FREE_WEB_QUOTA_GB: 'free_web_quota_gb',
  FREE_DOWNLOAD_QUOTA_GB: 'free_download_quota_gb',
  WG_GAMING_ENABLED: 'wg_gaming_enabled',
  FIREFOX_SUB_ENABLED: 'firefox_sub_enabled',
  FIREFOX_RELAY_CREDENTIALS: 'firefox_relay_credentials',
} as const;

export type SystemSettingKey =
  (typeof SYSTEM_SETTING_KEYS)[keyof typeof SYSTEM_SETTING_KEYS];

export interface TopicRoutingConfig {
  logGroupId: string | null;
  topicLogsId: string | null;
  topicBackupsId: string | null;
  topicSupportId: string | null;
  donatedGroupId?: string | null;
  topicDonatedId?: string | null;
  freeWebQuotaGb?: number;
  freeDownloadQuotaGb?: number;
  wgGamingEnabled?: string;
  firefoxSubEnabled?: string;
}

export interface FreeQuotaSettings {
  webQuotaGb: number;
  downloadQuotaGb: number;
  webQuotaBytes: number;
  downloadQuotaBytes: number;
  totalQuotaBytes: number;
}

export interface DatabaseBackupResult {
  ok: boolean;
  filename?: string;
  tablesCount?: number;
  totalRows?: number;
  tursoMirrored?: boolean;
  error?: string;
}

interface TelegramApiResponse {
  ok?: boolean;
  error_code?: number;
  description?: string;
  result?: {
    message_id?: number;
    message_thread_id?: number;
    [key: string]: unknown;
  };
}

export interface TopicSendOptions {
  threadIdOverride?: number | null;
  replyMarkup?: Record<string, unknown>;
  replyToMessageId?: number;
}

/**
 * Core persistent tables included in automated 12-hour D1 backups.
 * High-churn temporary tables (`telegram_states`, `traffic_logs`,
 * `ip_registrations`, `device_sessions`) are intentionally excluded to stay
 * well within Cloudflare Workers 10ms CPU and D1 free-tier read budgets.
 */
export const CORE_BACKUP_TABLES = [
  'users',
  'subscriptions',
  'donated_outbounds',
  'subscription_sources',
  'donations',
  'system_settings',
] as const;

export interface StalePruneResult {
  deletedStates: number;
  deletedOutbounds: number;
  deletedIpRegistrations: number;
  deletedUsageReceipts: number;
}

export function escapeTelegramHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function formatLogTimestamp(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(
    date.getUTCDate()
  )} ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}:${pad(
    date.getUTCSeconds()
  )} UTC`;
}

export function buildBackupFilename(date: Date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `sentra-backup-${date.getUTCFullYear()}-${pad(
    date.getUTCMonth() + 1
  )}-${pad(date.getUTCDate())}-${pad(date.getUTCHours())}-${pad(
    date.getUTCMinutes()
  )}.json`;
}

/**
 * Extracts a numeric Telegram user ID from a support message containing `#UID_<telegram_id>`.
 */
export function extractSupportUid(text?: string | null): number | null {
  if (!text) return null;
  const match = /#UID_(\d{4,20})\b/.exec(text);
  if (!match) return null;
  const parsed = Number(match[1]);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) return null;
  return parsed;
}

function parsePositiveQuotaGb(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 10000) {
    return fallback;
  }
  return parsed;
}

async function fetchTopicRoutingFromD1(db: D1Database): Promise<TopicRoutingConfig> {
  const rows = await db
    .prepare(
      `SELECT key, value FROM system_settings
       WHERE key IN (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      SYSTEM_SETTING_KEYS.LOG_GROUP_ID,
      SYSTEM_SETTING_KEYS.TOPIC_LOGS_ID,
      SYSTEM_SETTING_KEYS.TOPIC_BACKUPS_ID,
      SYSTEM_SETTING_KEYS.TOPIC_SUPPORT_ID,
      SYSTEM_SETTING_KEYS.DONATED_GROUP_ID,
      SYSTEM_SETTING_KEYS.TOPIC_DONATED_ID,
      SYSTEM_SETTING_KEYS.FREE_WEB_QUOTA_GB,
      SYSTEM_SETTING_KEYS.FREE_DOWNLOAD_QUOTA_GB,
      SYSTEM_SETTING_KEYS.WG_GAMING_ENABLED,
      SYSTEM_SETTING_KEYS.FIREFOX_SUB_ENABLED
    )
    .all<{ key: string; value: string }>();

  const map = new Map<string, string>();
  for (const row of rows.results || []) {
    map.set(row.key, String(row.value));
  }

  return {
    logGroupId: map.get(SYSTEM_SETTING_KEYS.LOG_GROUP_ID) ?? null,
    topicLogsId: map.get(SYSTEM_SETTING_KEYS.TOPIC_LOGS_ID) ?? null,
    topicBackupsId: map.get(SYSTEM_SETTING_KEYS.TOPIC_BACKUPS_ID) ?? null,
    topicSupportId: map.get(SYSTEM_SETTING_KEYS.TOPIC_SUPPORT_ID) ?? null,
    donatedGroupId: map.get(SYSTEM_SETTING_KEYS.DONATED_GROUP_ID) ?? null,
    topicDonatedId: map.get(SYSTEM_SETTING_KEYS.TOPIC_DONATED_ID) ?? null,
    freeWebQuotaGb: parsePositiveQuotaGb(
      map.get(SYSTEM_SETTING_KEYS.FREE_WEB_QUOTA_GB),
      DEFAULT_FREE_WEB_QUOTA_GB
    ),
    freeDownloadQuotaGb: parsePositiveQuotaGb(
      map.get(SYSTEM_SETTING_KEYS.FREE_DOWNLOAD_QUOTA_GB),
      DEFAULT_FREE_DOWNLOAD_QUOTA_GB
    ),
    wgGamingEnabled:
      map.get(SYSTEM_SETTING_KEYS.WG_GAMING_ENABLED) === '1'
        ? '1'
        : DEFAULT_WG_GAMING_ENABLED,
    firefoxSubEnabled:
      map.get(SYSTEM_SETTING_KEYS.FIREFOX_SUB_ENABLED) === '0'
        ? '0'
        : DEFAULT_FIREFOX_SUB_ENABLED,
  };
}

export async function getFreeQuotaSettings(
  db: D1Database,
  kv?: KVNamespace
): Promise<FreeQuotaSettings> {
  const cached = await getTopicRoutingConfig(db, kv);
  const webQuotaGb =
    typeof cached.freeWebQuotaGb === 'number' && cached.freeWebQuotaGb > 0
      ? cached.freeWebQuotaGb
      : DEFAULT_FREE_WEB_QUOTA_GB;
  const downloadQuotaGb =
    typeof cached.freeDownloadQuotaGb === 'number' && cached.freeDownloadQuotaGb > 0
      ? cached.freeDownloadQuotaGb
      : DEFAULT_FREE_DOWNLOAD_QUOTA_GB;
  const GIB = 1024 * 1024 * 1024;
  const webQuotaBytes = Math.round(webQuotaGb * GIB);
  const downloadQuotaBytes = Math.round(downloadQuotaGb * GIB);
  return {
    webQuotaGb,
    downloadQuotaGb,
    webQuotaBytes,
    downloadQuotaBytes,
    totalQuotaBytes: webQuotaBytes + downloadQuotaBytes,
  };
}

export async function getSystemSetting(
  db: D1Database,
  key: SystemSettingKey,
  kv?: KVNamespace
): Promise<string | null> {
  const cached = await getTopicRoutingConfig(db, kv);
  if (key === SYSTEM_SETTING_KEYS.LOG_GROUP_ID) return cached.logGroupId;
  if (key === SYSTEM_SETTING_KEYS.TOPIC_LOGS_ID) return cached.topicLogsId;
  if (key === SYSTEM_SETTING_KEYS.TOPIC_BACKUPS_ID) return cached.topicBackupsId;
  if (key === SYSTEM_SETTING_KEYS.TOPIC_SUPPORT_ID) return cached.topicSupportId;
  if (key === SYSTEM_SETTING_KEYS.FREE_WEB_QUOTA_GB) {
    return String(cached.freeWebQuotaGb ?? DEFAULT_FREE_WEB_QUOTA_GB);
  }
  if (key === SYSTEM_SETTING_KEYS.FREE_DOWNLOAD_QUOTA_GB) {
    return String(cached.freeDownloadQuotaGb ?? DEFAULT_FREE_DOWNLOAD_QUOTA_GB);
  }
  if (key === SYSTEM_SETTING_KEYS.WG_GAMING_ENABLED) {
    return cached.wgGamingEnabled === '1' ? '1' : DEFAULT_WG_GAMING_ENABLED;
  }
  if (key === SYSTEM_SETTING_KEYS.FIREFOX_SUB_ENABLED) {
    return cached.firefoxSubEnabled === '0' ? '0' : DEFAULT_FIREFOX_SUB_ENABLED;
  }
  const row = await db
    .prepare('SELECT value FROM system_settings WHERE key = ? LIMIT 1')
    .bind(key)
    .first<{ value: string }>();
  return row ? String(row.value) : null;
}

export async function setSystemSetting(
  db: D1Database,
  key: SystemSettingKey,
  value: string,
  kv?: KVNamespace,
  upstashEnv?: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | null
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO system_settings (key, value, updated_at)
       VALUES (?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT(key) DO UPDATE SET
         value = excluded.value,
         updated_at = CURRENT_TIMESTAMP`
    )
    .bind(key, value)
    .run();

  const freshConfig = await fetchTopicRoutingFromD1(db);
  await updateSystemSettingsKvCache(db, kv, freshConfig);
  if (upstashEnv) {
    await invalidateNodesCache(db, kv, null, upstashEnv).catch(() => undefined);
  }
}

export async function saveTopicRoute(
  db: D1Database,
  topicType: TopicType,
  groupId: number,
  threadId?: number,
  kv?: KVNamespace
): Promise<void> {
  const topicKey =
    topicType === 'logs'
      ? SYSTEM_SETTING_KEYS.TOPIC_LOGS_ID
      : topicType === 'backups'
      ? SYSTEM_SETTING_KEYS.TOPIC_BACKUPS_ID
      : SYSTEM_SETTING_KEYS.TOPIC_SUPPORT_ID;

  const upsertSql = `INSERT INTO system_settings (key, value, updated_at)
     VALUES (?, ?, CURRENT_TIMESTAMP)
     ON CONFLICT(key) DO UPDATE SET
       value = excluded.value,
       updated_at = CURRENT_TIMESTAMP`;

  await executeD1Batch(db, [
    db.prepare(upsertSql).bind(SYSTEM_SETTING_KEYS.LOG_GROUP_ID, String(groupId)),
    db.prepare(upsertSql).bind(topicKey, String(threadId ?? 0)),
  ]);

  // Write-through to L1 RAM + L2 KV (`cache:system_settings_v1`, 1 single KV write)
  const freshConfig = await fetchTopicRoutingFromD1(db);
  await updateSystemSettingsKvCache(db, kv, freshConfig);
}

/**
 * Persists the Telegram group and optional Forum Topic (`message_thread_id`)
 * designated for «اوتباندهای اهدایی» reports.
 */
export async function saveDonatedTopicRoute(
  db: D1Database,
  groupId: number,
  threadId?: number,
  kv?: KVNamespace
): Promise<void> {
  const upsertSql = `INSERT INTO system_settings (key, value, updated_at)
     VALUES (?, ?, CURRENT_TIMESTAMP)
     ON CONFLICT(key) DO UPDATE SET
       value = excluded.value,
       updated_at = CURRENT_TIMESTAMP`;

  await executeD1Batch(db, [
    db.prepare(upsertSql).bind(SYSTEM_SETTING_KEYS.DONATED_GROUP_ID, String(groupId)),
    db.prepare(upsertSql).bind(SYSTEM_SETTING_KEYS.TOPIC_DONATED_ID, String(threadId ?? 0)),
  ]);

  const freshConfig = await fetchTopicRoutingFromD1(db);
  await updateSystemSettingsKvCache(db, kv, freshConfig);
}

/**
 * Sends a formatted HTML report to the configured «اوتباندهای اهدایی» group/topic.
 */
export async function sendToDonatedTopicWithResult(
  env: Env,
  text: string,
  replyMarkup?: Record<string, unknown>
): Promise<{ ok: boolean; chatId?: number; messageId?: number }> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB) return { ok: false };

    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.donatedGroupId) return { ok: false };

    const groupId = Number(config.donatedGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) return { ok: false };

    const rawThread = config.topicDonatedId;
    const threadNum = rawThread !== null && rawThread !== undefined && rawThread !== '' ? Number(rawThread) : 0;
    const threadId = Number.isInteger(threadNum) && threadNum > 0 ? threadNum : null;

    const payload: Record<string, unknown> = {
      chat_id: groupId,
      text: sanitizeTelegramText(text, 4000),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (threadId !== null) {
      payload.message_thread_id = threadId;
    }
    if (replyMarkup) {
      payload.reply_markup = replyMarkup;
    }

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sanitizeTelegramPayload(payload, 'sendMessage')),
      }
    );

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      console.error('[Sentra Donated Topic Send Failed]', {
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: safeTruncate(parsed?.description ?? rawText, 300),
      });
      return { ok: false };
    }

    return {
      ok: true,
      chatId: groupId,
      messageId:
        typeof parsed.result?.message_id === 'number' ? parsed.result.message_id : undefined,
    };
  } catch (err) {
    console.error('[Sentra Donated Topic Send Error]', err);
    return { ok: false };
  }
}

export async function getTopicRoutingConfig(
  db: D1Database,
  kv?: KVNamespace
): Promise<TopicRoutingConfig> {
  const { config } = await getOrLoadSystemSettingsCache(db, kv, () =>
    fetchTopicRoutingFromD1(db)
  );
  return config;
}

function resolveTopicThreadId(
  config: TopicRoutingConfig,
  topicType: TopicType
): { configured: boolean; threadId: number | null } {
  const raw =
    topicType === 'logs'
      ? config.topicLogsId
      : topicType === 'backups'
      ? config.topicBackupsId
      : config.topicSupportId;

  if (raw === null || raw === '') {
    return { configured: false, threadId: null };
  }
  const numeric = Number(raw);
  if (!Number.isInteger(numeric) || numeric < 0) {
    return { configured: false, threadId: null };
  }
  return { configured: true, threadId: numeric > 0 ? numeric : null };
}

/**
 * Sends a formatted HTML message to the configured Telegram Forum Topic
 * (`logs`, `backups`, or `support`), returning `{ ok, messageId }` so callers
 * can optionally pin control messages in newly created topics.
 */
export async function sendToTopicWithResult(
  env: Env,
  topicType: TopicType,
  text: string,
  options?: TopicSendOptions
): Promise<{ ok: boolean; messageId?: number }> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB) return { ok: false };

    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.logGroupId) return { ok: false };

    const groupId = Number(config.logGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) return { ok: false };

    let threadId: number | null = null;
    if (options && options.threadIdOverride !== undefined) {
      threadId =
        typeof options.threadIdOverride === 'number' && options.threadIdOverride > 0
          ? options.threadIdOverride
          : null;
    } else {
      const resolved = resolveTopicThreadId(config, topicType);
      if (!resolved.configured) return { ok: false };
      threadId = resolved.threadId;
    }

    const payload: Record<string, unknown> = {
      chat_id: groupId,
      text: sanitizeTelegramText(text, 4000),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    };
    if (threadId !== null) {
      payload.message_thread_id = threadId;
    }
    if (options?.replyMarkup) {
      payload.reply_markup = options.replyMarkup;
    }
    if (options?.replyToMessageId && options.replyToMessageId > 0) {
      payload.reply_to_message_id = options.replyToMessageId;
      payload.allow_sending_without_reply = true;
    }

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sanitizeTelegramPayload(payload, 'sendMessage')),
      }
    );

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      console.error('[Sentra Topic Send Failed]', {
        topicType,
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: safeTruncate(parsed?.description ?? rawText, 300),
      });
      return { ok: false };
    }

    return {
      ok: true,
      messageId:
        typeof parsed.result?.message_id === 'number' ? parsed.result.message_id : undefined,
    };
  } catch (err) {
    console.error('[Sentra Topic Send Error]', topicType, err);
    return { ok: false };
  }
}

/**
 * Sends a formatted HTML message to the configured Telegram Forum Topic
 * (`logs`, `backups`, or `support`). Always wrapped in try/catch so logging
 * failures can never crash the worker or trigger recursive error loops.
 */
export async function sendToTopic(
  env: Env,
  topicType: TopicType,
  text: string,
  options?: TopicSendOptions
): Promise<boolean> {
  const res = await sendToTopicWithResult(env, topicType, text, options);
  return res.ok;
}

/**
 * Sends a photo or document by Telegram `file_id` to a configured Forum Topic.
 * Falls back gracefully and never throws.
 */
export async function sendMediaToTopic(
  env: Env,
  topicType: TopicType,
  media: { kind: 'photo' | 'document'; fileId: string; caption: string },
  options?: TopicSendOptions
): Promise<boolean> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB) return false;

    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.logGroupId) return false;

    const groupId = Number(config.logGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) return false;

    let threadId: number | null = null;
    if (options && options.threadIdOverride !== undefined) {
      threadId =
        typeof options.threadIdOverride === 'number' && options.threadIdOverride > 0
          ? options.threadIdOverride
          : null;
    } else {
      const resolved = resolveTopicThreadId(config, topicType);
      if (!resolved.configured) return false;
      threadId = resolved.threadId;
    }

    const method = media.kind === 'photo' ? 'sendPhoto' : 'sendDocument';
    const fieldName = media.kind === 'photo' ? 'photo' : 'document';
    const payload: Record<string, unknown> = {
      chat_id: groupId,
      [fieldName]: media.fileId,
      caption: sanitizeTelegramText(media.caption, 1020),
      parse_mode: 'HTML',
    };
    if (threadId !== null) {
      payload.message_thread_id = threadId;
    }
    if (options?.replyMarkup) {
      payload.reply_markup = options.replyMarkup;
    }
    if (options?.replyToMessageId && options.replyToMessageId > 0) {
      payload.reply_to_message_id = options.replyToMessageId;
      payload.allow_sending_without_reply = true;
    }

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/${method}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(sanitizeTelegramPayload(payload, method)),
      }
    );

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      console.error('[Sentra Topic Media Send Failed]', {
        topicType,
        method,
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: safeTruncate(parsed?.description ?? rawText, 300),
      });
      return false;
    }

    return true;
  } catch (err) {
    console.error('[Sentra Topic Media Send Error]', topicType, err);
    return false;
  }
}

/**
 * Creates a dedicated Telegram Forum Topic inside the configured management supergroup.
 * Requires the bot to have `can_manage_topics` permission in the supergroup.
 */
export async function createSupportForumTopic(
  env: Env,
  name: string
): Promise<{ ok: true; threadId: number } | { ok: false; error?: string }> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB) return { ok: false, error: 'Missing bot token or DB' };

    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.logGroupId) return { ok: false, error: 'Management group not configured' };

    const groupId = Number(config.logGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) {
      return { ok: false, error: 'Invalid management group ID' };
    }

    const cleanName = sanitizeTelegramText(name, 128).trim();
    if (!cleanName) return { ok: false, error: 'Empty topic name' };

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/createForumTopic`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          sanitizeTelegramPayload(
            {
              chat_id: groupId,
              name: cleanName,
            },
            'createForumTopic'
          )
        ),
      }
    );

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    const threadId = parsed?.result?.message_thread_id;
    if (!resp.ok || !parsed || parsed.ok !== true || typeof threadId !== 'number' || threadId <= 0) {
      const desc = safeTruncate(parsed?.description ?? rawText, 250);
      console.warn('[Sentra createForumTopic Failed]', {
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: desc,
      });
      return { ok: false, error: desc };
    }

    return { ok: true, threadId };
  } catch (err) {
    console.warn('[Sentra createForumTopic Error]', err);
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/**
 * Permanently deletes a dedicated Telegram Forum Topic via `deleteForumTopic`.
 */
export async function deleteSupportForumTopic(
  env: Env,
  threadId: number
): Promise<boolean> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB || !Number.isSafeInteger(threadId) || threadId <= 0) {
      return false;
    }

    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.logGroupId) return false;

    const groupId = Number(config.logGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) return false;

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/deleteForumTopic`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: groupId,
          message_thread_id: threadId,
        }),
      }
    );

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      console.warn('[Sentra deleteForumTopic Failed]', {
        threadId,
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: safeTruncate(parsed?.description ?? rawText, 250),
      });
      return false;
    }

    return true;
  } catch (err) {
    console.warn('[Sentra deleteForumTopic Error]', threadId, err);
    return false;
  }
}

/**
 * Best-effort pins a control-panel message inside the configured management group.
 */
export async function pinGroupMessage(
  env: Env,
  messageId: number
): Promise<boolean> {
  try {
    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    if (!botToken || !env.DB || !Number.isSafeInteger(messageId) || messageId <= 0) {
      return false;
    }
    const config = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
    if (!config.logGroupId) return false;
    const groupId = Number(config.logGroupId);
    if (!Number.isFinite(groupId) || groupId === 0) return false;

    const resp = await fetch(
      `https://api.telegram.org/bot${botToken}/pinChatMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: groupId,
          message_id: messageId,
          disable_notification: true,
        }),
      }
    );
    return resp.ok;
  } catch {
    return false;
  }
}

/**
 * Error-Only Alert helper: immediately dispatches unexpected errors, D1/Telegram failures,
 * and critical QualityEngine outages to `topic_logs_id` using the Unified AI-Ready format
 * with automatic secret sanitization.
 * Fully wrapped in try/catch and logs only to console.error on failure to prevent infinite loops.
 */
export async function sendErrorAlert(
  env: Env,
  source: string,
  errorDetails: unknown,
  context?: Record<string, unknown>
): Promise<boolean> {
  try {
    const normalized = normalizeUnknownError(errorDetails);
    const parsedSource = /^([^()]+?)\s*\((.+)\)\s*$/.exec(source.trim());
    const moduleOrFile = parsedSource ? parsedSource[1].trim() : source.trim();
    const actionOrRoute = parsedSource ? parsedSource[2].trim() : source.trim();

    return await reportUnifiedError(env, {
      platform: 'worker',
      appVersion: 'worker-v1',
      moduleOrFile,
      actionOrRoute,
      errorName: normalized.errorName,
      errorMessage: normalized.errorMessage,
      stackTrace: normalized.stackTrace,
      context,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    console.error('[Sentra sendErrorAlert Fatal]', source, err);
    return false;
  }
}

/**
 * Dispatches an error alert without blocking user responses when `ExecutionContext.waitUntil`
 * is available, or awaits delivery directly when `ctx` is not provided.
 */
export async function dispatchErrorAlert(
  env: Env,
  ctx: ExecutionContext | undefined,
  source: string,
  errorDetails: unknown
): Promise<void> {
  const promise = sendErrorAlert(env, source, errorDetails).then(() => undefined);
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(promise);
    return;
  }
  await promise;
}

export async function exportCoreD1BackupSnapshot(
  db: D1Database,
  now: Date = new Date()
): Promise<{
  filename: string;
  tablesCount: number;
  totalRows: number;
  jsonString: string;
}> {
  const batchStatements = CORE_BACKUP_TABLES.map((tableName) =>
    db.prepare(`SELECT * FROM "${tableName}"`)
  );
  const batchResults = await executeD1Batch<Record<string, unknown>>(
    db,
    batchStatements
  );

  const tablesData: Record<string, unknown[]> = {};
  let totalRows = 0;

  CORE_BACKUP_TABLES.forEach((tableName, idx) => {
    const rows = batchResults[idx]?.results || [];
    tablesData[tableName] = rows;
    totalRows += rows.length;
  });

  const filename = buildBackupFilename(now);
  const backupPayload = {
    project: 'SentraVPN',
    exported_at: now.toISOString(),
    tables_count: CORE_BACKUP_TABLES.length,
    total_rows: totalRows,
    tables: tablesData,
  };

  return {
    filename,
    tablesCount: CORE_BACKUP_TABLES.length,
    totalRows,
    jsonString: JSON.stringify(backupPayload),
  };
}

/**
 * Exports critical tables from Cloudflare D1 into a compact JSON snapshot, sends it
 * via Telegram `sendDocument` to `topic_backups_id`, and mirrors the snapshot into
 * Turso `d1_backups` (retaining only the latest 14 backups) when Turso is configured.
 * Turso failures never break the primary Telegram backup and vice versa.
 */
export async function sendDatabaseBackup(
  env: Env,
  now: Date = new Date()
): Promise<DatabaseBackupResult> {
  try {
    if (!env.DB) {
      const error = 'اتصال دیتابیس D1 در دسترس نیست.';
      await sendErrorAlert(env, 'Database Backup (D1)', error);
      return { ok: false, error };
    }

    const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
    const hasTurso = Boolean(
      (env.TURSO_DATABASE_URL || '').trim() && (env.TURSO_AUTH_TOKEN || '').trim()
    );

    const config = botToken ? await getTopicRoutingConfig(env.DB, env.SENTRA_KV) : null;
    const groupId = config?.logGroupId ? Number(config.logGroupId) : 0;
    const topicTarget = config
      ? resolveTopicThreadId(config, 'backups')
      : { configured: false, threadId: null };
    const canSendToForumTopic =
      Boolean(botToken) &&
      Boolean(config?.logGroupId) &&
      Number.isFinite(groupId) &&
      groupId !== 0 &&
      topicTarget.configured;

    // If no forum group is configured at all, fall back cleanly to primary Admin DM
    const fallbackAdminId = !config?.logGroupId ? resolvePrimaryAdminTelegramId(env) : null;
    const canSendToAdminDm = Boolean(botToken) && fallbackAdminId !== null;
    const canSendTelegram = canSendToForumTopic || canSendToAdminDm;

    // If Telegram cannot run, still attempt Turso Cloud Mirror if configured
    if (!canSendTelegram) {
      let tursoMirrored = false;
      if (hasTurso) {
        const snapshot = await exportCoreD1BackupSnapshot(env.DB, now);
        tursoMirrored = await saveD1BackupMirrorToTurso(env, snapshot.jsonString);
      }

      if (!botToken) {
        const error = 'توکن ربات تلگرام (TELEGRAM_BOT_TOKEN) تنظیم نشده است.';
        console.error('[Sentra Database Backup Error]', error);
        return { ok: false, tursoMirrored, error };
      }
      if (!config?.logGroupId) {
        return {
          ok: false,
          tursoMirrored,
          error: 'گروه لاگ/بکاپ هنوز متصل نشده است. ابتدا در تاپیک بکاپ دستور /set_backups را ارسال کنید.',
        };
      }
      const error =
        'تاپیک بکاپ هنوز تنظیم نشده است. در گروه تلگرام داخل تاپیک بکاپ دستور /set_backups را بزنید.';
      await sendErrorAlert(env, 'Database Backup (D1)', error);
      return { ok: false, tursoMirrored, error };
    }

    // Single batched D1 export shared between Telegram document upload & Turso Cloud Mirror
    const snapshot = await exportCoreD1BackupSnapshot(env.DB, now);
    const { filename, tablesCount, totalRows, jsonString } = snapshot;

    const caption =
      `💾 <b>بکاپ کامل دیتابیس D1 (SentraVPN)</b>\n\n` +
      `🕒 زمان بکاپ: <code>${escapeTelegramHtml(formatLogTimestamp(now))}</code>\n` +
      `🗂 تعداد جداول حیاتی: <b>${tablesCount}</b>\n` +
      `📊 مجموع ردیف‌ها: <b>${totalRows}</b>\n` +
      `📄 فایل: <code>${escapeTelegramHtml(filename)}</code>`;

    const targetChatId = canSendToForumTopic ? groupId : fallbackAdminId!;
    const form = new FormData();
    form.append('chat_id', String(targetChatId));
    if (canSendToForumTopic && topicTarget.threadId !== null) {
      form.append('message_thread_id', String(topicTarget.threadId));
    }
    form.append('caption', sanitizeTelegramText(caption, 1024));
    form.append('parse_mode', 'HTML');
    form.append(
      'document',
      new Blob([jsonString], { type: 'application/json; charset=utf-8' }),
      filename
    );

    const [tgOutcome, tursoOutcome] = await Promise.allSettled([
      fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
        method: 'POST',
        body: form,
      }),
      hasTurso ? saveD1BackupMirrorToTurso(env, jsonString) : Promise.resolve(false),
    ]);

    const tursoMirrored =
      tursoOutcome.status === 'fulfilled' ? tursoOutcome.value : false;

    if (tgOutcome.status === 'rejected') {
      throw tgOutcome.reason;
    }

    const resp = tgOutcome.value;
    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      const desc = safeTruncate(parsed?.description ?? rawText, 300);
      const error = `ارسال فایل بکاپ به تلگرام ناموفق بود (HTTP ${resp.status}): ${desc}`;
      console.error('[Sentra Backup Upload Failed]', {
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: desc,
      });
      await sendErrorAlert(env, 'Database Backup (sendDocument)', error);
      return { ok: false, tursoMirrored, error };
    }

    return {
      ok: true,
      filename,
      tablesCount,
      totalRows,
      tursoMirrored,
    };
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    console.error('[Sentra Database Backup Error]', err);
    await sendErrorAlert(env, 'Database Backup (D1)', err);
    return {
      ok: false,
      error: `خطا در تهیه یا ارسال بکاپ: ${errMsg}`,
    };
  }
}

/**
 * Automated 12-hour D1 storage protection: prunes expired temporary rows so the
 * database stays comfortably within Cloudflare D1's 500MB free-tier storage cap.
 * - `telegram_states` older than 24 hours
 * - `donated_outbounds` in `rejected` / `inactive` status older than 14 days
 * - `ip_registrations` older than 7 days
 */
export async function pruneStaleRecords(db: D1Database): Promise<StalePruneResult> {
  const statements = [
    db.prepare(
      `DELETE FROM telegram_states
       WHERE updated_at < datetime('now', '-24 hours')`
    ),
    db.prepare(
      `DELETE FROM donated_outbounds
       WHERE status IN ('rejected', 'inactive')
         AND updated_at < datetime('now', '-14 days')`
    ),
    db.prepare(
      `DELETE FROM ip_registrations
       WHERE created_at < datetime('now', '-7 days')`
    ),
    db.prepare(
      `DELETE FROM usage_sync_receipts
       WHERE created_at < datetime('now', '-7 days')`
    ),
  ];

  const [statesRes, outboundsRes, ipRes, usageReceiptsRes] = await executeD1Batch(db, statements);
  const deletedStates = Number(statesRes?.meta?.changes ?? 0);
  const deletedOutbounds = Number(outboundsRes?.meta?.changes ?? 0);
  const deletedIpRegistrations = Number(ipRes?.meta?.changes ?? 0);
  const deletedUsageReceipts = Number(usageReceiptsRes?.meta?.changes ?? 0);

  if (deletedOutbounds > 0) {
    // Only inactive/rejected outbounds are pruned; clear local L1 RAM without consuming a KV write
    await invalidateNodesCache(db);
  }

  return {
    deletedStates,
    deletedOutbounds,
    deletedIpRegistrations,
    deletedUsageReceipts,
  };
}

function resolvePrimaryAdminTelegramId(env: Env): number | null {
  const candidates = [
    ...(env.ADMIN_TELEGRAM_ID ? env.ADMIN_TELEGRAM_ID.split(',') : []),
    ...(env.ADMIN_TELEGRAM_IDS ? env.ADMIN_TELEGRAM_IDS.split(',') : []),
    ...(env.ADMIN_CHAT_ID ? env.ADMIN_CHAT_ID.split(',') : []),
  ]
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isSafeInteger(n) && n > 0);
  return candidates.length > 0 ? candidates[0] : null;
}

export async function sendQuietTelegramDm(
  env: Env,
  chatId: number,
  text: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  const botToken = (env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!botToken || !Number.isSafeInteger(chatId) || chatId <= 0) return false;
  try {
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        sanitizeTelegramPayload(
          {
            chat_id: chatId,
            text,
            parse_mode: 'HTML',
            disable_web_page_preview: true,
            ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
          },
          'sendMessage'
        )
      ),
    });
    if (!resp.ok) return false;
    const parsed = (await resp.json().catch(() => null)) as TelegramApiResponse | null;
    return Boolean(parsed && parsed.ok === true);
  } catch {
    return false;
  }
}

export interface AutomatedWarningsResult {
  expiryWarningsSent: number;
  quotaWarningsSent: number;
}

const GIB_BYTES = 1024 * 1024 * 1024;
const MIB_BYTES = 1024 * 1024;
const PRO_SPECIAL_QUOTA_DEFAULT = 30 * GIB_BYTES;
const FLOW_PLUS_SPECIAL_QUOTA_DEFAULT = 50 * GIB_BYTES;

/**
 * Nightly idempotent subscription notifications:
 * 1. Expiry warning when < 3 days remain on a paid subscription.
 * 2. Quota warning when >= 80% of active quota is consumed.
 * Each warning sends a Telegram DM with a `🔄 تمدید سریع اشتراک` button and
 * records `expiry_warned_at` / `quota_warned_at` to prevent duplicate alerts.
 */
export async function runAutomatedSubscriptionWarnings(
  env: Env,
  now: Date = new Date()
): Promise<AutomatedWarningsResult> {
  if (!env.DB || !(env.TELEGRAM_BOT_TOKEN || '').trim()) {
    return { expiryWarningsSent: 0, quotaWarningsSent: 0 };
  }

  await ensureSchemaColumns(env.DB);

  const nowMs = now.getTime();
  const nowSql = now.toISOString().replace('T', ' ').slice(0, 19);
  const threeDaysMs = 3 * 24 * 60 * 60 * 1000;
  const repeatGuardMs = 20 * 24 * 60 * 60 * 1000;
  const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);

  const rows = await env.DB.prepare(
    `SELECT s.id, s.user_id, s.tier, s.plan_tier, s.status, s.expires_at,
            s.upload_bytes, s.download_bytes, s.traffic_limit_bytes,
            s.web_used_bytes, s.download_used_bytes, s.special_used_bytes, s.special_quota_bytes,
            s.web_browsing_used_mb, s.download_used_mb, s.static_ip_used_mb,
            s.expiry_warned_at, s.quota_warned_at,
            u.telegram_id, u.first_name
     FROM subscriptions s
     JOIN users u ON u.id = s.user_id
     WHERE s.status = 'active'
       AND u.status = 'active'
       AND u.telegram_id IS NOT NULL
     LIMIT 500`
  ).all<{
    id: number;
    user_id: number;
    tier: string;
    plan_tier: string | null;
    status: string;
    expires_at: string;
    upload_bytes: number;
    download_bytes: number;
    traffic_limit_bytes: number;
    web_used_bytes: number;
    download_used_bytes: number;
    special_used_bytes: number;
    special_quota_bytes: number;
    web_browsing_used_mb: number;
    download_used_mb: number;
    static_ip_used_mb: number;
    expiry_warned_at: string | null;
    quota_warned_at: string | null;
    telegram_id: number;
    first_name: string;
  }>();

  let expiryWarningsSent = 0;
  let quotaWarningsSent = 0;
  const renewMarkup = {
    inline_keyboard: [[{ text: '🔄 تمدید سریع اشتراک', callback_data: 'user_quick_renew' }]],
  };

  for (const row of rows.results || []) {
    const planTier = resolvePlanTier({ tier: row.tier, plan_tier: row.plan_tier as any });

    // 1. Expiry warning (< 3 days remaining for paid plans)
    if (planTier !== 'free') {
      const expMs = Date.parse(row.expires_at);
      const lastWarnMs = row.expiry_warned_at ? Date.parse(row.expiry_warned_at) : NaN;
      const recentlyWarned = Number.isFinite(lastWarnMs) && nowMs - lastWarnMs < repeatGuardMs;
      if (Number.isFinite(expMs) && expMs > nowMs && expMs - nowMs <= threeDaysMs && !recentlyWarned) {
        const remainingHours = Math.max(1, Math.ceil((expMs - nowMs) / (60 * 60 * 1000)));
        const remainingLabel =
          remainingHours >= 24
            ? `${Math.ceil(remainingHours / 24)} روز`
            : `${remainingHours} ساعت`;

        await sendQuietTelegramDm(
          env,
          row.telegram_id,
          `⏳ <b>هشدار نزدیک شدن به پایان اشتراک SentraVPN</b>\n\n` +
            `سلام <b>${escapeTelegramHtml(row.first_name || 'کاربر')}</b>،\n` +
            `کمتر از <b>${remainingLabel}</b> تا پایان اشتراک <b>${escapeTelegramHtml(row.tier)}</b> شما باقی مانده است.\n` +
            `برای جلوگیری از قطع شدن دسترسی به سرورهای ویژه، همین حالا اشتراک خود را تمدید کنید:`,
          renewMarkup
        );
        await env.DB.prepare(
          `UPDATE subscriptions SET expiry_warned_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(nowSql, row.id)
          .run();
        expiryWarningsSent += 1;
      }
    }

    // 2. 80% Quota warning
    const lastQuotaWarnMs = row.quota_warned_at ? Date.parse(row.quota_warned_at) : NaN;
    const recentlyQuotaWarned =
      Number.isFinite(lastQuotaWarnMs) && nowMs - lastQuotaWarnMs < repeatGuardMs;
    if (!recentlyQuotaWarned) {
      let highestRatio = 0;
      let warningScope = '';

      if (planTier === 'free') {
        const webUsed = Math.max(
          Number(row.web_used_bytes || 0),
          Math.round(Number(row.web_browsing_used_mb || 0) * MIB_BYTES)
        );
        const dlUsed = Math.max(
          Number(row.download_used_bytes || 0),
          Math.round(Number(row.download_used_mb || 0) * MIB_BYTES)
        );
        const webRatio = freeQuotas.webQuotaBytes > 0 ? webUsed / freeQuotas.webQuotaBytes : 0;
        const dlRatio = freeQuotas.downloadQuotaBytes > 0 ? dlUsed / freeQuotas.downloadQuotaBytes : 0;
        if (webRatio >= dlRatio) {
          highestRatio = webRatio;
          warningScope = 'سهمیه وبگردی';
        } else {
          highestRatio = dlRatio;
          warningScope = 'سهمیه دانلود';
        }
      } else {
        const specialUsed = Math.max(
          Number(row.special_used_bytes || 0),
          Math.round(Number(row.static_ip_used_mb || 0) * MIB_BYTES)
        );
        const specialLimit =
          Number(row.special_quota_bytes || 0) > 0
            ? Number(row.special_quota_bytes)
            : planTier === 'flow_plus'
            ? FLOW_PLUS_SPECIAL_QUOTA_DEFAULT
            : PRO_SPECIAL_QUOTA_DEFAULT;
        const specialRatio = specialLimit > 0 ? specialUsed / specialLimit : 0;
        const totalLimit = Number(row.traffic_limit_bytes || 0);
        const totalUsed = Number(row.upload_bytes || 0) + Number(row.download_bytes || 0);
        const totalRatio = totalLimit > 0 ? totalUsed / totalLimit : 0;
        if (specialRatio >= totalRatio) {
          highestRatio = specialRatio;
          warningScope = 'سهمیه بخش ویژه';
        } else {
          highestRatio = totalRatio;
          warningScope = 'حجم کل اشتراک';
        }
      }

      if (highestRatio >= 0.8) {
        const pct = Math.min(100, Math.round(highestRatio * 100));
        await sendQuietTelegramDm(
          env,
          row.telegram_id,
          `📊 <b>هشدار مصرف ۸۰٪ سهمیه ترافیک</b>\n\n` +
            `سلام <b>${escapeTelegramHtml(row.first_name || 'کاربر')}</b>،\n` +
            `تا این لحظه <b>${pct}٪</b> از <b>${warningScope}</b> شما مصرف شده است.\n` +
            `برای دسترسی بدون محدودیت به سرورهای پرسرعت، می‌توانید اشتراک خود را تمدید یا ارتقا دهید:`,
          renewMarkup
        );
        await env.DB.prepare(
          `UPDATE subscriptions SET quota_warned_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?`
        )
          .bind(nowSql, row.id)
          .run();
        quotaWarningsSent += 1;
      }
    }
  }

  return { expiryWarningsSent, quotaWarningsSent };
}

export interface AutomatedDonorRewardsResult {
  rewardedNodes: number;
  rewardedUsers: number;
}

const DONOR_REWARD_DAYS = 7;

/**
 * Nightly idempotent reward engine for community donated nodes:
 * Grants +7 days of Sentra Pro to donors whose donated node has stayed
 * active & online (`offline_since IS NULL`, `health_score > 80`) for > 48 hours
 * and has not yet been rewarded (`reward_granted = 0`).
 */
export async function runAutomatedDonorRewards(
  env: Env,
  now: Date = new Date()
): Promise<AutomatedDonorRewardsResult> {
  if (!env.DB) {
    return { rewardedNodes: 0, rewardedUsers: 0 };
  }

  await ensureSchemaColumns(env.DB);
  const nowMs = now.getTime();
  const cutoffSql = new Date(nowMs - 48 * 60 * 60 * 1000)
    .toISOString()
    .replace('T', ' ')
    .slice(0, 19);

  const candidates = await env.DB.prepare(
    `SELECT d.id, d.tag, d.donor_user_id, d.health_score, d.created_at,
            u.telegram_id, u.first_name
     FROM donated_outbounds d
     JOIN users u ON u.id = d.donor_user_id
     WHERE d.donor_user_id IS NOT NULL
       AND COALESCE(d.is_official, 0) = 0
       AND d.status = 'active'
       AND COALESCE(d.reward_granted, 0) = 0
       AND d.offline_since IS NULL
       AND d.health_score > 80
       AND COALESCE(u.outbound_reward_banned, 0) = 0
       AND u.status = 'active'
       AND datetime(d.created_at) <= datetime(?)
     LIMIT 100`
  )
    .bind(cutoffSql)
    .all<{
      id: number;
      tag: string;
      donor_user_id: number;
      health_score: number;
      created_at: string;
      telegram_id: number | null;
      first_name: string;
    }>();

  let rewardedNodes = 0;
  const rewardedUserIds = new Set<number>();

  for (const node of candidates.results || []) {
    // Atomic idempotency guard: claim reward_granted = 1 only once
    const claimRes = await env.DB.prepare(
      `UPDATE donated_outbounds
       SET reward_granted = 1, updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND COALESCE(reward_granted, 0) = 0`
    )
      .bind(node.id)
      .run();

    if (Number(claimRes.meta?.changes ?? 0) === 0) {
      continue;
    }

    const sub = await env.DB.prepare(
      `SELECT id, tier, plan_tier, special_quota_bytes, expires_at
       FROM subscriptions
       WHERE user_id = ?
       ORDER BY id DESC
       LIMIT 1`
    )
      .bind(node.donor_user_id)
      .first<{
        id: number;
        tier: string;
        plan_tier: string | null;
        special_quota_bytes: number;
        expires_at: string;
      }>();

    if (sub) {
      const currentPlan = resolvePlanTier({ tier: sub.tier, plan_tier: sub.plan_tier as any });
      const currentExpMs = Date.parse(sub.expires_at);
      const baseMs = Number.isFinite(currentExpMs) ? Math.max(nowMs, currentExpMs) : nowMs;
      const nextExpires = new Date(baseMs + DONOR_REWARD_DAYS * 24 * 60 * 60 * 1000).toISOString();
      const nextTier = currentPlan === 'free' ? 'Sentra Pro' : sub.tier;
      const nextPlanTier = currentPlan === 'free' ? 'pro' : currentPlan;
      const nextSpecialQuota =
        currentPlan === 'free'
          ? Math.max(Number(sub.special_quota_bytes || 0), PRO_SPECIAL_QUOTA_DEFAULT)
          : Number(sub.special_quota_bytes || 0);

      await env.DB.prepare(
        `UPDATE subscriptions
         SET tier = ?,
             plan_tier = ?,
             special_quota_bytes = ?,
             status = 'active',
             expires_at = ?,
             account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
        .bind(nextTier, nextPlanTier, nextSpecialQuota, nextExpires, sub.id)
        .run();
    }

    rewardedNodes += 1;
    rewardedUserIds.add(node.donor_user_id);

    if (node.telegram_id) {
      await sendQuietTelegramDm(
        env,
        node.telegram_id,
        `🎉 <b>پاداش اهدای اوتباند/سابلینک پایدار فعال شد!</b>\n\n` +
          `سلام <b>${escapeTelegramHtml(node.first_name || 'کاربر')}</b>،\n` +
          `اوتباند/سابلینک اهدایی شما (<b>${escapeTelegramHtml(node.tag)}</b>) بیش از ۴۸ ساعت با امتیاز سلامت بالای ۸۰ پایدار بوده است.\n` +
          `🎁 به‌پاس حمایت ارزشمند شما، <b>+${DONOR_REWARD_DAYS} روز اشتراک Sentra Pro</b> به حساب کاربری شما اضافه شد!`
      );
    }
  }

  return {
    rewardedNodes,
    rewardedUsers: rewardedUserIds.size,
  };
}
