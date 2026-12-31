import type { Env } from './types.ts';

export interface UpstashCredentials {
  url: string;
  token: string;
}

export interface UpstashRateLimitResult {
  allowed: boolean;
  count: number;
  limit: number;
  retryAfterSec: number;
  source: 'upstash' | 'memory';
}

const DEFAULT_TIMEOUT_MS = 1800;
const MAX_FALLBACK_KEYS = 4096;

interface MemoryCounterEntry {
  windowStartMs: number;
  windowMs: number;
  count: number;
}

const memoryRateCounters = new Map<string, MemoryCounterEntry>();
const memoryFreeActiveBuckets = new Map<number, Set<string>>();

export const FREE_ACTIVE_BUCKET_WINDOW_MS = 15 * 60 * 1000;
export const FREE_ACTIVE_BUCKET_TTL_SEC = 1200;
export const FREE_ACTIVE_DEDUP_MAX_MEMBERS = 2000;
export const FREE_ACTIVE_SCARD_CACHE_TTL_MS = 60_000;
const MAX_FALLBACK_FREE_MEMBERS_PER_BUCKET = 10_000;
const MAX_FALLBACK_FREE_BUCKETS = 6;

let upstashFreeDedupSlot = -1;
const upstashFreeDedupMembers = new Set<string>();
let upstashFreeExpireSetSlot = -1;
let upstashFreeScardCache: { slot: number; count: number; fetchedAtMs: number } | null = null;

export function resetUpstashFallbackForTests(): void {
  memoryRateCounters.clear();
  memoryFreeActiveBuckets.clear();
  upstashFreeDedupSlot = -1;
  upstashFreeDedupMembers.clear();
  upstashFreeExpireSetSlot = -1;
  upstashFreeScardCache = null;
}

export function getUpstashCredentials(
  env?: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | null
): UpstashCredentials | null {
  const url = typeof env?.UPSTASH_REDIS_REST_URL === 'string'
    ? env.UPSTASH_REDIS_REST_URL.trim().replace(/\/+$/, '')
    : '';
  const token = typeof env?.UPSTASH_REDIS_REST_TOKEN === 'string'
    ? env.UPSTASH_REDIS_REST_TOKEN.trim()
    : '';

  if (!url || !token) return null;
  if (!/^https:\/\//i.test(url) && !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(url)) {
    return null;
  }
  return { url, token };
}

interface UpstashPipelineItem {
  result?: unknown;
  error?: string;
}

async function executeUpstashPipeline(
  creds: UpstashCredentials,
  commands: Array<Array<string | number>>
): Promise<UpstashPipelineItem[] | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);
    try {
      const resp = await fetch(`${creds.url}/pipeline`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${creds.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(commands),
        signal: controller.signal,
      });
      if (!resp.ok) {
        return null;
      }
      const parsed = (await resp.json()) as unknown;
      if (!Array.isArray(parsed)) {
        return null;
      }
      return parsed as UpstashPipelineItem[];
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}

export async function upstashGet(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string
): Promise<string | null> {
  const creds = getUpstashCredentials(env);
  if (!creds || !key) return null;

  const res = await executeUpstashPipeline(creds, [['GET', key]]);
  if (!res || res.length === 0 || res[0]?.error) return null;
  const val = res[0]?.result;
  if (val === null || val === undefined) return null;
  return typeof val === 'string' ? val : JSON.stringify(val);
}

export async function upstashGetJson<T>(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string
): Promise<T | null> {
  const raw = await upstashGet(env, key);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function upstashSet(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string,
  value: string,
  ttlSeconds: number
): Promise<boolean> {
  const creds = getUpstashCredentials(env);
  if (!creds || !key) return false;

  const safeTtl = Math.max(1, Math.floor(ttlSeconds));
  const res = await executeUpstashPipeline(creds, [['SET', key, value, 'EX', safeTtl]]);
  return Boolean(res && res.length > 0 && !res[0]?.error);
}

export async function upstashSetJson(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string,
  value: unknown,
  ttlSeconds: number
): Promise<boolean> {
  try {
    return await upstashSet(env, key, JSON.stringify(value), ttlSeconds);
  } catch {
    return false;
  }
}

export async function upstashDel(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  ...keys: string[]
): Promise<boolean> {
  const creds = getUpstashCredentials(env);
  const validKeys = keys.map((k) => String(k || '').trim()).filter(Boolean);
  if (!creds || validKeys.length === 0) return false;

  const res = await executeUpstashPipeline(creds, [['DEL', ...validKeys]]);
  return Boolean(res && res.length > 0 && !res[0]?.error);
}

export async function upstashRpush(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string,
  value: string,
  ttlSeconds?: number
): Promise<boolean> {
  const creds = getUpstashCredentials(env);
  if (!creds || !key) return false;
  const cmds: Array<Array<string | number>> = [['RPUSH', key, value]];
  if (typeof ttlSeconds === 'number' && ttlSeconds > 0) {
    cmds.push(['EXPIRE', key, Math.max(1, Math.floor(ttlSeconds))]);
  }
  const res = await executeUpstashPipeline(creds, cmds);
  return Boolean(res && res.length > 0 && !res[0]?.error);
}

export async function upstashLpop(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  key: string
): Promise<string | null> {
  const creds = getUpstashCredentials(env);
  if (!creds || !key) return null;
  const res = await executeUpstashPipeline(creds, [['LPOP', key]]);
  if (!res || res.length === 0 || res[0]?.error) return null;
  const val = res[0]?.result;
  if (val === null || val === undefined) return null;
  return typeof val === 'string' ? val : String(val);
}

function checkMemoryWindowLimit(
  key: string,
  maxRequests: number,
  windowSeconds: number,
  nowMs: number = Date.now()
): UpstashRateLimitResult {
  const windowMs = Math.max(1, Math.floor(windowSeconds)) * 1000;
  const existing = memoryRateCounters.get(key);

  if (existing && nowMs - existing.windowStartMs < existing.windowMs) {
    existing.count += 1;
    const remainingMs = Math.max(1000, existing.windowMs - (nowMs - existing.windowStartMs));
    return {
      allowed: existing.count <= maxRequests,
      count: existing.count,
      limit: maxRequests,
      retryAfterSec: existing.count <= maxRequests ? 0 : Math.ceil(remainingMs / 1000),
      source: 'memory',
    };
  }

  if (memoryRateCounters.size >= MAX_FALLBACK_KEYS) {
    for (const [k, entry] of memoryRateCounters.entries()) {
      if (nowMs - entry.windowStartMs >= entry.windowMs) {
        memoryRateCounters.delete(k);
      }
      if (memoryRateCounters.size < MAX_FALLBACK_KEYS) break;
    }
    if (memoryRateCounters.size >= MAX_FALLBACK_KEYS) {
      const oldest = memoryRateCounters.keys().next().value;
      if (oldest !== undefined) memoryRateCounters.delete(oldest);
    }
  }

  memoryRateCounters.set(key, {
    windowStartMs: nowMs,
    windowMs,
    count: 1,
  });

  return {
    allowed: 1 <= maxRequests,
    count: 1,
    limit: maxRequests,
    retryAfterSec: 0,
    source: 'memory',
  };
}

/**
 * Atomic fixed-window rate limiter using Upstash Redis `INCR` + `EXPIRE`.
 * Silently falls back to isolate RAM counters whenever Upstash credentials
 * are unconfigured or unreachable.
 */
export async function checkUpstashRateLimit(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  params: {
    key: string;
    maxRequests: number;
    windowSeconds: number;
    nowMs?: number;
  }
): Promise<UpstashRateLimitResult> {
  const safeKey = String(params.key || '').trim();
  const limit = Math.max(1, Math.floor(params.maxRequests));
  const windowSeconds = Math.max(1, Math.floor(params.windowSeconds));
  const nowMs = params.nowMs ?? Date.now();

  const creds = getUpstashCredentials(env);
  if (!creds || !safeKey) {
    return checkMemoryWindowLimit(safeKey || 'default', limit, windowSeconds, nowMs);
  }

  const pipelineRes = await executeUpstashPipeline(creds, [
    ['INCR', safeKey],
    ['TTL', safeKey],
  ]);

  if (!pipelineRes || pipelineRes.length < 2 || pipelineRes[0]?.error) {
    return checkMemoryWindowLimit(safeKey, limit, windowSeconds, nowMs);
  }

  const rawCount = Number(pipelineRes[0]?.result);
  if (!Number.isFinite(rawCount) || rawCount < 1) {
    return checkMemoryWindowLimit(safeKey, limit, windowSeconds, nowMs);
  }

  let ttlSec = Number(pipelineRes[1]?.result);
  if (rawCount === 1 || !Number.isFinite(ttlSec) || ttlSec < 0) {
    await executeUpstashPipeline(creds, [['EXPIRE', safeKey, windowSeconds]]);
    ttlSec = windowSeconds;
  }

  const allowed = rawCount <= limit;
  return {
    allowed,
    count: rawCount,
    limit,
    retryAfterSec: allowed ? 0 : Math.max(1, Math.ceil(ttlSec)),
    source: 'upstash',
  };
}

/**
 * Non-mutating rate-limit check so invalid-attempt counters can block before
 * hitting D1 while valid requests do not increment the failure counter.
 */
export async function peekUpstashRateLimit(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null,
  params: {
    key: string;
    maxRequests: number;
    windowSeconds: number;
    nowMs?: number;
  }
): Promise<UpstashRateLimitResult> {
  const safeKey = String(params.key || '').trim();
  const limit = Math.max(1, Math.floor(params.maxRequests));
  const windowSeconds = Math.max(1, Math.floor(params.windowSeconds));
  const nowMs = params.nowMs ?? Date.now();

  const readMemory = (): UpstashRateLimitResult => {
    const existing = safeKey ? memoryRateCounters.get(safeKey) : undefined;
    if (existing && nowMs - existing.windowStartMs < existing.windowMs) {
      const allowed = existing.count < limit;
      const remainingMs = Math.max(1000, existing.windowMs - (nowMs - existing.windowStartMs));
      return {
        allowed,
        count: existing.count,
        limit,
        retryAfterSec: allowed ? 0 : Math.ceil(remainingMs / 1000),
        source: 'memory',
      };
    }
    return {
      allowed: true,
      count: 0,
      limit,
      retryAfterSec: 0,
      source: 'memory',
    };
  };

  const creds = getUpstashCredentials(env);
  if (!creds || !safeKey) {
    return readMemory();
  }

  const pipelineRes = await executeUpstashPipeline(creds, [
    ['GET', safeKey],
    ['TTL', safeKey],
  ]);
  if (!pipelineRes || pipelineRes.length < 2 || pipelineRes[0]?.error) {
    return readMemory();
  }

  const rawCount = Number(pipelineRes[0]?.result ?? 0);
  if (!Number.isFinite(rawCount) || rawCount <= 0) {
    return {
      allowed: true,
      count: 0,
      limit,
      retryAfterSec: 0,
      source: 'upstash',
    };
  }

  const ttlSec = Number(pipelineRes[1]?.result);
  const allowed = rawCount < limit;
  const effectiveTtl = Number.isFinite(ttlSec) && ttlSec > 0 ? ttlSec : windowSeconds;
  return {
    allowed,
    count: rawCount,
    limit,
    retryAfterSec: allowed ? 0 : Math.max(1, Math.ceil(effectiveTtl)),
    source: 'upstash',
  };
}

// ============================================================================
// Ephemeral Edge State & Versioned Subscription Caching (Upstash Redis)
// ============================================================================

export const UPSTASH_WIZARD_TTL_SEC = 15 * 60; // 15 minutes
export const UPSTASH_2FA_CODE_TTL_SEC = 5 * 60; // 5 minutes
export const UPSTASH_SUB_PAYLOAD_TTL_SEC = 5 * 60; // 5 minutes
export const UPSTASH_SUB_CACHE_VERSION_KEY = 'cache:sub:version';

export interface RedisTelegramWizardState {
  state_type: string;
  payload_json: string | null;
  updated_at: string;
}

export interface RedisTelegram2faEntry {
  code: string;
  subscription_id?: number;
  device_id?: string;
  created_at: string;
}

export interface RedisCachedSubPayload {
  body: string;
  contentType: string;
  headers: Record<string, string>;
  cachedAtMs: number;
}

type UpstashEnv = Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | undefined | null;

export function buildTelegramWizardRedisKey(telegramId: number): string {
  return `ephemeral:tg_wizard:${telegramId}`;
}

export function buildTelegram2faRedisKey(scopeKey: string): string {
  const safe = String(scopeKey || '').trim().replace(/[^a-zA-Z0-9:_-]/g, '').slice(0, 96);
  return `ephemeral:tg_2fa:${safe || 'default'}`;
}

export async function setTelegramWizardStateRedis(
  env: UpstashEnv,
  telegramId: number,
  stateType: string,
  payloadJson: string | null = null
): Promise<boolean> {
  return upstashSetJson(
    env,
    buildTelegramWizardRedisKey(telegramId),
    {
      state_type: stateType,
      payload_json: payloadJson,
      updated_at: new Date().toISOString(),
    } satisfies RedisTelegramWizardState,
    UPSTASH_WIZARD_TTL_SEC
  );
}

export async function getTelegramWizardStateRedis(
  env: UpstashEnv,
  telegramId: number
): Promise<RedisTelegramWizardState | null> {
  const state = await upstashGetJson<RedisTelegramWizardState>(
    env,
    buildTelegramWizardRedisKey(telegramId)
  );
  if (!state || typeof state.state_type !== 'string' || !state.state_type) {
    return null;
  }
  return state;
}

export async function clearTelegramWizardStateRedis(
  env: UpstashEnv,
  telegramId: number
): Promise<boolean> {
  return upstashDel(env, buildTelegramWizardRedisKey(telegramId));
}

export async function setTelegram2faCodeRedis(
  env: UpstashEnv,
  scopeKey: string,
  entry: Omit<RedisTelegram2faEntry, 'created_at'>
): Promise<boolean> {
  return upstashSetJson(
    env,
    buildTelegram2faRedisKey(scopeKey),
    {
      ...entry,
      created_at: new Date().toISOString(),
    } satisfies RedisTelegram2faEntry,
    UPSTASH_2FA_CODE_TTL_SEC
  );
}

export async function getTelegram2faCodeRedis(
  env: UpstashEnv,
  scopeKey: string
): Promise<RedisTelegram2faEntry | null> {
  const entry = await upstashGetJson<RedisTelegram2faEntry>(
    env,
    buildTelegram2faRedisKey(scopeKey)
  );
  if (!entry || typeof entry.code !== 'string' || !entry.code) {
    return null;
  }
  return entry;
}

export async function clearTelegram2faCodeRedis(
  env: UpstashEnv,
  scopeKey: string
): Promise<boolean> {
  return upstashDel(env, buildTelegram2faRedisKey(scopeKey));
}

/**
 * Retrieves the current subscription payload cache epoch from Upstash Redis.
 * Bumping this single key invalidates all cached `/sub/:code` payloads in O(1).
 */
export async function getSubCacheEpochRedis(env: UpstashEnv): Promise<string> {
  const val = await upstashGet(env, UPSTASH_SUB_CACHE_VERSION_KEY);
  return val && val.trim() ? val.trim() : 'v1';
}

export async function bumpSubCacheEpochRedis(env: UpstashEnv): Promise<boolean> {
  const creds = getUpstashCredentials(env);
  if (!creds) return false;
  const res = await executeUpstashPipeline(creds, [['INCR', UPSTASH_SUB_CACHE_VERSION_KEY]]);
  return Boolean(res && res.length > 0 && !res[0]?.error);
}

const UPSTASH_META_OUTBOUND_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);

export function isEmptySubPayload(
  payload: Pick<RedisCachedSubPayload, 'body' | 'contentType' | 'headers'>
): boolean {
  const trimmed = String(payload.body || '').trim();
  if (!trimmed || trimmed === '[]' || trimmed === '{}') return true;
  const countHdr =
    payload.headers?.['X-Sentra-Nodes-Count'] ??
    payload.headers?.['x-sentra-nodes-count'] ??
    payload.headers?.['X-V2Box-Nodes-Count'] ??
    payload.headers?.['x-v2box-nodes-count'];
  if (countHdr !== undefined && String(countHdr).trim() === '0') {
    return true;
  }
  const ct = String(payload.contentType || '').toLowerCase();
  if (ct.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) return parsed.length === 0;
      if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        if (Array.isArray(obj.outbounds)) {
          const hasReal = obj.outbounds.some((ob) => {
            if (!ob || typeof ob !== 'object') return false;
            const t = String((ob as Record<string, unknown>).type || '').trim().toLowerCase();
            return Boolean(t) && !UPSTASH_META_OUTBOUND_TYPES.has(t);
          });
          if (!hasReal) return true;
        }
      }
    } catch {
      // ignore non-JSON
    }
  }
  return false;
}

export async function getCachedSubPayloadRedis(
  env: UpstashEnv,
  cacheKeySuffix: string
): Promise<RedisCachedSubPayload | null> {
  if (!getUpstashCredentials(env)) return null;
  const epoch = await getSubCacheEpochRedis(env);
  const fullKey = `cache:sub:${epoch}:${cacheKeySuffix}`;
  const cached = await upstashGetJson<RedisCachedSubPayload>(env, fullKey);
  if (!cached || typeof cached.body !== 'string' || typeof cached.contentType !== 'string') {
    return null;
  }
  if (isEmptySubPayload(cached)) {
    return null;
  }
  return cached;
}

export async function setCachedSubPayloadRedis(
  env: UpstashEnv,
  cacheKeySuffix: string,
  payload: Omit<RedisCachedSubPayload, 'cachedAtMs'>,
  ttlSeconds: number = UPSTASH_SUB_PAYLOAD_TTL_SEC
): Promise<boolean> {
  if (!getUpstashCredentials(env)) return false;
  if (isEmptySubPayload(payload)) {
    return false;
  }
  const epoch = await getSubCacheEpochRedis(env);
  const fullKey = `cache:sub:${epoch}:${cacheKeySuffix}`;
  return upstashSetJson(
    env,
    fullKey,
    {
      ...payload,
      cachedAtMs: Date.now(),
    } satisfies RedisCachedSubPayload,
    ttlSeconds
  );
}

/**
 * Flushes all node, subscription, compiled config, ISP, and intelligence cache keys
 * from Upstash Redis via bounded SCAN + DEL and bumps `cache:sub:version`.
 */
export async function flushNodeAndSubCachesUpstash(
  env: UpstashEnv,
  explicitKeys: string[] = []
): Promise<{ ok: boolean; deletedKeys: number; epochBumped: boolean }> {
  const creds = getUpstashCredentials(env);
  if (!creds) {
    return { ok: false, deletedKeys: 0, epochBumped: false };
  }

  const patterns = ['cache:nodes:*', 'cache:sub:*', 'cache:compiled:*', 'cache:isp:*', 'cache:intel:*'];
  const keysToDelete = new Set<string>(
    [
      'cache:nodes:active',
      'cache:nodes:snapshot',
      'cache:wg_nodes',
      'cache:sub:nodes',
      'cache:compiled:free',
      'cache:compiled:pro',
      'cache:compiled:flow_plus',
      ...explicitKeys,
    ]
      .map((k) => String(k || '').trim())
      .filter(Boolean)
  );

  for (const pattern of patterns) {
    let cursor = '0';
    for (let iter = 0; iter < 10; iter += 1) {
      const scanRes = await executeUpstashPipeline(creds, [['SCAN', cursor, 'MATCH', pattern, 'COUNT', 100]]);
      const item = scanRes?.[0]?.result;
      if (!Array.isArray(item) || item.length < 2) break;
      cursor = String(item[0] ?? '0');
      const batchKeys = Array.isArray(item[1]) ? item[1] : [];
      for (const rawKey of batchKeys) {
        const keyStr = String(rawKey || '').trim();
        if (keyStr && keyStr !== UPSTASH_SUB_CACHE_VERSION_KEY) {
          keysToDelete.add(keyStr);
        }
      }
      if (cursor === '0') break;
    }
  }

  let deletedKeys = 0;
  const allKeys = Array.from(keysToDelete);
  for (let i = 0; i < allKeys.length; i += 50) {
    const chunk = allKeys.slice(i, i + 50);
    const delRes = await executeUpstashPipeline(creds, [['DEL', ...chunk]]);
    const count = Number(delRes?.[0]?.result ?? 0);
    if (Number.isFinite(count) && count > 0) {
      deletedKeys += count;
    }
  }

  const epochBumped = await bumpSubCacheEpochRedis(env);
  return { ok: true, deletedKeys, epochBumped };
}

export interface FreeActiveLoadResult {
  activeLoad: number;
  slot: number;
  source: 'upstash' | 'memory';
}

function recordMemoryFreeActiveLoad(
  member: string,
  slot: number
): FreeActiveLoadResult {
  // Prune stale slots so isolate RAM stays strictly bounded
  for (const existingSlot of Array.from(memoryFreeActiveBuckets.keys())) {
    if (existingSlot < slot - 2 || memoryFreeActiveBuckets.size > MAX_FALLBACK_FREE_BUCKETS) {
      if (existingSlot !== slot) {
        memoryFreeActiveBuckets.delete(existingSlot);
      }
    }
  }
  let bucket = memoryFreeActiveBuckets.get(slot);
  if (!bucket) {
    bucket = new Set<string>();
    memoryFreeActiveBuckets.set(slot, bucket);
  }
  if (member && bucket.size < MAX_FALLBACK_FREE_MEMBERS_PER_BUCKET) {
    bucket.add(member);
  }
  return {
    activeLoad: bucket.size,
    slot,
    source: 'memory',
  };
}

/**
 * Tracks active free-tier clients within a 15-minute sliding bucket using Upstash Redis
 * with ~75%+ command reduction and zero D1 writes:
 * - Per-isolate dedup `Set` (capped at 2,000 members, cleared on bucket rollover) ensures
 *   at most 1 Redis `SADD` per 15-minute bucket per token hash.
 * - Sends `EXPIRE` at most once per bucket per isolate (pipelined with first `SADD`).
 * - Caches `SCARD` active-load count in isolate RAM for 60 seconds so elastic node
 *   scaling stays reactive every minute without querying Redis on every request.
 * Gracefully falls back to a bounded in-isolate `Map<number, Set<string>>` when Redis
 * is unconfigured or unreachable.
 */
export async function recordAndGetFreeActiveLoad(
  env: UpstashEnv,
  clientSeedHash: string,
  nowMs: number = Date.now()
): Promise<FreeActiveLoadResult> {
  const safeNow = Number.isFinite(nowMs) && nowMs > 0 ? nowMs : Date.now();
  const slot = Math.floor(safeNow / FREE_ACTIVE_BUCKET_WINDOW_MS);
  const member =
    String(clientSeedHash || '')
      .trim()
      .replace(/[^a-zA-Z0-9_-]/g, '')
      .slice(0, 32) || 'anon';

  const creds = getUpstashCredentials(env);
  if (!creds) {
    return recordMemoryFreeActiveLoad(member, slot);
  }

  // Clear isolate dedup/SCARD state on 15-minute bucket rollover
  if (upstashFreeDedupSlot !== slot) {
    upstashFreeDedupSlot = slot;
    upstashFreeDedupMembers.clear();
    upstashFreeExpireSetSlot = -1;
    upstashFreeScardCache = null;
  }

  const alreadyRecorded = upstashFreeDedupMembers.has(member);
  const scardCacheValid = Boolean(
    upstashFreeScardCache &&
      upstashFreeScardCache.slot === slot &&
      safeNow - upstashFreeScardCache.fetchedAtMs < FREE_ACTIVE_SCARD_CACHE_TTL_MS
  );

  // Fast path: member already recorded in this 15m bucket & SCARD cached within 60s -> 0 Redis calls
  if (alreadyRecorded && scardCacheValid && upstashFreeScardCache) {
    return {
      activeLoad: Math.max(1, upstashFreeScardCache.count),
      slot,
      source: 'upstash',
    };
  }

  const key = `metrics:free:active_bucket:${slot}`;
  const commands: Array<Array<string | number>> = [];
  let saddIdx = -1;
  let expireIdx = -1;
  let scardIdx = -1;

  if (!alreadyRecorded) {
    saddIdx = commands.length;
    commands.push(['SADD', key, member]);
    if (upstashFreeExpireSetSlot !== slot) {
      expireIdx = commands.length;
      commands.push(['EXPIRE', key, FREE_ACTIVE_BUCKET_TTL_SEC]);
    }
  }
  if (!scardCacheValid) {
    scardIdx = commands.length;
    commands.push(['SCARD', key]);
  }

  const pipelineRes = await executeUpstashPipeline(creds, commands);
  if (!pipelineRes || pipelineRes.length < commands.length) {
    return recordMemoryFreeActiveLoad(member, slot);
  }

  if (saddIdx >= 0) {
    if (pipelineRes[saddIdx]?.error) {
      return recordMemoryFreeActiveLoad(member, slot);
    }
    if (upstashFreeDedupMembers.size < FREE_ACTIVE_DEDUP_MAX_MEMBERS) {
      upstashFreeDedupMembers.add(member);
    }
  }

  if (expireIdx >= 0 && !pipelineRes[expireIdx]?.error) {
    upstashFreeExpireSetSlot = slot;
  }

  if (scardIdx >= 0) {
    if (pipelineRes[scardIdx]?.error) {
      return recordMemoryFreeActiveLoad(member, slot);
    }
    const rawCount = Number(pipelineRes[scardIdx]?.result);
    if (!Number.isFinite(rawCount) || rawCount < 0) {
      return recordMemoryFreeActiveLoad(member, slot);
    }
    const activeLoad = Math.max(1, Math.floor(rawCount));
    upstashFreeScardCache = { slot, count: activeLoad, fetchedAtMs: safeNow };
    return {
      activeLoad,
      slot,
      source: 'upstash',
    };
  }

  // SCARD was served from 60s isolate cache; optimistically bump if Redis SADD added a new member
  const addedNew = saddIdx >= 0 && Number(pipelineRes[saddIdx]?.result) === 1;
  const nextCount = Math.max(
    1,
    (upstashFreeScardCache?.count ?? 1) + (addedNew ? 1 : 0)
  );
  if (upstashFreeScardCache && upstashFreeScardCache.slot === slot) {
    upstashFreeScardCache.count = nextCount;
  }
  return {
    activeLoad: nextCount,
    slot,
    source: 'upstash',
  };
}
