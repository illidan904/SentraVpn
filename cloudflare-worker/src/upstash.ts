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

export function resetUpstashFallbackForTests(): void {
  memoryRateCounters.clear();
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
