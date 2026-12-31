import { resolvePlanTier } from './singboxCompiler.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import {
  SYSTEM_SETTING_KEYS,
  getSystemSetting,
  setSystemSetting,
} from './telegramTopics.ts';
import { detectRequestIsp, serializeIspProfileSummary } from './gamingIsp.ts';
import { upstashGetJson, upstashSetJson } from './upstash.ts';
import { UPSTASH_CACHE_KEY_WG_NODES } from './workerCache.ts';
import type { Env, PlanType, SubscriptionRow, WgGamingNodeRow } from './types.ts';

export const GAMING_TRIAL_DURATION_SECONDS = 86400; // 24 hours
export const GAMING_DNS_PLAN_PRICE_TOMAN = 80000;
export const GAMING_DNS_PLAN_DURATION_DAYS = 30;
export const WG_GAMING_SETTING_KEY = SYSTEM_SETTING_KEYS.WG_GAMING_ENABLED;

export type GamingAccessSource =
  | 'pro'
  | 'flow_plus'
  | 'gaming_dns'
  | 'free_trial_active'
  | 'free_trial_unstarted'
  | 'trial_expired';

export interface GamingEntitlementStatus {
  allowed: boolean;
  access_source: GamingAccessSource;
  plan_type: PlanType;
  plan_tier: 'free' | 'pro' | 'flow_plus';
  gaming_trial_started_at: number | null;
  gaming_trial_expires_at: number | null;
  trial_remaining_seconds: number;
  gaming_dns_expires_at: number | null;
  gaming_dns_remaining_seconds: number;
  price_toman: number;
}

export interface WgGamingNodeInput {
  name: string;
  region: string;
  endpoint: string;
  public_key: string;
  private_key_or_template: string;
  allowed_ips?: string;
  mtu?: number;
  supported_games?: string;
  is_active?: number;
}

function gamingJsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
      ...(extraHeaders || {}),
    },
  });
}

function toOptionalEpochSec(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return null;
  // Auto-normalize millisecond timestamps if accidentally stored in ms
  return n > 1e11 ? Math.floor(n / 1000) : Math.floor(n);
}

/**
 * Pure deterministic evaluator for Gaming DNS entitlement.
 * - Active 'pro' / 'flow_plus' subscription -> full access
 * - Active standalone 80,000 Toman Gaming DNS plan (`gaming_dns_expires_at > now`) -> full access
 * - Free tier with `gaming_trial_started_at == null` -> eligible to start 24h trial
 * - Free tier within 24h (`now - gaming_trial_started_at <= 86400`) -> trial active
 * - Free tier past 24h (`now - gaming_trial_started_at > 86400`) -> expired (403)
 */
export function evaluateGamingDnsAccess(
  sub: Pick<
    SubscriptionRow,
    'tier' | 'plan_tier' | 'plan_type' | 'status' | 'expires_at' | 'gaming_trial_started_at' | 'gaming_dns_expires_at'
  >,
  nowSec = Math.floor(Date.now() / 1000)
): GamingEntitlementStatus {
  const planTier = resolvePlanTier(sub);
  const subExpiresMs = Date.parse(sub.expires_at || '');
  const subNotExpired = !Number.isFinite(subExpiresMs) || subExpiresMs > nowSec * 1000;
  const isPaidVpnActive =
    (planTier === 'pro' || planTier === 'flow_plus') &&
    sub.status === 'active' &&
    subNotExpired;

  const gamingDnsExpiresAt = toOptionalEpochSec(sub.gaming_dns_expires_at);
  const gamingDnsRemaining =
    gamingDnsExpiresAt !== null ? Math.max(0, gamingDnsExpiresAt - nowSec) : 0;
  const isGamingDnsPlanActive = gamingDnsExpiresAt !== null && gamingDnsExpiresAt > nowSec;

  const trialStartedAt = toOptionalEpochSec(sub.gaming_trial_started_at);
  const trialExpiresAt =
    trialStartedAt !== null ? trialStartedAt + GAMING_TRIAL_DURATION_SECONDS : null;
  const trialRemaining =
    trialExpiresAt !== null ? Math.max(0, trialExpiresAt - nowSec) : GAMING_TRIAL_DURATION_SECONDS;

  const effectivePlanType: PlanType = isPaidVpnActive
    ? planTier
    : isGamingDnsPlanActive || sub.plan_type === 'gaming_dns'
      ? isGamingDnsPlanActive
        ? 'gaming_dns'
        : 'free'
      : 'free';

  if (isPaidVpnActive) {
    return {
      allowed: true,
      access_source: planTier === 'flow_plus' ? 'flow_plus' : 'pro',
      plan_type: planTier,
      plan_tier: planTier,
      gaming_trial_started_at: trialStartedAt,
      gaming_trial_expires_at: trialExpiresAt,
      trial_remaining_seconds: 0,
      gaming_dns_expires_at: gamingDnsExpiresAt,
      gaming_dns_remaining_seconds: gamingDnsRemaining,
      price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (isGamingDnsPlanActive) {
    return {
      allowed: true,
      access_source: 'gaming_dns',
      plan_type: 'gaming_dns',
      plan_tier: planTier,
      gaming_trial_started_at: trialStartedAt,
      gaming_trial_expires_at: trialExpiresAt,
      trial_remaining_seconds: 0,
      gaming_dns_expires_at: gamingDnsExpiresAt,
      gaming_dns_remaining_seconds: gamingDnsRemaining,
      price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (trialStartedAt === null) {
    return {
      allowed: true,
      access_source: 'free_trial_unstarted',
      plan_type: effectivePlanType,
      plan_tier: planTier,
      gaming_trial_started_at: null,
      gaming_trial_expires_at: null,
      trial_remaining_seconds: GAMING_TRIAL_DURATION_SECONDS,
      gaming_dns_expires_at: gamingDnsExpiresAt,
      gaming_dns_remaining_seconds: 0,
      price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (nowSec - trialStartedAt <= GAMING_TRIAL_DURATION_SECONDS) {
    return {
      allowed: true,
      access_source: 'free_trial_active',
      plan_type: 'free',
      plan_tier: planTier,
      gaming_trial_started_at: trialStartedAt,
      gaming_trial_expires_at: trialExpiresAt,
      trial_remaining_seconds: trialRemaining,
      gaming_dns_expires_at: gamingDnsExpiresAt,
      gaming_dns_remaining_seconds: 0,
      price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  return {
    allowed: false,
    access_source: 'trial_expired',
    plan_type: 'free',
    plan_tier: planTier,
    gaming_trial_started_at: trialStartedAt,
    gaming_trial_expires_at: trialExpiresAt,
    trial_remaining_seconds: 0,
    gaming_dns_expires_at: gamingDnsExpiresAt,
    gaming_dns_remaining_seconds: 0,
    price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
  };
}

/**
 * Reads the global `wg_gaming_enabled` feature flag from `system_settings`.
 * Unlocked (`true`) by default under the unified paid plan unless explicitly disabled (`'0'`/`'false'`/`'off'`).
 */
export async function isWgGamingEnabled(
  db: D1Database,
  kv?: KVNamespace
): Promise<boolean> {
  try {
    const raw = await getSystemSetting(db, WG_GAMING_SETTING_KEY, kv);
    if (!raw) return true;
    const normalized = raw.trim().toLowerCase();
    if (normalized === '0' || normalized === 'false' || normalized === 'off') {
      return false;
    }
    return true;
  } catch {
    return true;
  }
}

/**
 * Sets `wg_gaming_enabled` in `system_settings` (with L1 RAM + L2 KV write-through).
 */
export async function setWgGamingEnabled(
  db: D1Database,
  enabled: boolean,
  kv?: KVNamespace,
  upstashEnv?: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'> | null
): Promise<boolean> {
  await setSystemSetting(db, WG_GAMING_SETTING_KEY, enabled ? '1' : '0', kv, upstashEnv);
  return enabled;
}

const WG_KEY_BASE64_RE = /^[A-Za-z0-9+/]{42,44}={0,2}$/;
const WG_ENDPOINT_RE = /^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]{1,253}):(\d{1,5})$/;
const CONTROL_CHARS_RE = /[\r\n\t\x00-\x1f\x7f]/g;

export function sanitizeWgText(raw: unknown, maxLen = 64): string {
  return String(raw || '')
    .replace(CONTROL_CHARS_RE, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

export function validateWgGamingNodeInput(
  input: Partial<WgGamingNodeInput>
): { ok: true; value: Required<WgGamingNodeInput> } | { ok: false; error: string } {
  const name = sanitizeWgText(input.name, 64);
  if (!name || name.length < 2) {
    return { ok: false, error: 'نام نود وایرگارد معتبر نیست (حداقل ۲ کاراکتر).' };
  }

  const region = sanitizeWgText(input.region || 'DE', 16).toUpperCase() || 'DE';
  const endpoint = sanitizeWgText(input.endpoint, 260);
  const epMatch = WG_ENDPOINT_RE.exec(endpoint);
  if (!epMatch) {
    return { ok: false, error: 'فرمت Endpoint معتبر نیست (مثال: 185.10.20.30:51820).' };
  }
  const epPort = Number(epMatch[2]);
  if (!Number.isInteger(epPort) || epPort < 1 || epPort > 65535) {
    return { ok: false, error: 'پورت Endpoint باید بین 1 تا 65535 باشد.' };
  }

  const publicKey = sanitizeWgText(input.public_key, 80);
  if (!WG_KEY_BASE64_RE.test(publicKey)) {
    return { ok: false, error: 'کلید عمومی وایرگارد (PublicKey) معتبر نیست.' };
  }

  const privateKeyOrTemplate = sanitizeWgText(input.private_key_or_template, 256);
  if (!privateKeyOrTemplate || privateKeyOrTemplate.length < 16) {
    return {
      ok: false,
      error: 'کلید خصوصی یا الگوی وایرگارد (PrivateKey / Template) الزامی است.',
    };
  }

  const allowedIps = sanitizeWgText(input.allowed_ips || '0.0.0.0/0, ::/0', 200) || '0.0.0.0/0, ::/0';
  const rawMtu = Number(input.mtu ?? 1320);
  const mtu = Number.isFinite(rawMtu) ? Math.min(1420, Math.max(1280, Math.round(rawMtu))) : 1320;
  const supportedGames =
    sanitizeWgText(input.supported_games || 'all', 200).toLowerCase() || 'all';
  const isActive = input.is_active === 0 ? 0 : 1;

  return {
    ok: true,
    value: {
      name,
      region,
      endpoint,
      public_key: publicKey,
      private_key_or_template: privateKeyOrTemplate,
      allowed_ips: allowedIps,
      mtu,
      supported_games: supportedGames,
      is_active: isActive,
    },
  };
}

/**
 * Parses Telegram admin input line for adding a WireGuard Gaming node:
 * `Name | Region | endpoint:port | publicKey | privateKeyOrTemplate | mtu | supportedGames | allowedIps`
 */
export function parseWgNodeAdminInput(
  rawText: string
): { ok: true; value: Required<WgGamingNodeInput> } | { ok: false; error: string } {
  const parts = String(rawText || '')
    .split('|')
    .map((p) => p.trim());
  if (parts.length < 5) {
    return {
      ok: false,
      error:
        'فرمت ورودی ناقص است. حداقل ۵ بخش با علامت | ارسال کنید:\nName | Region | host:port | PublicKey | PrivateKeyOrTemplate | MTU | Games | AllowedIPs',
    };
  }
  return validateWgGamingNodeInput({
    name: parts[0],
    region: parts[1] || 'DE',
    endpoint: parts[2],
    public_key: parts[3],
    private_key_or_template: parts[4],
    mtu: parts[5] ? Number(parts[5]) : 1320,
    supported_games: parts[6] || 'all',
    allowed_ips: parts[7] || '0.0.0.0/0, ::/0',
    is_active: 1,
  });
}

export async function listWgGamingNodes(
  db: D1Database,
  activeOnly = false
): Promise<WgGamingNodeRow[]> {
  const sql = activeOnly
    ? `SELECT id, name, region, endpoint, public_key, private_key_or_template, allowed_ips, mtu, supported_games, is_active, created_at, updated_at
       FROM wg_gaming_nodes
       WHERE is_active = 1
       ORDER BY id ASC`
    : `SELECT id, name, region, endpoint, public_key, private_key_or_template, allowed_ips, mtu, supported_games, is_active, created_at, updated_at
       FROM wg_gaming_nodes
       ORDER BY is_active DESC, id ASC`;

  try {
    const res = await db.prepare(sql).all<WgGamingNodeRow>();
    return res.results || [];
  } catch (err) {
    const msg = (err instanceof Error ? err.message : String(err || '')).toLowerCase();
    if (msg.includes('no such table')) {
      await ensureSchemaColumns(db);
      const res = await db.prepare(sql).all<WgGamingNodeRow>();
      return res.results || [];
    }
    throw err;
  }
}

export async function addWgGamingNode(
  db: D1Database,
  input: Partial<WgGamingNodeInput>
): Promise<{ ok: true; node: WgGamingNodeRow } | { ok: false; error: string }> {
  const validated = validateWgGamingNodeInput(input);
  if (!validated.ok) return validated;

  await ensureSchemaColumns(db);
  const v = validated.value;
  const insert = await db
    .prepare(
      `INSERT INTO wg_gaming_nodes
       (name, region, endpoint, public_key, private_key_or_template, allowed_ips, mtu, supported_games, is_active)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      v.name,
      v.region,
      v.endpoint,
      v.public_key,
      v.private_key_or_template,
      v.allowed_ips,
      v.mtu,
      v.supported_games,
      v.is_active
    )
    .run();

  const newId = Number(insert.meta?.last_row_id || 0);
  return {
    ok: true,
    node: {
      id: newId,
      ...v,
    },
  };
}

export async function removeWgGamingNode(db: D1Database, id: number): Promise<boolean> {
  if (!Number.isSafeInteger(id) || id <= 0) return false;
  await ensureSchemaColumns(db);
  const res = await db
    .prepare('DELETE FROM wg_gaming_nodes WHERE id = ?')
    .bind(id)
    .run();
  return Number(res.meta?.changes || 0) > 0;
}

export async function toggleWgGamingNodeActive(
  db: D1Database,
  id: number
): Promise<{ found: boolean; is_active: number }> {
  if (!Number.isSafeInteger(id) || id <= 0) return { found: false, is_active: 0 };
  await ensureSchemaColumns(db);
  const existing = await db
    .prepare('SELECT id, is_active FROM wg_gaming_nodes WHERE id = ? LIMIT 1')
    .bind(id)
    .first<{ id: number; is_active: number }>();
  if (!existing) return { found: false, is_active: 0 };
  const nextActive = existing.is_active === 1 ? 0 : 1;
  await db
    .prepare('UPDATE wg_gaming_nodes SET is_active = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?')
    .bind(nextActive, id)
    .run();
  return { found: true, is_active: nextActive };
}

/**
 * Recommended WireGuard MTU tailored to Iranian mobile/wireless (1280) vs fixed broadband (1380).
 */
export function resolveCarrierWgMtu(
  nodeMtu: number,
  ispType?: string | null
): number {
  const base = Number.isFinite(nodeMtu) ? Math.round(nodeMtu) : 1320;
  const clamped = Math.min(1380, Math.max(1280, base));
  if (!ispType) return clamped;
  if (ispType === 'mobile' || ispType === 'wireless') {
    return 1280;
  }
  return 1380;
}

function nodeSupportsGame(supportedGamesRaw: string, gameId: string): boolean {
  const cleanGame = gameId.trim().toLowerCase();
  if (!cleanGame || cleanGame === 'all') return true;
  const list = String(supportedGamesRaw || 'all')
    .toLowerCase()
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (list.length === 0 || list.includes('all') || list.includes('*')) return true;
  return list.includes(cleanGame);
}

/**
 * POST /api/gaming/activate-session
 * Enforces the 24-hour Free Trial & 80,000 Toman standalone Gaming DNS plan.
 */
export async function handleGamingActivateSession(
  env: Env,
  sub: SubscriptionRow,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<Response> {
  await ensureSchemaColumns(env.DB);

  // Re-fetch authoritative gaming columns from D1 so stale objects cannot bypass checks
  const freshRow = await env.DB.prepare(
    `SELECT id, tier, plan_tier, plan_type, status, expires_at, gaming_trial_started_at, gaming_dns_expires_at
     FROM subscriptions
     WHERE id = ?
     LIMIT 1`
  )
    .bind(sub.id)
    .first<SubscriptionRow>();

  const targetSub = freshRow || sub;
  const initialStatus = evaluateGamingDnsAccess(targetSub, nowSec);

  if (initialStatus.access_source === 'trial_expired') {
    return gamingJsonResponse(
      {
        success: false,
        error: 'GAMING_TRIAL_EXPIRED',
        code: 'GAMING_TRIAL_EXPIRED',
        price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
        gaming_access: initialStatus,
      },
      403
    );
  }

  let effectiveStatus = initialStatus;
  let trialJustStarted = false;

  if (initialStatus.access_source === 'free_trial_unstarted') {
    // Atomic first-activation stamp (prevents concurrent resets)
    const updateRes = await env.DB.prepare(
      `UPDATE subscriptions
       SET gaming_trial_started_at = ?,
           account_rev = COALESCE(account_rev, 1) + 1,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ? AND gaming_trial_started_at IS NULL`
    )
      .bind(nowSec, targetSub.id)
      .run();

    trialJustStarted = Number(updateRes.meta?.changes || 0) > 0;

    const reloaded = await env.DB.prepare(
      `SELECT id, tier, plan_tier, plan_type, status, expires_at, gaming_trial_started_at, gaming_dns_expires_at
       FROM subscriptions
       WHERE id = ?
       LIMIT 1`
    )
      .bind(targetSub.id)
      .first<SubscriptionRow>();

    effectiveStatus = evaluateGamingDnsAccess(
      reloaded || { ...targetSub, gaming_trial_started_at: nowSec },
      nowSec
    );

    if (!effectiveStatus.allowed) {
      return gamingJsonResponse(
        {
          success: false,
          error: 'GAMING_TRIAL_EXPIRED',
          code: 'GAMING_TRIAL_EXPIRED',
          price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
          gaming_access: effectiveStatus,
        },
        403
      );
    }
  }

  const wgEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);

  return gamingJsonResponse({
    success: true,
    trial_just_started: trialJustStarted,
    wg_gaming_enabled: wgEnabled,
    gaming_access: effectiveStatus,
    price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
  });
}

/**
 * GET /api/gaming/wg-nodes
 * - Strictly returns 403 and zero configs when `wg_gaming_enabled` is false (default locked).
 * - When enabled by admin, validates gaming entitlement and returns active game/ISP-matched WireGuard nodes.
 */
export async function handleGamingWgNodesRequest(
  request: Request,
  url: URL,
  env: Env,
  sub: SubscriptionRow | null,
  nowSec = Math.floor(Date.now() / 1000)
): Promise<Response> {
  const wgEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
  if (!wgEnabled) {
    return gamingJsonResponse(
      {
        success: false,
        error: 'WG_GAMING_LOCKED',
        code: 'WG_GAMING_LOCKED',
        message: 'WireGuard Gaming Tunnel is locked by administrator.',
        wg_gaming_enabled: false,
        nodes: [],
      },
      403
    );
  }

  if (!sub) {
    return gamingJsonResponse(
      {
        success: false,
        error: 'AUTH_REQUIRED',
        code: 'AUTH_REQUIRED',
        wg_gaming_enabled: true,
        nodes: [],
      },
      401
    );
  }

  const freshRow = await env.DB.prepare(
    `SELECT id, tier, plan_tier, plan_type, status, expires_at, gaming_trial_started_at, gaming_dns_expires_at
     FROM subscriptions
     WHERE id = ?
     LIMIT 1`
  )
    .bind(sub.id)
    .first<SubscriptionRow>();

  const entitlement = evaluateGamingDnsAccess(freshRow || sub, nowSec);
  if (!entitlement.allowed) {
    return gamingJsonResponse(
      {
        success: false,
        error: 'GAMING_TRIAL_EXPIRED',
        code: 'GAMING_TRIAL_EXPIRED',
        price_toman: GAMING_DNS_PLAN_PRICE_TOMAN,
        wg_gaming_enabled: true,
        gaming_access: entitlement,
        nodes: [],
      },
      403
    );
  }

  const gameId = String(url.searchParams.get('game_id') || 'all')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 32) || 'all';
  const ispOverride = url.searchParams.get('isp_id') || url.searchParams.get('isp');
  const detectedIsp = detectRequestIsp(request, ispOverride);
  const ispType = detectedIsp.profile?.type || null;

  let activeNodes: WgGamingNodeRow[] | null = null;
  if (env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN) {
    const cachedWg = await upstashGetJson<WgGamingNodeRow[]>(env, UPSTASH_CACHE_KEY_WG_NODES);
    if (Array.isArray(cachedWg)) {
      activeNodes = cachedWg;
    }
  }
  if (!activeNodes) {
    activeNodes = await listWgGamingNodes(env.DB, true);
    if (env.UPSTASH_REDIS_REST_URL && env.UPSTASH_REDIS_REST_TOKEN) {
      await upstashSetJson(env, UPSTASH_CACHE_KEY_WG_NODES, activeNodes, 180).catch(() => false);
    }
  }
  const matchedNodes = activeNodes
    .filter((node) => nodeSupportsGame(node.supported_games, gameId))
    .map((node) => {
      const epParts = node.endpoint.match(WG_ENDPOINT_RE);
      const serverHost = epParts ? epParts[1].replace(/^\[|\]$/g, '') : node.endpoint;
      const serverPort = epParts ? Number(epParts[2]) : 51820;
      const recommendedMtu = resolveCarrierWgMtu(node.mtu, ispType);
      const gamesList = String(node.supported_games || 'all')
        .split(/[,\s]+/)
        .map((g) => g.trim().toLowerCase())
        .filter(Boolean);

      return {
        id: node.id,
        name: node.name,
        region: node.region,
        endpoint: node.endpoint,
        server: serverHost,
        server_port: serverPort,
        public_key: node.public_key,
        private_key_or_template: node.private_key_or_template,
        allowed_ips: node.allowed_ips,
        mtu: node.mtu,
        recommended_mtu: recommendedMtu,
        supported_games: gamesList,
        game_specific_match: gameId !== 'all' && gamesList.includes(gameId),
      };
    });

  return gamingJsonResponse({
    success: true,
    wg_gaming_enabled: true,
    game_id: gameId,
    isp: serializeIspProfileSummary(detectedIsp),
    gaming_access: entitlement,
    nodes: matchedNodes,
  });
}
