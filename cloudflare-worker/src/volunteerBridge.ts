import { constantTimeEquals, isBlockedHost } from './security.ts';
import { listActiveDomesticRelaysFromTurso } from './turso.ts';
import type { Env } from './types.ts';
import {
  checkUpstashRateLimit,
  getUpstashCredentials,
  upstashGetJson,
  upstashLpop,
  upstashRpush,
  upstashSetJson,
} from './upstash.ts';
import { getCachedActiveNodesPool } from './workerCache.ts';

export const BRIDGE_SIGNAL_TTL_SEC = 60;
const BRIDGE_QUEUE_KEY = 'bridge:webrtc:queue';
const MAX_SDP_LEN = 16 * 1024;
const MAX_MEMORY_SESSIONS = 256;

export const DEFAULT_BRIDGE_STUN_SERVERS = [
  'stun:stun.cloudflare.com:3478',
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
];

export interface AllowedRelayTarget {
  id: string;
  host: string;
  port: number;
  protocol: string;
  label: string;
}

export interface BridgeSignalSession {
  session_id: string;
  volunteer_secret: string;
  claim_secret: string | null;
  offer_sdp: string;
  answer_sdp: string | null;
  relay_target_id: string;
  daily_cap_gb: number;
  max_mbps: number;
  created_at_ms: number;
  expires_at_ms: number;
}

const memorySessions = new Map<string, BridgeSignalSession>();
const memoryWaitingQueue: string[] = [];

export function resetVolunteerBridgeStateForTests(): void {
  memorySessions.clear();
  memoryWaitingQueue.length = 0;
}

function sessionRedisKey(sessionId: string): string {
  return `bridge:webrtc:session:${sessionId}`;
}

function generateSecretToken(bytesLen = 18): string {
  const buf = new Uint8Array(bytesLen);
  crypto.getRandomValues(buf);
  let out = '';
  for (let i = 0; i < buf.length; i += 1) {
    out += buf[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function isValidRelayHostPort(hostRaw: string, portRaw: number): boolean {
  const host = String(hostRaw || '').trim();
  const port = Number(portRaw);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    return false;
  }
  return !isBlockedHost(host);
}

export function isValidSdpPayload(sdp: unknown): sdp is string {
  if (typeof sdp !== 'string') return false;
  const trimmed = sdp.trim();
  if (trimmed.length < 16 || trimmed.length > MAX_SDP_LEN) return false;
  return trimmed.includes('v=0') && (trimmed.includes('m=') || trimmed.includes('a=ice-'));
}

function pruneExpiredMemorySessions(nowMs: number = Date.now()): void {
  for (const [id, sess] of memorySessions.entries()) {
    if (sess.expires_at_ms <= nowMs) {
      memorySessions.delete(id);
    }
  }
  while (memorySessions.size > MAX_MEMORY_SESSIONS) {
    const oldest = memorySessions.keys().next().value;
    if (!oldest) break;
    memorySessions.delete(oldest);
  }
}

async function saveSession(env: Env, session: BridgeSignalSession): Promise<void> {
  if (getUpstashCredentials(env)) {
    const saved = await upstashSetJson(
      env,
      sessionRedisKey(session.session_id),
      session,
      BRIDGE_SIGNAL_TTL_SEC
    );
    if (saved) return;
  }
  pruneExpiredMemorySessions();
  memorySessions.set(session.session_id, session);
}

async function loadSession(env: Env, sessionId: string): Promise<BridgeSignalSession | null> {
  const safeId = sessionId.trim();
  if (!safeId || !/^[A-Za-z0-9_-]{8,96}$/.test(safeId)) return null;

  if (getUpstashCredentials(env)) {
    const fromRedis = await upstashGetJson<BridgeSignalSession>(env, sessionRedisKey(safeId));
    if (fromRedis) {
      if (fromRedis.expires_at_ms <= Date.now()) return null;
      return fromRedis;
    }
  }

  pruneExpiredMemorySessions();
  const mem = memorySessions.get(safeId) || null;
  if (!mem || mem.expires_at_ms <= Date.now()) return null;
  return mem;
}

async function enqueueWaitingSession(env: Env, sessionId: string): Promise<void> {
  if (getUpstashCredentials(env)) {
    const pushed = await upstashRpush(env, BRIDGE_QUEUE_KEY, sessionId, BRIDGE_SIGNAL_TTL_SEC * 2);
    if (pushed) return;
  }
  memoryWaitingQueue.push(sessionId);
  if (memoryWaitingQueue.length > MAX_MEMORY_SESSIONS) {
    memoryWaitingQueue.splice(0, memoryWaitingQueue.length - MAX_MEMORY_SESSIONS);
  }
}

async function popWaitingSession(env: Env): Promise<BridgeSignalSession | null> {
  const usingRedis = Boolean(getUpstashCredentials(env));
  for (let attempts = 0; attempts < 16; attempts += 1) {
    let candidateId: string | null = null;
    if (usingRedis) {
      candidateId = await upstashLpop(env, BRIDGE_QUEUE_KEY);
    }
    if (!candidateId) {
      candidateId = memoryWaitingQueue.shift() ?? null;
    }
    if (!candidateId) return null;

    const session = await loadSession(env, candidateId);
    if (!session || session.claim_secret || session.answer_sdp) {
      continue;
    }
    return session;
  }
  return null;
}

/**
 * Resolves the signed/approved SentraVPN transit relay targets that Volunteer Bridges
 * are permitted to forward encrypted WebRTC DataChannel traffic toward.
 * NEVER permits arbitrary destination IPs or private/loopback addresses.
 */
export async function resolveAllowedRelayTargets(env: Env): Promise<AllowedRelayTarget[]> {
  const targets: AllowedRelayTarget[] = [];
  const seen = new Set<string>();

  const pushTarget = (hostRaw: string, portRaw: number, protocol: string, label: string) => {
    const host = String(hostRaw || '').trim();
    const port = Number(portRaw);
    if (!isValidRelayHostPort(host, port)) return;
    const key = `${host.toLowerCase()}:${port}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({
      id: `relay-${targets.length + 1}`,
      host,
      port,
      protocol: protocol.toLowerCase() || 'vless',
      label: label.slice(0, 48) || `${host}:${port}`,
    });
  };

  try {
    const domesticRelays = await listActiveDomesticRelaysFromTurso(env, 8);
    for (const r of domesticRelays) {
      pushTarget(r.server_address, r.server_port, r.protocol, r.tag);
    }
  } catch {
    // non-fatal
  }

  if (targets.length < 4 && env.DB) {
    try {
      const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
      for (const node of pool.donated.slice(0, 6)) {
        if (targets.length >= 6) break;
        pushTarget(node.server_address, node.server_port, node.protocol, node.tag);
      }
      for (const core of pool.core.slice(0, 4)) {
        if (targets.length >= 6) break;
        pushTarget(core.server_address, core.server_port, core.protocol, core.tag);
      }
    } catch {
      // non-fatal
    }
  }

  return targets;
}

function bridgeJson(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      ...extraHeaders,
    },
  });
}

function extractClientIpSafe(request: Request): string {
  const cfIp = (request.headers.get('CF-Connecting-IP') || '').trim();
  if (cfIp) return cfIp;
  const xff = (request.headers.get('X-Forwarded-For') || '').split(',')[0]?.trim();
  return xff || 'unknown';
}

export async function handleVolunteerBridgeRoute(
  request: Request,
  url: URL,
  env: Env
): Promise<Response | null> {
  const method = request.method.toUpperCase();
  const path = url.pathname.replace(/\/+$/, '');

  if (
    method === 'GET' &&
    (path === '/v1/bridge/targets' || path === '/api/v1/bridge/targets')
  ) {
    const allowedTargets = await resolveAllowedRelayTargets(env);
    return bridgeJson({
      success: true,
      allowed_relay_targets: allowedTargets,
      stun_servers: DEFAULT_BRIDGE_STUN_SERVERS,
    });
  }

  if (
    method === 'POST' &&
    (path === '/v1/bridge/volunteer/offer' || path === '/api/v1/bridge/volunteer/offer')
  ) {
    const ip = extractClientIpSafe(request);
    const rate = await checkUpstashRateLimit(env, {
      key: `rl:bridge:offer:${ip}`,
      maxRequests: 25,
      windowSeconds: 60,
    });
    if (!rate.allowed) {
      return bridgeJson(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های همیار اتصال بیش از حد مجاز است. کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return bridgeJson({ success: false, code: 'INVALID_JSON', error: 'بدنه JSON معتبر نیست.' }, 400);
    }

    const offerSdp = body.offer_sdp ?? body.offerSdp ?? body.sdp;
    if (!isValidSdpPayload(offerSdp)) {
      return bridgeJson(
        { success: false, code: 'INVALID_SDP_OFFER', error: 'ساختار SDP Offer معتبر نیست.' },
        400
      );
    }

    const allowedTargets = await resolveAllowedRelayTargets(env);
    if (allowedTargets.length === 0) {
      return bridgeJson(
        {
          success: false,
          code: 'NO_RELAY_TARGETS',
          error: 'هیچ سرور رله مجاز در حال حاضر در دسترس نیست.',
        },
        503
      );
    }

    const requestedTargetId = String(body.relay_target_id || body.target_id || '').trim();
    if (requestedTargetId && !allowedTargets.some((t) => t.id === requestedTargetId)) {
      return bridgeJson(
        {
          success: false,
          code: 'DISALLOWED_RELAY_TARGET',
          error: 'مقصد رله انتخاب‌شده در فهرست مجاز SentraVPN قرار ندارد.',
        },
        403
      );
    }

    const selectedTarget =
      allowedTargets.find((t) => t.id === requestedTargetId) || allowedTargets[0];
    const dailyCapGb = Math.max(1, Math.min(20, Number(body.daily_cap_gb || 5) || 5));
    const maxMbps = Math.max(2, Math.min(20, Number(body.max_mbps || 8) || 8));

    const nowMs = Date.now();
    const session: BridgeSignalSession = {
      session_id: crypto.randomUUID(),
      volunteer_secret: generateSecretToken(18),
      claim_secret: null,
      offer_sdp: offerSdp.trim(),
      answer_sdp: null,
      relay_target_id: selectedTarget.id,
      daily_cap_gb: dailyCapGb,
      max_mbps: maxMbps,
      created_at_ms: nowMs,
      expires_at_ms: nowMs + BRIDGE_SIGNAL_TTL_SEC * 1000,
    };

    await saveSession(env, session);
    await enqueueWaitingSession(env, session.session_id);

    return bridgeJson({
      success: true,
      session_id: session.session_id,
      volunteer_secret: session.volunteer_secret,
      ttl_seconds: BRIDGE_SIGNAL_TTL_SEC,
      relay_target_id: session.relay_target_id,
      allowed_relay_targets: allowedTargets,
      stun_servers: DEFAULT_BRIDGE_STUN_SERVERS,
    });
  }

  if (
    method === 'POST' &&
    (path === '/v1/bridge/peer/match' || path === '/api/v1/bridge/peer/match')
  ) {
    const ip = extractClientIpSafe(request);
    const rate = await checkUpstashRateLimit(env, {
      key: `rl:bridge:match:${ip}`,
      maxRequests: 25,
      windowSeconds: 60,
    });
    if (!rate.allowed) {
      return bridgeJson(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های اتصال بیش از حد مجاز است. کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      const text = await request.text();
      if (text.trim()) {
        body = JSON.parse(text) as Record<string, unknown>;
      }
    } catch {
      return bridgeJson({ success: false, code: 'INVALID_JSON', error: 'بدنه JSON معتبر نیست.' }, 400);
    }

    const sessionId = String(body.session_id || '').trim();
    const answerSdp = body.answer_sdp ?? body.answerSdp;
    const claimSecret = String(body.claim_secret || '').trim();

    if (!sessionId) {
      const allowedTargets = await resolveAllowedRelayTargets(env);
      const waiting = await popWaitingSession(env);
      if (!waiting) {
        return bridgeJson({
          success: true,
          matched: false,
          allowed_relay_targets: allowedTargets,
          stun_servers: DEFAULT_BRIDGE_STUN_SERVERS,
        });
      }

      const nextClaimSecret = generateSecretToken(18);
      waiting.claim_secret = nextClaimSecret;
      await saveSession(env, waiting);

      return bridgeJson({
        success: true,
        matched: true,
        session_id: waiting.session_id,
        claim_secret: nextClaimSecret,
        offer_sdp: waiting.offer_sdp,
        relay_target_id: waiting.relay_target_id,
        ttl_seconds: Math.max(5, Math.ceil((waiting.expires_at_ms - Date.now()) / 1000)),
        allowed_relay_targets: allowedTargets,
        stun_servers: DEFAULT_BRIDGE_STUN_SERVERS,
      });
    }

    if (!isValidSdpPayload(answerSdp)) {
      return bridgeJson(
        { success: false, code: 'INVALID_SDP_ANSWER', error: 'ساختار SDP Answer معتبر نیست.' },
        400
      );
    }

    const session = await loadSession(env, sessionId);
    if (!session) {
      return bridgeJson(
        {
          success: false,
          code: 'SIGNAL_SESSION_EXPIRED',
          error: 'نشست سیگنالینگ منقضی شده یا یافت نشد.',
        },
        404
      );
    }

    if (
      !session.claim_secret ||
      !claimSecret ||
      !(await constantTimeEquals(session.claim_secret, claimSecret))
    ) {
      return bridgeJson(
        {
          success: false,
          code: 'INVALID_CLAIM_SECRET',
          error: 'کلید احراز نشست همتا معتبر نیست.',
        },
        403
      );
    }

    session.answer_sdp = answerSdp.trim();
    session.expires_at_ms = Date.now() + BRIDGE_SIGNAL_TTL_SEC * 1000;
    await saveSession(env, session);

    return bridgeJson({
      success: true,
      matched: true,
      session_id: session.session_id,
      relay_target_id: session.relay_target_id,
    });
  }

  if (
    method === 'GET' &&
    (path === '/v1/bridge/volunteer/poll' || path === '/api/v1/bridge/volunteer/poll')
  ) {
    const ip = extractClientIpSafe(request);
    const rate = await checkUpstashRateLimit(env, {
      key: `rl:bridge:poll:${ip}`,
      maxRequests: 60,
      windowSeconds: 60,
    });
    if (!rate.allowed) {
      return bridgeJson(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد بررسی‌های همیار بیش از حد مجاز است.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    const sessionId = (url.searchParams.get('session_id') || '').trim();
    const secret =
      (request.headers.get('X-Bridge-Secret') || '').trim() ||
      (url.searchParams.get('secret') || '').trim();

    if (!sessionId || !secret) {
      return bridgeJson(
        { success: false, code: 'MISSING_SESSION_OR_SECRET', error: 'شناسه نشست و رمز همیار الزامی است.' },
        400
      );
    }

    const session = await loadSession(env, sessionId);
    if (!session) {
      return bridgeJson(
        { success: false, code: 'SIGNAL_SESSION_EXPIRED', error: 'نشست منقضی شده یا یافت نشد.' },
        404
      );
    }

    if (!(await constantTimeEquals(session.volunteer_secret, secret))) {
      return bridgeJson(
        { success: false, code: 'INVALID_BRIDGE_SECRET', error: 'رمز نشست همیار معتبر نیست.' },
        403
      );
    }

    return bridgeJson({
      success: true,
      session_id: session.session_id,
      matched: Boolean(session.answer_sdp),
      answer_sdp: session.answer_sdp,
      relay_target_id: session.relay_target_id,
    });
  }

  return null;
}
