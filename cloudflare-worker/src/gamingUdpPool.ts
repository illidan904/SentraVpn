import { isActivePaidSubscription } from './paidAccess.ts';
import { resolveDualQuotaSnapshot } from './unifiedPlan.ts';
import { getCachedActiveNodesPool } from './workerCache.ts';
import { listWgGamingNodes } from './gamingAccess.ts';
import { resolveValidatedOutboundFromRow } from './singboxCompiler.ts';
import type { DonatedOutboundRow, Env, SubscriptionRow, WgGamingNodeRow } from './types.ts';

export const GAMING_UDP_POOL_CACHE_TTL_MS = 2 * 60 * 1000; // 2 minutes
export const GAMING_UDP_POOL_KV_KEY = 'gaming:udp_pool:v1';
export const MAX_GAMING_UDP_POOL_NODES = 30;
export const WARP_DEFAULT_PEER_PUBLIC_KEY = 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=';

const GAMING_PRIORITY_REGION_RANK: Record<string, number> = {
  DE: 1,
  AE: 2,
  TR: 3,
  NL: 4,
  FI: 5,
  BH: 6,
  QA: 7,
  OM: 8,
  SE: 9,
};

/**
 * Curated Cloudflare WARP anycast IP:port hints spanning resilient UDP ports.
 * Clients merge these with local random CIDR sampling during 2-stage WG handshake scans.
 */
export const CURATED_WARP_ENDPOINT_HINTS: readonly string[] = [
  '162.159.192.1:2408',
  '162.159.192.8:500',
  '162.159.193.1:1701',
  '162.159.193.10:4500',
  '162.159.195.1:894',
  '162.159.195.12:908',
  '188.114.96.1:2408',
  '188.114.97.2:854',
  '188.114.98.3:859',
  '188.114.99.4:946',
  '188.114.96.15:500',
  '162.159.192.24:4500',
];

export interface WarpAccountBundle {
  private_key: string;
  peer_public_key: string;
  local_address: string[];
  reserved: [number, number, number];
  mtu: number;
  source: 'warp_accounts' | 'env' | 'wg_gaming_nodes';
}

export interface VerifiedGamingUdpNode {
  id: string;
  name: string;
  protocol: 'wireguard' | 'hysteria2' | 'tuic';
  region: string;
  endpoint: string;
  server: string;
  server_port: number;
  avg_ping_ms: number;
  jitter_ms: number;
  packet_loss_pct: number;
  gaming_ready: boolean;
  source: 'wg_gaming_nodes' | 'harvested_udp';
  outbound: Record<string, unknown>;
}

interface CachedGamingUdpPool {
  expiresAtMs: number;
  nodes: VerifiedGamingUdpNode[];
  updatedAt: string;
}

let memoryGamingUdpPoolCache: CachedGamingUdpPool | null = null;

export function resetGamingUdpPoolCacheForTests(): void {
  memoryGamingUdpPoolCache = null;
}

function gamingPoolJson(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'private, no-store',
      'X-Content-Type-Options': 'nosniff',
      ...(extraHeaders || {}),
    },
  });
}

function isDisallowedIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast / reserved / broadcast
  return false;
}

function isDisallowedIpv6(host: string): boolean {
  const lower = host.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (/^(fe80|fc|fd|ff)/i.test(lower)) return true;
  if (lower.startsWith('::ffff:')) {
    const mappedV4 = lower.slice(7);
    const parts = mappedV4.split('.').map(Number);
    if (parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      return isDisallowedIpv4(parts);
    }
  }
  return false;
}

/**
 * Strictly validates `preferred_warp_endpoint` as a public `ipv4:port` or `[ipv6]:port`,
 * rejecting hostnames, private/RFC1918, loopback, link-local, metadata, and invalid ports.
 */
export function validatePreferredWarpEndpoint(
  raw: unknown
):
  | { ok: true; host: string; port: number; canonical: string }
  | { ok: false; error: string } {
  if (typeof raw !== 'string') {
    return { ok: false, error: 'preferred_warp_endpoint باید رشته ip:port معتبر باشد.' };
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 80 || /[\s"'`\\;\r\n]/.test(trimmed)) {
    return { ok: false, error: 'فرمت preferred_warp_endpoint نامعتبر است.' };
  }

  let host = '';
  let portStr = '';

  if (trimmed.startsWith('[')) {
    const match = /^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/.exec(trimmed);
    if (!match) {
      return { ok: false, error: 'فرمت آدرس IPv6 برای preferred_warp_endpoint نامعتبر است.' };
    }
    host = match[1]!;
    portStr = match[2]!;
    if (!host.includes(':') || isDisallowedIpv6(host)) {
      return { ok: false, error: 'آدرس IPv6 خصوصی یا محلی مجاز نیست.' };
    }
  } else {
    const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3}):(\d{1,5})$/.exec(trimmed);
    if (!match) {
      return { ok: false, error: 'preferred_warp_endpoint باید در قالب IPv4:port معتبر باشد.' };
    }
    const octets = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return { ok: false, error: 'آدرس IPv4 در preferred_warp_endpoint نامعتبر است.' };
    }
    if (isDisallowedIpv4(octets)) {
      return { ok: false, error: 'آدرس‌های خصوصی یا محلی در preferred_warp_endpoint مجاز نیستند.' };
    }
    host = octets.join('.');
    portStr = match[5]!;
  }

  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: 'پورت preferred_warp_endpoint باید بین ۱ تا ۶۵۵۳۵ باشد.' };
  }

  const canonical = host.includes(':') ? `[${host}]:${port}` : `${host}:${port}`;
  return { ok: true, host, port, canonical };
}

function parseReservedTuple(raw: unknown): [number, number, number] {
  if (Array.isArray(raw) && raw.length >= 3) {
    return [
      Math.max(0, Math.min(255, Math.floor(Number(raw[0]) || 0))),
      Math.max(0, Math.min(255, Math.floor(Number(raw[1]) || 0))),
      Math.max(0, Math.min(255, Math.floor(Number(raw[2]) || 0))),
    ];
  }
  if (typeof raw === 'string' && raw.trim()) {
    const cleaned = raw.trim();
    try {
      const parsed = JSON.parse(cleaned) as unknown;
      if (Array.isArray(parsed) && parsed.length >= 3) {
        return parseReservedTuple(parsed);
      }
    } catch {
      const parts = cleaned.split(/[,\s]+/).map((s) => Number(s.trim()));
      if (parts.length >= 3 && parts.every((n) => Number.isFinite(n))) {
        return parseReservedTuple(parts);
      }
    }
  }
  return [0, 0, 0];
}

function parseLocalAddressList(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    const list = raw.map((x) => String(x || '').trim()).filter(Boolean);
    if (list.length > 0) return list;
  }
  if (typeof raw === 'string' && raw.trim()) {
    const list = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length > 0) return list;
  }
  return ['172.16.0.2/32'];
}

function parseEndpointHostPort(endpoint: string): { host: string; port: number } | null {
  const clean = String(endpoint || '').trim();
  if (!clean) return null;
  if (clean.startsWith('[')) {
    const idx = clean.indexOf(']:');
    if (idx === -1) return null;
    const host = clean.slice(1, idx);
    const port = Number(clean.slice(idx + 2));
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
    return { host, port };
  }
  const idx = clean.lastIndexOf(':');
  if (idx === -1) return null;
  const host = clean.slice(0, idx);
  const port = Number(clean.slice(idx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

/**
 * Resolves an active WARP credential bundle from:
 * 1. D1 `warp_accounts` table (if provisioned)
 * 2. Worker environment secrets (`WARP_PRIVATE_KEY`, etc.)
 * 3. Active D1 `wg_gaming_nodes` row (WireGuard fallback)
 */
export async function resolveActiveWarpAccount(
  env: Env,
  wgRows?: WgGamingNodeRow[]
): Promise<WarpAccountBundle | null> {
  // 1. Optional D1 `warp_accounts` table (supports both schema.sql columns and legacy aliases)
  try {
    const row = await env.DB.prepare(
      `SELECT *
       FROM warp_accounts
       WHERE is_active = 1
       ORDER BY id DESC
       LIMIT 1`
    ).first<{
      private_key?: string;
      public_key?: string;
      peer_public_key?: string;
      ipv4_address?: string;
      ipv6_address?: string;
      local_address?: string;
      reserved?: string;
    }>();
    if (row?.private_key && row.private_key.trim().length >= 32) {
      const addresses = row.local_address
        ? parseLocalAddressList(row.local_address)
        : [row.ipv4_address, row.ipv6_address]
            .map((v) => String(v || '').trim())
            .filter(Boolean);
      return {
        private_key: row.private_key.trim(),
        peer_public_key: (
          row.peer_public_key ||
          row.public_key ||
          WARP_DEFAULT_PEER_PUBLIC_KEY
        ).trim(),
        local_address: addresses.length > 0 ? addresses : ['172.16.0.2/32'],
        reserved: parseReservedTuple(row.reserved),
        mtu: 1280,
        source: 'warp_accounts',
      };
    }
  } catch {
    // Table is optional; fall through cleanly
  }

  // 2. Worker secret environment variables
  if (typeof env.WARP_PRIVATE_KEY === 'string' && env.WARP_PRIVATE_KEY.trim().length >= 32) {
    return {
      private_key: env.WARP_PRIVATE_KEY.trim(),
      peer_public_key: (env.WARP_PEER_PUBLIC_KEY || WARP_DEFAULT_PEER_PUBLIC_KEY).trim(),
      local_address: parseLocalAddressList(env.WARP_LOCAL_ADDRESS),
      reserved: parseReservedTuple(env.WARP_RESERVED_BYTES),
      mtu: 1280,
      source: 'env',
    };
  }

  // 3. Active WireGuard Gaming node from D1 `wg_gaming_nodes`
  const rows = wgRows ?? (await listWgGamingNodes(env.DB, true).catch(() => []));
  const activeWg = rows.find(
    (r) =>
      Number(r.is_active) === 1 &&
      typeof r.private_key_or_template === 'string' &&
      r.private_key_or_template.trim().length >= 32 &&
      typeof r.public_key === 'string' &&
      r.public_key.trim().length >= 32
  );
  if (activeWg) {
    return {
      private_key: activeWg.private_key_or_template.trim(),
      peer_public_key: activeWg.public_key.trim(),
      local_address: ['172.16.0.2/32'],
      reserved: [0, 0, 0],
      mtu: Math.max(1200, Math.min(1420, Number(activeWg.mtu) || 1280)),
      source: 'wg_gaming_nodes',
    };
  }

  return null;
}

function buildVerifiedNodeFromDonatedRow(row: DonatedOutboundRow): VerifiedGamingUdpNode | null {
  const proto = String(row.protocol || '').trim().toLowerCase();
  if (proto !== 'wireguard' && proto !== 'hysteria2' && proto !== 'tuic') {
    return null;
  }
  const jitter = Math.max(0, Math.round(Number(row.jitter_ms || 0)));
  const isTaggedGaming = Number(row.allow_gaming || 0) === 1;
  // Require either explicit harvester gaming qualification or low-jitter (<=20ms) UDP protocol
  if (!isTaggedGaming && jitter > 20) {
    return null;
  }
  const parsed = resolveValidatedOutboundFromRow(row, 'gamingUdpPool.ts');
  if (!parsed) return null;

  const region = String(row.country_code || 'XX').trim().toUpperCase().slice(0, 2) || 'XX';
  const server = String(row.server_address || parsed.server || '').trim();
  const port = Number(row.server_port || parsed.server_port || 0);
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) return null;

  const avgPing = Math.max(1, Math.round(Number(row.avg_latency_ms || row.latency_ms || 85)));
  return {
    id: `udp_${row.id}`,
    name: String(row.display_name || row.label || row.tag || `${region} ${proto.toUpperCase()}`),
    protocol: proto,
    region,
    endpoint: server.includes(':') ? `[${server}]:${port}` : `${server}:${port}`,
    server,
    server_port: port,
    avg_ping_ms: avgPing,
    jitter_ms: jitter,
    packet_loss_pct: 0,
    gaming_ready: true,
    source: 'harvested_udp',
    outbound: parsed as unknown as Record<string, unknown>,
  };
}

function buildVerifiedNodeFromWgRow(row: WgGamingNodeRow): VerifiedGamingUdpNode | null {
  const ep = parseEndpointHostPort(row.endpoint);
  if (!ep) return null;
  const region = String(row.region || 'DE').trim().toUpperCase().slice(0, 2) || 'DE';
  const mtu = Math.max(1200, Math.min(1420, Number(row.mtu) || 1280));
  return {
    id: `wg_${row.id}`,
    name: row.name,
    protocol: 'wireguard',
    region,
    endpoint: row.endpoint,
    server: ep.host,
    server_port: ep.port,
    avg_ping_ms: 58,
    jitter_ms: 4,
    packet_loss_pct: 0,
    gaming_ready: true,
    source: 'wg_gaming_nodes',
    outbound: {
      type: 'wireguard',
      tag: `Sentra Gaming ${row.name}`,
      server: ep.host,
      server_port: ep.port,
      local_address: ['10.7.0.2/32'],
      private_key: row.private_key_or_template,
      peer_public_key: row.public_key,
      mtu,
      udp_timeout: '5m',
    },
  };
}

function rankGamingUdpNodes(nodes: VerifiedGamingUdpNode[]): VerifiedGamingUdpNode[] {
  return [...nodes]
    .sort((a, b) => {
      const rankA = GAMING_PRIORITY_REGION_RANK[a.region] ?? 99;
      const rankB = GAMING_PRIORITY_REGION_RANK[b.region] ?? 99;
      const prioA = rankA < 99 ? 0 : 1;
      const prioB = rankB < 99 ? 0 : 1;
      if (prioA !== prioB) return prioA - prioB;

      const scoreA = a.avg_ping_ms + a.jitter_ms * 2 + a.packet_loss_pct * 20;
      const scoreB = b.avg_ping_ms + b.jitter_ms * 2 + b.packet_loss_pct * 20;
      if (scoreA !== scoreB) return scoreA - scoreB;
      return rankA - rankB;
    })
    .slice(0, MAX_GAMING_UDP_POOL_NODES);
}

/**
 * Loads up to 30 verified low-jitter UDP gaming nodes (`WireGuard`, `Hysteria2`, `TUIC v5`)
 * cached in Worker RAM + optional KV for 2 minutes.
 */
export async function getVerifiedGamingUdpPoolCached(
  env: Env,
  nowMs = Date.now()
): Promise<{ nodes: VerifiedGamingUdpNode[]; updatedAt: string; cacheHit: boolean; wgRows: WgGamingNodeRow[] }> {
  const wgRows = await listWgGamingNodes(env.DB, true).catch(() => []);

  if (memoryGamingUdpPoolCache && memoryGamingUdpPoolCache.expiresAtMs > nowMs) {
    return {
      nodes: memoryGamingUdpPoolCache.nodes,
      updatedAt: memoryGamingUdpPoolCache.updatedAt,
      cacheHit: true,
      wgRows,
    };
  }

  if (env.SENTRA_KV) {
    try {
      const kvCached = await env.SENTRA_KV.get<CachedGamingUdpPool>(GAMING_UDP_POOL_KV_KEY, 'json');
      if (kvCached && Array.isArray(kvCached.nodes) && kvCached.expiresAtMs > nowMs) {
        memoryGamingUdpPoolCache = kvCached;
        return {
          nodes: kvCached.nodes,
          updatedAt: kvCached.updatedAt,
          cacheHit: true,
          wgRows,
        };
      }
    } catch {
      // Ignore KV cache read error
    }
  }

  const collected: VerifiedGamingUdpNode[] = [];
  const seenEndpoints = new Set<string>();

  for (const wg of wgRows) {
    const item = buildVerifiedNodeFromWgRow(wg);
    if (item && !seenEndpoints.has(item.endpoint)) {
      seenEndpoints.add(item.endpoint);
      collected.push(item);
    }
  }

  try {
    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    for (const row of pool.donated || []) {
      const item = buildVerifiedNodeFromDonatedRow(row);
      if (item && !seenEndpoints.has(item.endpoint)) {
        seenEndpoints.add(item.endpoint);
        collected.push(item);
      }
    }
  } catch {
    // Preserve WG rows if active pool read fails
  }

  const ranked = rankGamingUdpNodes(collected);
  const updatedAt = new Date(nowMs).toISOString();
  const entry: CachedGamingUdpPool = {
    expiresAtMs: nowMs + GAMING_UDP_POOL_CACHE_TTL_MS,
    nodes: ranked,
    updatedAt,
  };
  memoryGamingUdpPoolCache = entry;

  if (env.SENTRA_KV) {
    await env.SENTRA_KV.put(GAMING_UDP_POOL_KV_KEY, JSON.stringify(entry), {
      expirationTtl: Math.ceil(GAMING_UDP_POOL_CACHE_TTL_MS / 1000),
    }).catch(() => {});
  }

  return { nodes: ranked, updatedAt, cacheHit: false, wgRows };
}

/**
 * GET /api/v1/gaming/udp-pool
 * Strictly authenticated paid subscribers only.
 * Returns remaining 20 GB Gaming WireGuard quota, top verified gaming_ready UDP nodes,
 * ready-to-scan active WARP credential bundle, and curated WARP endpoint hints.
 */
export async function handleGetGamingUdpPool(
  env: Env,
  sub: SubscriptionRow | null
): Promise<Response> {
  if (!sub) {
    return gamingPoolJson(
      {
        success: false,
        code: 'UNAUTHORIZED',
        error: 'احراز هویت اشتراک برای دریافت استخر گیمینگ الزامی است.',
      },
      401
    );
  }
  if (!isActivePaidSubscription(sub)) {
    return gamingPoolJson(
      {
        success: false,
        code: 'PAID_SUBSCRIPTION_REQUIRED',
        error: 'دسترسی به استخر گیمینگ UDP و اسکنر WARP مخصوص اشتراک جامع سنترا است.',
      },
      403
    );
  }

  const dualQuotas = resolveDualQuotaSnapshot(sub);
  const pool = await getVerifiedGamingUdpPoolCached(env);
  const warpAccount = await resolveActiveWarpAccount(env, pool.wgRows);

  // Strip raw private keys from public node summaries (WARP scan bundle stays isolated under `warp_account`)
  const publicNodes = pool.nodes.map((n) => ({
    id: n.id,
    name: n.name,
    protocol: n.protocol,
    region: n.region,
    endpoint: n.endpoint,
    server: n.server,
    server_port: n.server_port,
    avg_ping_ms: n.avg_ping_ms,
    jitter_ms: n.jitter_ms,
    packet_loss_pct: n.packet_loss_pct,
    gaming_ready: n.gaming_ready,
    source: n.source,
  }));

  return gamingPoolJson(
    {
      success: true,
      cached: pool.cacheHit,
      cache_ttl_sec: Math.round(GAMING_UDP_POOL_CACHE_TTL_MS / 1000),
      updated_at: pool.updatedAt,
      gaming_quota: {
        used_bytes: dualQuotas.gaming_wireguard.used_bytes,
        quota_bytes: dualQuotas.gaming_wireguard.quota_bytes,
        remaining_bytes: dualQuotas.gaming_wireguard.remaining_bytes,
        depleted: dualQuotas.gaming_wireguard.depleted,
      },
      udp_nodes: publicNodes,
      warp_account: warpAccount
        ? {
            private_key: warpAccount.private_key,
            peer_public_key: warpAccount.peer_public_key,
            local_address: warpAccount.local_address,
            reserved: warpAccount.reserved,
            mtu: warpAccount.mtu,
          }
        : null,
      warp_endpoint_hints: [...CURATED_WARP_ENDPOINT_HINTS],
    },
    200,
    {
      'X-Sentra-Gaming-Pool-Cache': pool.cacheHit ? 'HIT' : 'MISS',
    }
  );
}

/**
 * Builds a clean, low-jitter sing-box 1.12+/1.14+ gaming outbound:
 * - Zero TLS fragment or MUX overhead
 * - WireGuard: `mtu: 1280`, `udp_timeout: "5m"`, optional 3-byte `reserved`
 * - Hysteria2 / TUIC: `udp_timeout: "5m"`, TUIC `udp_relay_mode: "native"`
 */
export function buildLowJitterGamingOutbound(params: {
  preferredWarpEndpoint?: { host: string; port: number; canonical: string } | null;
  warpAccount?: WarpAccountBundle | null;
  selectedUdpNode?: VerifiedGamingUdpNode | null;
}): Record<string, unknown> | null {
  if (params.preferredWarpEndpoint && params.warpAccount) {
    const { host, port } = params.preferredWarpEndpoint;
    const warp = params.warpAccount;
    return {
      type: 'wireguard',
      tag: 'Sentra Gaming WARP',
      server: host,
      server_port: port,
      local_address: warp.local_address,
      private_key: warp.private_key,
      peer_public_key: warp.peer_public_key,
      reserved: warp.reserved,
      mtu: 1280,
      udp_timeout: '5m',
    };
  }

  if (params.selectedUdpNode) {
    const ob: Record<string, unknown> = { ...params.selectedUdpNode.outbound };
    delete ob.multiplex;
    if (ob.tls && typeof ob.tls === 'object' && !Array.isArray(ob.tls)) {
      const tlsCopy = { ...(ob.tls as Record<string, unknown>) };
      delete tlsCopy.fragment;
      delete tlsCopy.fragment_fallback_delay;
      delete tlsCopy.record_fragment;
      ob.tls = tlsCopy;
    }
    ob.tag = `Sentra Gaming ${params.selectedUdpNode.region}`;
    ob.udp_timeout = '5m';
    if (params.selectedUdpNode.protocol === 'wireguard') {
      ob.mtu = 1280;
    } else if (params.selectedUdpNode.protocol === 'tuic') {
      ob.udp_relay_mode = 'native';
      ob.congestion_control = ob.congestion_control || 'bbr';
    }
    return ob;
  }

  return null;
}

/**
 * Injects a compiled low-jitter gaming outbound into a sing-box 1.14+ config,
 * ensures TUN `mtu: 1280` + `endpoint_independent_nat: true`, and prioritizes
 * the gaming outbound inside `Sentra Select` & `gaming` selector groups.
 */
export function applyLowJitterGamingOutboundToConfig(
  config: Record<string, unknown>,
  gamingOutbound: Record<string, unknown>
): Record<string, unknown> {
  const next: Record<string, unknown> = { ...config };
  const tag = String(gamingOutbound.tag || 'Sentra Gaming WARP');

  // 1. Ensure TUN inbound uses low-jitter MTU 1280 + endpoint_independent_nat
  if (Array.isArray(next.inbounds)) {
    next.inbounds = next.inbounds.map((inb) => {
      if (inb && typeof inb === 'object' && (inb as Record<string, unknown>).type === 'tun') {
        return {
          ...(inb as Record<string, unknown>),
          mtu: 1280,
          endpoint_independent_nat: true,
        };
      }
      return inb;
    });
  }

  // 2. Insert/replace gaming outbound & pin it as default in selector/gaming groups
  const existingOutbounds = Array.isArray(next.outbounds)
    ? [...(next.outbounds as Array<Record<string, unknown>>)]
    : [];

  const filtered = existingOutbounds.filter((o) => o && o.tag !== tag);
  const updatedOutbounds = filtered.map((o) => {
    if (!o || typeof o !== 'object') return o;
    const oType = String(o.type || '');
    const oTag = String(o.tag || '');
    if (oType === 'selector' && (oTag === 'Sentra Select' || oTag === 'gaming')) {
      const list = Array.isArray(o.outbounds) ? (o.outbounds as string[]) : [];
      const merged = [tag, ...list.filter((item) => item !== tag)];
      return {
        ...o,
        outbounds: merged,
        default: tag,
      };
    }
    return o;
  });

  // Insert right after selectors or at end before direct
  const directIdx = updatedOutbounds.findIndex((o) => o?.tag === 'direct');
  if (directIdx >= 0) {
    updatedOutbounds.splice(directIdx, 0, gamingOutbound);
  } else {
    updatedOutbounds.push(gamingOutbound);
  }

  next.outbounds = updatedOutbounds;
  return next;
}
