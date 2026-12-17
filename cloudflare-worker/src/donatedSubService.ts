import {
  buildSingboxGameRoutingRules,
  resolvePreferredDomesticDnsForIsp,
} from '../../shared/intelligenceCatalog.js';
import {
  computeAdminUsageSummary,
  createDonatedPanel,
  createProvisionedAccount,
  deleteDonatedPanel,
  getActiveProvisionedAccountForUser,
  getDonatedPanelById,
  getProvisionedAccountBySubToken,
  getUsageTierBySlug,
  GIB_BYTES,
  listDonatedPanels,
  parseBoundDeviceIds,
  selectHealthiestActiveDonatedPanel,
  updateDonatedPanelHealth,
  updateProvisionedAccountBoundDevices,
  updateProvisionedAccountUsage,
  type DonatedPanelRow,
  type ProvisionedAccountRow,
  type ProvisionedAccountStatus,
  type UsageTierRow,
  type UsageTierSlug,
} from './donatedPanelStore.ts';
import { encodeBase64Utf8 } from './iosV2Box.ts';
import {
  createPanelAdapter,
  detectPanelType,
  parseHiddifyAdminUrl,
} from './panelAdapters.ts';
import {
  decryptPanelCredentials,
  encryptPanelCredentials,
  generateProvisionedSubToken,
  redactPanelSecrets,
  resolvePanelVaultKey,
  type DonatedPanelCredentials,
} from './panelVault.ts';
import {
  constantTimeEquals,
  extractBearerOrHeaderSecret,
  validateExternalHttpsUrl,
} from './security.ts';
import {
  buildValidatedCoreNode,
  buildValidatedSubscriptionNode,
  isValidProxyUri,
} from './subscriptionFormatter.ts';
import {
  createUniqueTagAllocator,
  renameOutboundNonDestructively,
} from './nodeRenamer.ts';
import { PUBLIC_NODES_MAX_CAP } from './nodeFilters.ts';
import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import { getCachedActiveNodesPool, invalidateNodesCache } from './workerCache.ts';
import { rebuildNodesSnapshot } from './snapshot.ts';
import type { Env } from './types.ts';
import { flushNodeAndSubCachesUpstash, upstashGetJson, upstashSetJson } from './upstash.ts';

const USAGE_STALE_WINDOW_MS = 5 * 60 * 1000;
const REMOTE_SUB_CACHE_TTL_SEC = 120;
const USAGE_CACHE_TTL_SEC = 300;
const IR_DIRECT_SUFFIXES = [
  '.ir',
  '.shaparak.ir',
  '.bankmellat.ir',
  '.bmi.ir',
  '.saderat.ir',
  '.snapp.ir',
  '.digikala.com',
  '.divar.ir',
  '.aparat.com',
  '.filimo.com',
  '.torob.com',
];

export interface LiveTierUsageSnapshot {
  tier_slug: UsageTierSlug;
  tier_display_name: string;
  used_upload_bytes: number;
  used_download_bytes: number;
  used_bytes: number;
  quota_bytes: number;
  remaining_bytes: number;
  percent_used: number;
  expire_at: string;
  active_devices_count: number;
  max_devices: number;
  status: ProvisionedAccountStatus;
  last_synced_at: string | null;
}

export function buildTierUsageSnapshot(
  account: ProvisionedAccountRow,
  tier?: UsageTierRow | null
): LiveTierUsageSnapshot {
  const up = Math.max(0, Number(account.used_upload_bytes) || 0);
  const down = Math.max(0, Number(account.used_download_bytes) || 0);
  const used = up + down;
  const quota = Math.max(1, Number(account.quota_bytes) || GIB_BYTES);
  const remaining = Math.max(0, quota - used);
  const percentUsed = Math.min(100, Math.round((used / quota) * 10000) / 100);
  const devices = parseBoundDeviceIds(account.bound_device_ids_json);

  return {
    tier_slug: account.tier_slug,
    tier_display_name: tier?.display_name || account.tier_slug,
    used_upload_bytes: up,
    used_download_bytes: down,
    used_bytes: used,
    quota_bytes: quota,
    remaining_bytes: remaining,
    percent_used: percentUsed,
    expire_at: account.expire_at,
    active_devices_count: devices.length,
    max_devices: Math.min(3, Math.max(1, Number(account.max_devices) || 3)),
    status: account.status,
    last_synced_at: account.last_synced_at,
  };
}

export function isUsageSyncStale(lastSyncedAt: string | null | undefined, nowMs = Date.now()): boolean {
  if (!lastSyncedAt) return true;
  const parsed = Date.parse(lastSyncedAt);
  if (!Number.isFinite(parsed)) return true;
  return nowMs - parsed > USAGE_STALE_WINDOW_MS;
}

/**
 * Polls real byte counters from the donated panel API when an account is stale (> 5 min)
 * or `force=true`, persists the updated counters to Turso/D1 & Upstash Redis, and transitions
 * accounts whose total usage meets/exceeds `quota_bytes` to `quota_exceeded`.
 */
export async function syncProvisionedAccountUsageIfStale(
  env: Env,
  account: ProvisionedAccountRow,
  opts?: { force?: boolean }
): Promise<ProvisionedAccountRow> {
  if (!opts?.force && !isUsageSyncStale(account.last_synced_at)) {
    return account;
  }

  const panel = await getDonatedPanelById(env, account.panel_id);
  if (!panel || panel.status === 'paused') {
    return account;
  }

  try {
    const vaultKey = resolvePanelVaultKey(env);
    const creds = await decryptPanelCredentials(panel.encrypted_credentials, vaultKey);
    const adapter = createPanelAdapter(panel.panel_type, panel.base_url, creds);
    const usage = await adapter.getUserUsage(account.remote_username_or_uuid);

    const up = Math.max(0, Math.floor(usage.uploadBytes));
    const down = Math.max(0, Math.floor(usage.downloadBytes));
    const total = up + down;
    const expireAt = usage.expireAt || account.expire_at;
    const expireMs = Date.parse(expireAt);
    const nowMs = Date.now();

    let nextStatus: ProvisionedAccountStatus = account.status;
    if (account.status !== 'revoked') {
      if (account.quota_bytes > 0 && total >= account.quota_bytes) {
        nextStatus = 'quota_exceeded';
      } else if (Number.isFinite(expireMs) && expireMs <= nowMs) {
        nextStatus = 'expired';
      } else if (!usage.active) {
        nextStatus = 'revoked';
      } else {
        nextStatus = 'active';
      }
    }

    const syncedAt = new Date(nowMs).toISOString();
    await updateProvisionedAccountUsage(env, account.id, {
      used_upload_bytes: up,
      used_download_bytes: down,
      status: nextStatus,
      expire_at: expireAt,
      last_synced_at: syncedAt,
    });

    const updated: ProvisionedAccountRow = {
      ...account,
      used_upload_bytes: up,
      used_download_bytes: down,
      status: nextStatus,
      expire_at: expireAt,
      last_synced_at: syncedAt,
    };

    await upstashSetJson(
      env,
      `cache:prov:usage:${account.sub_token}`,
      {
        used_upload_bytes: up,
        used_download_bytes: down,
        quota_bytes: updated.quota_bytes,
        status: nextStatus,
        expire_at: expireAt,
        last_synced_at: syncedAt,
      },
      USAGE_CACHE_TTL_SEC
    );

    return updated;
  } catch {
    // Preserve last known counters cleanly if upstream panel is momentarily unreachable
    return account;
  }
}

export function extractSubClientDeviceId(request: Request): string | null {
  const raw =
    request.headers.get('X-Sentra-Device-ID') ||
    request.headers.get('X-Device-ID') ||
    request.headers.get('X-Hiddify-Device-ID') ||
    request.headers.get('X-HWID') ||
    request.headers.get('X-Device-Fingerprint') ||
    '';
  const cleaned = raw.trim().slice(0, 128);
  return cleaned.length >= 3 ? cleaned : null;
}

/**
 * Enforces the strict 3-device slot limit per `provisioned_accounts` row in Turso/D1 & Upstash.
 */
export async function enforceProvisionedDeviceLimit(
  env: Env,
  account: ProvisionedAccountRow,
  deviceId: string | null
): Promise<
  | { allowed: true; boundDevices: string[] }
  | { allowed: false; boundDevices: string[]; maxDevices: number }
> {
  const maxDevices = Math.min(3, Math.max(1, Number(account.max_devices) || 3));
  const existing = parseBoundDeviceIds(account.bound_device_ids_json);
  if (!deviceId) {
    return { allowed: true, boundDevices: existing };
  }
  if (existing.includes(deviceId)) {
    return { allowed: true, boundDevices: existing };
  }
  if (existing.length >= maxDevices) {
    return { allowed: false, boundDevices: existing, maxDevices };
  }
  const updated = [...existing, deviceId];
  await updateProvisionedAccountBoundDevices(env, account.id, updated);
  await upstashSetJson(env, `cache:prov:devices:${account.id}`, updated, 3600);
  return { allowed: true, boundDevices: updated };
}

/**
 * Parses a single proxy URI (`vless://`, `trojan://`, `vmess://`, `hysteria2://`, `ss://`)
 * into a clean sing-box 1.12+/1.14+ outbound object.
 */
export function parseProxyUriToSingboxOutbound(
  rawUri: string,
  index: number
): Record<string, unknown> | null {
  const trimmed = String(rawUri || '').trim();
  if (!isValidProxyUri(trimmed)) return null;

  if (/^vmess:\/\//i.test(trimmed)) {
    try {
      const hashIdx = trimmed.indexOf('#');
      const body = (hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed).slice('vmess://'.length);
      const clean = body.replace(/-/g, '+').replace(/_/g, '/');
      const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
      const v = JSON.parse(atob(clean + pad)) as Record<string, unknown>;
      const tag = String(v.ps || `Sentra Node #${index + 1}`).trim() || `Sentra Node #${index + 1}`;
      const outbound: Record<string, unknown> = {
        type: 'vmess',
        tag,
        server: String(v.add),
        server_port: Number(v.port),
        uuid: String(v.id),
        security: String(v.scy || 'auto'),
        alter_id: Number(v.aid || 0),
      };
      if (String(v.tls || '').toLowerCase() === 'tls') {
        outbound.tls = {
          enabled: true,
          server_name: String(v.sni || v.host || v.add),
          utls: { enabled: true, fingerprint: String(v.fp || 'chrome') },
        };
      }
      if (String(v.net || '').toLowerCase() === 'ws') {
        outbound.transport = {
          type: 'ws',
          path: String(v.path || '/'),
          ...(v.host ? { headers: { Host: String(v.host) } } : {}),
        };
      }
      return outbound;
    } catch {
      return null;
    }
  }

  const schemeMatch = /^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i.exec(trimmed);
  if (!schemeMatch) return null;
  const scheme = schemeMatch[1].toLowerCase();

  try {
    const parsed = new URL(trimmed.replace(/^(vless|trojan|hy2|hysteria2|tuic|ss):\/\//i, 'http://'));
    const rawTag = parsed.hash ? decodeURIComponent(parsed.hash.slice(1)).trim() : '';
    const tag = rawTag || `Sentra Node #${index + 1}`;
    const server = parsed.hostname.replace(/^\[|\]$/g, '');
    const port = Number(parsed.port);
    const params = parsed.searchParams;
    const sni = (params.get('sni') || params.get('peer') || '').trim();
    const fp = (params.get('fp') || 'chrome').trim();
    const security = (params.get('security') || '').trim().toLowerCase();
    const netType = (params.get('type') || 'tcp').trim().toLowerCase();

    const transport: Record<string, unknown> | undefined =
      netType === 'ws'
        ? {
            type: 'ws',
            path: params.get('path') || '/',
            ...(params.get('host') ? { headers: { Host: params.get('host') } } : {}),
          }
        : netType === 'grpc'
        ? {
            type: 'grpc',
            service_name: params.get('serviceName') || '',
          }
        : undefined;

    if (scheme === 'vless') {
      const outbound: Record<string, unknown> = {
        type: 'vless',
        tag,
        server,
        server_port: port,
        uuid: decodeURIComponent(parsed.username),
      };
      const flow = (params.get('flow') || '').trim();
      if (flow) outbound.flow = flow;
      if (security === 'reality') {
        outbound.tls = {
          enabled: true,
          server_name: sni || server,
          utls: { enabled: true, fingerprint: fp },
          reality: {
            enabled: true,
            public_key: (params.get('pbk') || '').trim(),
            short_id: (params.get('sid') || '').trim(),
          },
        };
      } else if (security === 'tls') {
        outbound.tls = {
          enabled: true,
          server_name: sni || server,
          utls: { enabled: true, fingerprint: fp },
        };
      }
      if (transport) outbound.transport = transport;
      return outbound;
    }

    if (scheme === 'trojan') {
      const outbound: Record<string, unknown> = {
        type: 'trojan',
        tag,
        server,
        server_port: port,
        password: decodeURIComponent(parsed.username),
        tls: {
          enabled: security !== 'none',
          server_name: sni || server,
          utls: { enabled: true, fingerprint: fp },
        },
      };
      if (transport) outbound.transport = transport;
      return outbound;
    }

    if (scheme === 'hy2' || scheme === 'hysteria2') {
      const outbound: Record<string, unknown> = {
        type: 'hysteria2',
        tag,
        server,
        server_port: port,
        password: decodeURIComponent(parsed.username),
        tls: {
          enabled: true,
          server_name: sni || server,
          ...(params.get('insecure') === '1' ? { insecure: true } : {}),
        },
      };
      const obfs = (params.get('obfs') || '').trim();
      if (obfs) {
        outbound.obfs = {
          type: obfs,
          password: params.get('obfs-password') || '',
        };
      }
      return outbound;
    }

    if (scheme === 'tuic') {
      return {
        type: 'tuic',
        tag,
        server,
        server_port: port,
        uuid: decodeURIComponent(parsed.username),
        password: decodeURIComponent(parsed.password),
        congestion_control: params.get('congestion_control') || 'bbr',
        udp_relay_mode: params.get('udp_relay_mode') || 'native',
        tls: {
          enabled: true,
          server_name: sni || server,
        },
      };
    }

    if (scheme === 'ss') {
      const decoded = atob(decodeURIComponent(parsed.username));
      const colonIdx = decoded.indexOf(':');
      if (colonIdx <= 0) return null;
      return {
        type: 'shadowsocks',
        tag,
        server,
        server_port: port,
        method: decoded.slice(0, colonIdx),
        password: decoded.slice(colonIdx + 1),
      };
    }
  } catch {
    return null;
  }
  return null;
}

function decodeUpstreamSubscriptionPayload(rawBody: string): {
  uris: string[];
  outbounds: Record<string, unknown>[];
} {
  const trimmed = String(rawBody || '').trim();
  if (!trimmed) return { uris: [], outbounds: [] };

  // 1. Check if upstream already returned a sing-box JSON config
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed) as { outbounds?: unknown[] };
      if (Array.isArray(parsed.outbounds)) {
        const concrete = parsed.outbounds.filter(
          (o): o is Record<string, unknown> =>
            Boolean(
              o &&
                typeof o === 'object' &&
                !['selector', 'urltest', 'direct', 'block', 'dns'].includes(
                  String((o as Record<string, unknown>).type || '').toLowerCase()
                )
            )
        );
        return { uris: [], outbounds: concrete };
      }
    } catch {
      // fall through to URI decoding
    }
  }

  // 2. Decode Base64 if payload doesn't contain raw scheme prefixes
  let text = trimmed;
  if (!/^(?:vless|vmess|trojan|hy2|hysteria2|tuic|ss):\/\//im.test(trimmed)) {
    try {
      const compact = trimmed.replace(/\s+/g, '');
      const decoded = atob(compact);
      if (/(?:vless|vmess|trojan|hy2|hysteria2|tuic|ss):\/\//i.test(decoded)) {
        text = decoded;
      }
    } catch {
      // treat as plain text
    }
  }

  const uris = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => isValidProxyUri(line));

  const outbounds: Record<string, unknown>[] = [];
  const usedTags = new Set<string>();
  for (let i = 0; i < uris.length; i += 1) {
    const ob = parseProxyUriToSingboxOutbound(uris[i], i);
    if (!ob) continue;
    let tag = String(ob.tag || `Sentra Node #${i + 1}`);
    if (usedTags.has(tag)) tag = `${tag} #${i + 1}`;
    usedTags.add(tag);
    ob.tag = tag;
    outbounds.push(ob);
  }
  return { uris, outbounds };
}

export async function fetchProvisionedAccountNodes(
  env: Env,
  account: ProvisionedAccountRow
): Promise<{ uris: string[]; outbounds: Record<string, unknown>[] }> {
  const cacheKey = `cache:prov:nodes:${account.sub_token}`;
  const cached = await upstashGetJson<{ uris: string[]; outbounds: Record<string, unknown>[] }>(
    env,
    cacheKey
  );
  if (cached && (cached.uris.length > 0 || cached.outbounds.length > 0)) {
    return cached;
  }

  if (!account.remote_sub_url) {
    return { uris: [], outbounds: [] };
  }

  try {
    const validatedUrl = validateExternalHttpsUrl(account.remote_sub_url);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8500);
    try {
      const resp = await fetch(validatedUrl.toString(), {
        method: 'GET',
        headers: { 'User-Agent': 'V2RayN/6.0' },
        redirect: 'manual',
        signal: controller.signal,
      });
      if (!resp.ok) return { uris: [], outbounds: [] };
      const body = await resp.text();
      const decoded = decodeUpstreamSubscriptionPayload(body);
      if (decoded.uris.length > 0 || decoded.outbounds.length > 0) {
        await upstashSetJson(env, cacheKey, decoded, REMOTE_SUB_CACHE_TTL_SEC);
      }
      return decoded;
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return { uris: [], outbounds: [] };
  }
}

export async function mergePanelAndRepositoryNodes(
  env: Env,
  panelNodes: { uris: string[]; outbounds: Record<string, unknown>[] },
  maxRepoNodes: number = PUBLIC_NODES_MAX_CAP
): Promise<{ uris: string[]; outbounds: Record<string, unknown>[] }> {
  const uris = [...panelNodes.uris];
  const outbounds = [...panelNodes.outbounds];

  const seenEndpoints = new Set<string>();
  const reservedTags: string[] = [];
  for (const ob of outbounds) {
    const t = String(ob.type || '').toLowerCase();
    const s = String(ob.server || '').toLowerCase();
    const p = Number(ob.server_port || 0);
    if (t && s && p > 0) seenEndpoints.add(`${t}|${s}|${p}`);
    if (typeof ob.tag === 'string' && ob.tag.trim()) {
      reservedTags.push(ob.tag.trim());
    }
  }

  let pool;
  try {
    pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
  } catch {
    return { uris, outbounds };
  }

  const sortedDonated = [...pool.donated].sort((a, b) => {
    const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
    const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
    if (scoreB !== scoreA) return scoreB - scoreA;
    return (Number(a.latency_ms) || 9999) - (Number(b.latency_ms) || 9999);
  });

  const tagAllocator = createUniqueTagAllocator([
    'SentraVPN',
    'Sentra Auto',
    'Sentra Game',
    'direct',
    ...reservedTags,
  ]);

  let added = 0;
  for (const row of sortedDonated) {
    if (added >= maxRepoNodes) break;
    const epKey = `${String(row.protocol || '').toLowerCase()}|${String(row.server_address || '').toLowerCase()}|${Number(row.server_port || 0)}`;
    if (seenEndpoints.has(epKey)) continue;
    const label = tagAllocator.reserveForNode({
      displayName: row.display_name,
      countryCode: row.country_code,
      countryName: row.country_name,
    })!;
    const valid = buildValidatedSubscriptionNode(row, label);
    if (!valid) continue;
    seenEndpoints.add(epKey);
    uris.push(valid.uri);
    if (valid.outbound) {
      outbounds.push(renameOutboundNonDestructively(valid.outbound, label));
    } else {
      const parsedOb = parseProxyUriToSingboxOutbound(valid.uri, outbounds.length);
      if (parsedOb) {
        parsedOb.tag = label;
        outbounds.push(parsedOb);
      }
    }
    added += 1;
  }

  for (const ob of pool.core) {
    if (added >= maxRepoNodes) break;
    if (ob.is_active === 0 || ob.server_address === '127.0.0.1') continue;
    const epKey = `${String(ob.protocol || '').toLowerCase()}|${String(ob.server_address || '').toLowerCase()}|${Number(ob.server_port || 0)}`;
    if (seenEndpoints.has(epKey)) continue;
    const label = tagAllocator.reserveForNode({
      countryCode: ob.country_code,
      countryName: null,
    })!;
    const validCore = buildValidatedCoreNode(ob, label);
    if (!validCore) continue;
    seenEndpoints.add(epKey);
    uris.push(validCore.uri);
    if (validCore.outbound) {
      outbounds.push(renameOutboundNonDestructively(validCore.outbound, label));
    }
    added += 1;
  }

  return { uris, outbounds };
}

export function buildTieredSingboxProfile(
  concreteOutbounds: Record<string, unknown>[],
  tier: UsageTierRow,
  ispId?: string | null
): Record<string, unknown> {
  const tags = concreteOutbounds
    .map((o) => String(o.tag || '').trim())
    .filter(Boolean);
  const effectiveOutbounds =
    tags.length > 0
      ? concreteOutbounds
      : [{ type: 'direct', tag: 'Sentra Fallback Direct' }];
  const effectiveTags = tags.length > 0 ? tags : ['Sentra Fallback Direct'];

  const isGaming = tier.routing_profile === 'low_jitter_game' || tier.slug === 'gaming';
  const domesticDns = resolvePreferredDomesticDnsForIsp(ispId || undefined);

  const outbounds: Record<string, unknown>[] = [
    {
      type: 'selector',
      tag: 'SentraVPN',
      outbounds: isGaming
        ? ['Sentra Game', 'Sentra Auto', ...effectiveTags, 'direct']
        : ['Sentra Auto', ...effectiveTags, 'direct'],
      default: isGaming ? 'Sentra Game' : 'Sentra Auto',
    },
    {
      type: 'urltest',
      tag: 'Sentra Auto',
      outbounds: effectiveTags,
      url: 'https://www.gstatic.com/generate_204',
      interval: tier.routing_profile === 'high_throughput' ? '3m' : '2m',
      tolerance: isGaming ? 15 : 60,
      interrupt_exist_connections: false,
    },
  ];

  if (isGaming) {
    outbounds.push({
      type: 'urltest',
      tag: 'Sentra Game',
      outbounds: effectiveTags,
      url: 'https://www.gstatic.com/generate_204',
      interval: '1m',
      tolerance: 15,
      interrupt_exist_connections: false,
    });
  }

  outbounds.push(...effectiveOutbounds, { type: 'direct', tag: 'direct' });

  const routeRules: Record<string, unknown>[] = [
    { action: 'sniff', timeout: '300ms' },
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
    { domain_suffix: IR_DIRECT_SUFFIXES, outbound: 'direct' },
  ];

  if (isGaming) {
    routeRules.push(...buildSingboxGameRoutingRules('Sentra Game'));
  }

  routeRules.push(
    { clash_mode: 'Direct', outbound: 'direct' },
    { clash_mode: 'Global', outbound: 'SentraVPN' }
  );

  return {
    log: { level: 'warn', timestamp: true },
    dns: {
      servers: [
        {
          type: 'https',
          tag: 'dns-remote',
          server: '1.1.1.1',
          server_port: 443,
          path: '/dns-query',
          detour: 'SentraVPN',
        },
        {
          type: 'https',
          tag: 'dns-remote-quad9',
          server: '9.9.9.9',
          server_port: 443,
          path: '/dns-query',
          detour: 'SentraVPN',
        },
        {
          type: 'udp',
          tag: 'dns-direct',
          server: domesticDns,
          server_port: 53,
        },
        {
          type: 'local',
          tag: 'dns-local',
        },
      ],
      rules: [
        { domain_suffix: IR_DIRECT_SUFFIXES, server: 'dns-direct' },
        { clash_mode: 'Direct', server: 'dns-direct' },
      ],
      final: 'dns-remote',
      strategy: isGaming ? 'ipv4_only' : 'prefer_ipv4',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        address: ['172.19.0.1/30'],
        mtu: isGaming ? 1380 : 1400,
        auto_route: true,
        strict_route: true,
        stack: 'system',
      },
    ],
    outbounds,
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-direct',
      rules: routeRules,
      final: 'SentraVPN',
    },
  };
}

export function buildProvisionedSubscriptionHeaders(params: {
  account: ProvisionedAccountRow;
  tier: UsageTierRow;
  isSingbox: boolean;
}): Record<string, string> {
  const up = Math.max(0, Math.floor(params.account.used_upload_bytes || 0));
  const down = Math.max(0, Math.floor(params.account.used_download_bytes || 0));
  const total = Math.max(0, Math.floor(params.account.quota_bytes || 0));
  const expireMs = Date.parse(params.account.expire_at);
  const expireUnix = Number.isFinite(expireMs) && expireMs > 0 ? Math.floor(expireMs / 1000) : 0;

  const title = `SentraVPN - ${params.tier.display_name}`;
  const ext = params.isSingbox ? 'json' : 'txt';
  return {
    'Subscription-Userinfo': `upload=${up}; download=${down}; total=${total}; expire=${expireUnix}`,
    'Profile-Title': `base64:${encodeBase64Utf8(title)}`,
    'Profile-Update-Interval': '1',
    'Content-Disposition': `attachment; filename="SentraVPN-${params.tier.slug}.${ext}"`,
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    'Content-Type': params.isSingbox
      ? 'application/json; charset=utf-8'
      : 'text/plain; charset=utf-8',
  };
}

export function shouldReturnSingboxForProvisionedSub(request: Request, url: URL): boolean {
  const fmt = (url.searchParams.get('format') || '').trim().toLowerCase();
  if (fmt === 'singbox' || fmt === 'sing-box' || fmt === 'hiddify' || fmt === 'json') {
    return true;
  }
  if (fmt === 'base64' || fmt === 'v2ray' || fmt === 'raw') {
    return false;
  }
  const ua = request.headers.get('User-Agent') || '';
  return /sing-box|singbox|\bSFI\b|\bSFM\b|\bSFA\b|Hiddify/i.test(ua);
}

/**
 * Handles `GET /sub/:sub_token` for accounts provisioned on donated multi-panels.
 * Returns `null` if `sub_token` does not belong to `provisioned_accounts` so legacy `/sub/:code`
 * routes continue working untouched.
 */
export async function tryHandleProvisionedSubRequest(
  request: Request,
  url: URL,
  env: Env,
  rawToken: string
): Promise<Response | null> {
  if (!rawToken || !rawToken.startsWith('sp_')) return null;
  const initialAccount = await getProvisionedAccountBySubToken(env, rawToken);
  if (!initialAccount) return null;

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response(
      JSON.stringify({ success: false, code: 'METHOD_NOT_ALLOWED', error: 'Only GET is supported.' }),
      { status: 405, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  // On-demand sync from donated panel whenever usage is stale (> 5 minutes)
  const account = await syncProvisionedAccountUsageIfStale(env, initialAccount);
  const tier =
    (await getUsageTierBySlug(env, account.tier_slug)) || {
      id: 0,
      slug: account.tier_slug,
      display_name: account.tier_slug,
      quota_gb: Math.max(1, Math.round(account.quota_bytes / GIB_BYTES)),
      duration_days: 30,
      max_devices: 3,
      routing_profile: account.tier_slug === 'gaming' ? 'low_jitter_game' : 'direct_ir',
    };

  const expireMs = Date.parse(account.expire_at);
  const totalUsed = (account.used_upload_bytes || 0) + (account.used_download_bytes || 0);

  if (account.status === 'revoked') {
    return new Response(
      JSON.stringify({
        success: false,
        code: 'ACCOUNT_REVOKED',
        error: 'This subscription has been revoked.',
      }),
      { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  if (
    account.status === 'quota_exceeded' ||
    (account.quota_bytes > 0 && totalUsed >= account.quota_bytes)
  ) {
    if (account.status !== 'quota_exceeded') {
      await updateProvisionedAccountUsage(env, account.id, {
        used_upload_bytes: account.used_upload_bytes,
        used_download_bytes: account.used_download_bytes,
        status: 'quota_exceeded',
      });
    }
    return new Response(
      JSON.stringify({
        success: false,
        code: 'QUOTA_EXCEEDED',
        error: 'Data quota exceeded. Please renew or upgrade your tier.',
        usage: buildTierUsageSnapshot({ ...account, status: 'quota_exceeded' }, tier),
      }),
      { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  if (account.status === 'expired' || (Number.isFinite(expireMs) && expireMs <= Date.now())) {
    return new Response(
      JSON.stringify({
        success: false,
        code: 'SUBSCRIPTION_EXPIRED',
        error: 'Subscription expired.',
      }),
      { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  // Enforce 3-device cap in SentraVPN control plane
  const deviceId = extractSubClientDeviceId(request);
  const devCheck = await enforceProvisionedDeviceLimit(env, account, deviceId);
  if (!devCheck.allowed) {
    return new Response(
      JSON.stringify({
        success: false,
        code: 'MAX_DEVICES_REACHED',
        error: `Maximum ${devCheck.maxDevices} concurrent devices allowed per account.`,
        active_devices_count: devCheck.boundDevices.length,
        max_devices: devCheck.maxDevices,
      }),
      { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  const fetchedPanel = await fetchProvisionedAccountNodes(env, account);
  const mergedNodes = await mergePanelAndRepositoryNodes(env, fetchedPanel);
  const isSingbox = shouldReturnSingboxForProvisionedSub(request, url);
  const headers = buildProvisionedSubscriptionHeaders({ account, tier, isSingbox });

  if (isSingbox) {
    const profile = buildTieredSingboxProfile(
      mergedNodes.outbounds,
      tier,
      url.searchParams.get('isp')
    );
    const body = JSON.stringify(profile, null, 2);
    return new Response(request.method === 'HEAD' ? null : body, { status: 200, headers });
  }

  const base64Body = encodeBase64Utf8(mergedNodes.uris.join('\n'));
  return new Response(request.method === 'HEAD' ? null : base64Body, { status: 200, headers });
}

/**
 * Provisions a new dedicated 3-device tiered account on the healthiest active donated panel.
 */
export async function provisionUserOnBestDonatedPanel(
  env: Env,
  params: {
    sentraUserId: string;
    tierSlug: UsageTierSlug;
    publicBaseUrl?: string;
  }
): Promise<{
  account: ProvisionedAccountRow;
  tier: UsageTierRow;
  panelType: string;
  subUrl: string;
  reused: boolean;
}> {
  const tier = await getUsageTierBySlug(env, params.tierSlug);
  if (!tier) {
    throw new Error(`Unknown usage tier: ${params.tierSlug}`);
  }

  const baseOrigin = (params.publicBaseUrl || env.PUBLIC_BASE_URL || 'https://api.sentravpn.ir')
    .trim()
    .replace(/\/+$/, '');

  // Reuse an active non-expired, non-depleted account for the same user & tier if present
  const existing = await getActiveProvisionedAccountForUser(
    env,
    params.sentraUserId,
    params.tierSlug
  );
  if (existing) {
    const synced = await syncProvisionedAccountUsageIfStale(env, existing);
    const expMs = Date.parse(synced.expire_at);
    if (
      synced.status === 'active' &&
      (!Number.isFinite(expMs) || expMs > Date.now()) &&
      synced.used_upload_bytes + synced.used_download_bytes < synced.quota_bytes
    ) {
      const panel = await getDonatedPanelById(env, synced.panel_id);
      return {
        account: synced,
        tier,
        panelType: panel?.panel_type || 'panel',
        subUrl: `${baseOrigin}/sub/${synced.sub_token}`,
        reused: true,
      };
    }
  }

  const panel = await selectHealthiestActiveDonatedPanel(env);
  if (!panel) {
    throw new Error('No active donated VPN panels are available right now.');
  }

  const vaultKey = resolvePanelVaultKey(env);
  const creds = await decryptPanelCredentials(panel.encrypted_credentials, vaultKey);
  const adapter = createPanelAdapter(panel.panel_type, panel.base_url, creds);

  let provisioned;
  try {
    provisioned = await adapter.provisionUser({
      sentraUserId: params.sentraUserId,
      tierSlug: tier.slug,
      tierQuotaGB: tier.quota_gb,
      durationDays: tier.duration_days,
      maxDevices: 3,
    });
  } catch (err) {
    await updateDonatedPanelHealth(env, panel.id, { status: 'offline' });
    throw err;
  }

  const subToken = generateProvisionedSubToken();
  const account = await createProvisionedAccount(env, {
    panel_id: panel.id,
    sentra_user_id: params.sentraUserId,
    tier_slug: tier.slug,
    sub_token: subToken,
    remote_username_or_uuid: provisioned.remoteId,
    remote_sub_url: provisioned.remoteSubUrl,
    max_devices: 3,
    quota_bytes: provisioned.quotaBytes,
    expire_at: provisioned.expireAt,
  });

  return {
    account,
    tier,
    panelType: panel.panel_type,
    subUrl: `${baseOrigin}/sub/${account.sub_token}`,
    reused: false,
  };
}

/**
 * Handles `GET /v1/me/usage` (and `/api/v1/me/usage`) and `GET /v1/nodes` (when called with a
 * provisioned `sub_token`) for SentraVPN Desktop & Android clients.
 */
export async function handleProvisionedUsageEndpoint(
  request: Request,
  url: URL,
  env: Env,
  mode: 'usage' | 'nodes'
): Promise<Response | null> {
  const authHeader = request.headers.get('Authorization') || '';
  const bearer = /^Bearer\s+(.+)$/i.exec(authHeader)?.[1]?.trim() || '';
  const candidateToken =
    request.headers.get('X-Sub-Token')?.trim() ||
    request.headers.get('X-Subscription-Token')?.trim() ||
    bearer ||
    url.searchParams.get('sub_token')?.trim() ||
    url.searchParams.get('token')?.trim() ||
    '';

  const accountInitial = candidateToken
    ? await getProvisionedAccountBySubToken(env, candidateToken)
    : null;
  if (!accountInitial) {
    if (mode === 'nodes') return null; // fall through to legacy `/v1/nodes`
    return new Response(
      JSON.stringify({
        success: false,
        code: 'INVALID_SUB_TOKEN',
        error: 'Valid provisioned subscription token is required.',
      }),
      { status: 401, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
    );
  }

  const forceSync = url.searchParams.get('refresh') === '1';
  const account = await syncProvisionedAccountUsageIfStale(env, accountInitial, {
    force: forceSync,
  });
  const tier = await getUsageTierBySlug(env, account.tier_slug);
  const usage = buildTierUsageSnapshot(account, tier);

  const deviceId = extractSubClientDeviceId(request);
  if (mode === 'nodes') {
    if (account.status === 'quota_exceeded' || usage.used_bytes >= usage.quota_bytes) {
      return new Response(
        JSON.stringify({
          success: false,
          code: 'QUOTA_EXCEEDED',
          error: 'Data quota exceeded.',
          usage,
        }),
        { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
      );
    }
    const devCheck = await enforceProvisionedDeviceLimit(env, account, deviceId);
    if (!devCheck.allowed) {
      return new Response(
        JSON.stringify({
          success: false,
          code: 'MAX_DEVICES_REACHED',
          error: `Maximum ${devCheck.maxDevices} devices allowed.`,
          active_devices_count: devCheck.boundDevices.length,
          max_devices: devCheck.maxDevices,
        }),
        { status: 403, headers: { 'Content-Type': 'application/json; charset=utf-8' } }
      );
    }
    const fetchedPanel = await fetchProvisionedAccountNodes(env, account);
    const mergedNodes = await mergePanelAndRepositoryNodes(env, fetchedPanel);
    const normalizedNodes = mergedNodes.outbounds.map((ob, idx) => ({
      ...ob,
      server_address: String(ob.server || ''),
      server_port: Number(ob.server_port || 0),
      protocol: String(ob.type || ''),
      uri: mergedNodes.uris[idx] || null,
    }));
    return new Response(
      JSON.stringify({
        success: true,
        tier_slug: account.tier_slug,
        nodes: normalizedNodes,
        outbounds: mergedNodes.outbounds,
        uris: mergedNodes.uris,
        total: mergedNodes.outbounds.length,
        usage: {
          ...usage,
          active_devices_count: devCheck.boundDevices.length,
        },
      }),
      {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        },
      }
    );
  }

  return new Response(
    JSON.stringify({
      success: true,
      ...usage,
      usage,
    }),
    {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      },
    }
  );
}

function adminPanelJsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function sanitizePanelRowForApi(panel: DonatedPanelRow): Record<string, unknown> {
  let detectedInbounds: unknown[] = [];
  try {
    const parsed = JSON.parse(panel.detected_inbounds_json || '[]');
    if (Array.isArray(parsed)) detectedInbounds = parsed;
  } catch {
    detectedInbounds = [];
  }
  return {
    id: panel.id,
    panel_type: panel.panel_type,
    base_url: panel.base_url,
    donor_tg_id: panel.donor_tg_id,
    status: panel.status,
    detected_inbounds: detectedInbounds,
    active_users_count: panel.active_users_count,
    last_checked_at: panel.last_checked_at,
    created_at: panel.created_at,
  };
}

/**
 * Verifies strict constant-time authorization against `ADMIN_SECRET` only.
 * Returns `403 Forbidden` whenever `ADMIN_SECRET` is unconfigured, missing, or invalid.
 */
export async function verifyAdminPanelSecretAuth(
  request: Request,
  env: Env
): Promise<{ ok: true } | { ok: false; response: Response }> {
  const expected = (env.ADMIN_SECRET || '').trim();
  if (!expected) {
    return {
      ok: false,
      response: adminPanelJsonResponse(
        {
          success: false,
          code: 'FORBIDDEN_ADMIN',
          error: 'Forbidden: ADMIN_SECRET is not configured.',
        },
        403
      ),
    };
  }

  const provided = extractBearerOrHeaderSecret(request, 'X-Admin-Secret');
  if (!provided || !(await constantTimeEquals(provided, expected))) {
    return {
      ok: false,
      response: adminPanelJsonResponse(
        {
          success: false,
          code: 'FORBIDDEN_ADMIN',
          error: 'Forbidden: valid ADMIN_SECRET is required.',
        },
        403
      ),
    };
  }

  return { ok: true };
}

/**
 * Handles `GET /admin/panels` (and `/api/admin/panels`) with strict `ADMIN_SECRET` guard.
 */
export async function handleAdminListPanels(request: Request, env: Env): Promise<Response> {
  const auth = await verifyAdminPanelSecretAuth(request, env);
  if (!auth.ok) return auth.response;

  const panels = await listDonatedPanels(env);
  return adminPanelJsonResponse({
    success: true,
    count: panels.length,
    panels: panels.map(sanitizePanelRowForApi),
  });
}

/**
 * Handles `POST /admin/panels` (and `/api/admin/panels`) with strict `ADMIN_SECRET` guard.
 * Performs read-only panel auto-detection, encrypts credentials with AES-256-GCM, and never returns secrets.
 */
export async function handleAdminCreatePanel(request: Request, env: Env): Promise<Response> {
  const auth = await verifyAdminPanelSecretAuth(request, env);
  if (!auth.ok) return auth.response;

  let rawBody = '';
  try {
    rawBody = await request.text();
  } catch {
    return adminPanelJsonResponse(
      { success: false, code: 'INVALID_BODY', error: 'Failed to read request body.' },
      400
    );
  }
  if (!rawBody.trim() || rawBody.length > 16_384) {
    return adminPanelJsonResponse(
      { success: false, code: 'INVALID_BODY', error: 'Request body must be valid JSON under 16 KB.' },
      400
    );
  }

  let body: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawBody) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return adminPanelJsonResponse(
        { success: false, code: 'INVALID_BODY', error: 'JSON object payload expected.' },
        400
      );
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return adminPanelJsonResponse(
      { success: false, code: 'INVALID_JSON', error: 'Malformed JSON body.' },
      400
    );
  }

  const baseUrl = typeof body.base_url === 'string' ? body.base_url.trim() : '';
  if (!baseUrl) {
    return adminPanelJsonResponse(
      { success: false, code: 'MISSING_BASE_URL', error: 'base_url is required.' },
      400
    );
  }

  const username = typeof body.username === 'string' ? body.username.trim() : '';
  const password = typeof body.password === 'string' ? body.password : '';
  const apiKey = typeof body.api_key === 'string' ? body.api_key.trim() : '';
  const donorTgIdRaw = Number(body.donor_tg_id ?? 0);
  const donorTgId = Number.isSafeInteger(donorTgIdRaw) && donorTgIdRaw >= 0 ? donorTgIdRaw : 0;

  const parsedHiddify = parseHiddifyAdminUrl(baseUrl);
  const creds: DonatedPanelCredentials = parsedHiddify
    ? {
        api_key: apiKey || parsedHiddify.adminUuid,
        admin_path: parsedHiddify.adminPath,
        admin_uuid: apiKey || parsedHiddify.adminUuid,
      }
    : username && password
    ? { username, password }
    : apiKey
    ? { api_key: apiKey }
    : {};

  if (!creds.password && !creds.api_key) {
    return adminPanelJsonResponse(
      {
        success: false,
        code: 'MISSING_CREDENTIALS',
        error: 'Either username + password, api_key, or a full Hiddify Admin URL is required.',
      },
      400
    );
  }

  try {
    const detected = await detectPanelType(baseUrl, creds);
    const vaultKey = resolvePanelVaultKey(env);
    const encrypted = await encryptPanelCredentials(detected.normalizedCreds, vaultKey);
    const saved = await createDonatedPanel(env, {
      panel_type: detected.panelType,
      base_url: detected.normalizedBaseUrl,
      encrypted_credentials: encrypted,
      donor_tg_id: donorTgId,
      detected_inbounds_json: JSON.stringify(detected.inbounds),
    });
    await Promise.allSettled([
      invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env),
      flushNodeAndSubCachesUpstash(env),
      rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null).catch(() => undefined),
    ]);
    return adminPanelJsonResponse(
      {
        success: true,
        panel: sanitizePanelRowForApi(saved),
      },
      201
    );
  } catch (err) {
    return adminPanelJsonResponse(
      {
        success: false,
        code: 'PANEL_CONNECT_FAILED',
        error: redactPanelSecrets(err instanceof Error ? err.message : 'Failed to connect to panel.'),
      },
      422
    );
  }
}

/**
 * Handles `DELETE /admin/panels/:id` (and `/api/admin/panels/:id`) with strict `ADMIN_SECRET` guard.
 */
export async function handleAdminDeletePanel(
  request: Request,
  env: Env,
  panelIdRaw: string
): Promise<Response> {
  const auth = await verifyAdminPanelSecretAuth(request, env);
  if (!auth.ok) return auth.response;

  if (!/^\d+$/.test(panelIdRaw)) {
    return adminPanelJsonResponse(
      { success: false, code: 'INVALID_PANEL_ID', error: 'Panel ID must be a positive integer.' },
      400
    );
  }
  const panelId = Number(panelIdRaw);
  if (!Number.isSafeInteger(panelId) || panelId <= 0) {
    return adminPanelJsonResponse(
      { success: false, code: 'INVALID_PANEL_ID', error: 'Panel ID must be a positive integer.' },
      400
    );
  }

  const deleted = await deleteDonatedPanel(env, panelId);
  if (!deleted) {
    return adminPanelJsonResponse(
      { success: false, code: 'PANEL_NOT_FOUND', error: `Panel #${panelId} not found.` },
      404
    );
  }

  await Promise.allSettled([
    invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env),
    flushNodeAndSubCachesUpstash(env),
    rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null).catch(() => undefined),
  ]);

  return adminPanelJsonResponse({
    success: true,
    deleted: true,
    panel_id: panelId,
  });
}

/**
 * Handles authenticated `GET /admin/usage/summary` (and `/api/admin/usage/summary`)
 * using strict constant-time `ADMIN_SECRET` verification (returns 403 Forbidden otherwise).
 */
export async function handleAdminUsageSummary(request: Request, env: Env): Promise<Response> {
  const auth = await verifyAdminPanelSecretAuth(request, env);
  if (!auth.ok) return auth.response;

  const summary = await computeAdminUsageSummary(env);
  return adminPanelJsonResponse({ success: true, ...summary }, 200);
}
