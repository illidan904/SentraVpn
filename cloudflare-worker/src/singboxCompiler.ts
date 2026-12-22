import { computeEffectiveNodeScore } from './circuitBreaker.ts';
import {
  COUNTRY_DISPLAY_NAMES,
  createUniqueTagAllocator,
  formatBrandedDisplayName,
  renameOutboundNonDestructively,
  renameUriNonDestructively,
  resolveCleanCountryName,
  sanitizeDisplayName,
} from './nodeRenamer.ts';
import {
  enforceRealityUtls,
  validateSingboxOutbound,
  type SingboxOutboundConfig,
} from './outboundAnalyzer.ts';
import {
  applyIspTuningToSingboxConfig,
  type IranIspProfile,
} from '../../shared/iranIsps.js';
import {
  buildSingboxGameRoutingRules,
  resolvePreferredDomesticDnsForIsp,
} from '../../shared/intelligenceCatalog.js';
import {
  buildValidatedCoreNode,
  buildValidatedSubscriptionNode,
  parseProxyUriToSingboxOutbound,
} from './subscriptionFormatter.ts';
import type {
  ClientPlatform,
  ClientRuntimeParams,
  ConnectionMode,
  DonatedOutboundRow,
  OutboundRow,
  PlanTier,
  SubscriptionRow,
} from './types.ts';

export {
  COUNTRY_DISPLAY_NAMES,
  createUniqueTagAllocator,
  formatBrandedDisplayName,
  renameOutboundNonDestructively,
  renameUriNonDestructively,
  resolveCleanCountryName,
  sanitizeDisplayName,
};

export const IR_SPLIT_TUNNEL_DOMAINS = [
  '.ir',
  '.gov.ir',
  '.co.ir',
  '.bankmellat.ir',
  '.bmi.ir',
  '.shaparak.ir',
  '.digikala.com',
  '.snapp.ir',
  '.divar.ir',
  '.aparat.com',
  '.torob.com',
  '.bazar.ir',
  'shaparak.ir',
  'divar.ir',
  'digikala.com',
  'snapp.ir',
  'tamin.ir',
  'bmi.ir',
  'bki.ir',
  'mellatbank.ir',
  'tejaratbank.ir',
  'banksepah.ir',
  'saderatbank.ir',
  'bankmelli.ir',
  'parsian-bank.ir',
  'pasargadbank.ir',
  'samanbank.ir',
] as const;

export const IR_SPLIT_TUNNEL_KEYWORDS = ['bank', 'shaparak'] as const;

export function resolvePlanTier(sub: Pick<SubscriptionRow, 'tier' | 'plan_tier'>): 'free' | 'pro' | 'flow_plus' {
  const explicit = (sub.plan_tier || '').trim().toLowerCase();
  if (explicit === 'flow_plus') return 'flow_plus';
  if (explicit === 'pro') return 'pro';
  if (explicit === 'free') {
    const legacy = (sub.tier || '').trim().toLowerCase();
    if (legacy.includes('flow')) return 'flow_plus';
    if (legacy.includes('pro') || legacy.includes('static')) return 'pro';
    return 'free';
  }
  const legacy = (sub.tier || '').trim().toLowerCase();
  if (legacy.includes('flow')) return 'flow_plus';
  if (legacy.includes('pro') || legacy.includes('static') || legacy.includes('gaming')) return 'pro';
  return 'free';
}

export function tierHasStaticIp(tier: string, planTier?: string | null): boolean {
  const normalizedPlan = (planTier || '').trim().toLowerCase();
  if (normalizedPlan === 'pro' || normalizedPlan === 'flow_plus') return true;

  const lower = tier.trim().toLowerCase();
  if (!lower || lower === 'sentra lite' || lower === 'lite' || lower === 'free') {
    return false;
  }
  return (
    lower.includes('static') ||
    lower.includes('pro') ||
    lower.includes('flow') ||
    lower.includes('ultra') ||
    lower.includes('vip') ||
    lower.includes('all')
  );
}

export function tierHasGaming(tier: string, planTier?: string | null): boolean {
  const normalizedPlan = (planTier || '').trim().toLowerCase();
  if (normalizedPlan === 'flow_plus') return true;
  if (normalizedPlan === 'pro') return false;

  const lower = tier.trim().toLowerCase();
  if (!lower || lower === 'sentra lite' || lower === 'lite' || lower === 'free' || lower === 'sentra pro' || lower === 'pro') {
    return false;
  }
  return (
    lower.includes('gaming') ||
    lower.includes('game') ||
    lower.includes('flow') ||
    lower.includes('ultra') ||
    lower.includes('vip') ||
    lower.includes('all')
  );
}

export function subscriptionHasSpecialTrialCredit(
  sub: Pick<SubscriptionRow, 'special_quota_bytes' | 'special_used_bytes'>
): boolean {
  const quota = Number(sub.special_quota_bytes || 0);
  const used = Number(sub.special_used_bytes || 0);
  return quota > 0 && used < quota;
}

export function subscriptionCanAccessSpecialMode(
  sub: Pick<SubscriptionRow, 'tier' | 'plan_tier' | 'special_quota_bytes' | 'special_used_bytes'>,
  mode: 'static_ip' | 'gaming'
): { allowed: boolean; isTrial: boolean; quotaExceeded: boolean } {
  const plan = resolvePlanTier(sub);
  const specialQuota = Number(sub.special_quota_bytes || 0);
  const specialUsed = Number(sub.special_used_bytes || 0);

  if (plan === 'flow_plus') {
    const quotaExceeded = specialQuota > 0 && specialUsed >= specialQuota;
    return { allowed: !quotaExceeded, isTrial: false, quotaExceeded };
  }

  if (plan === 'pro') {
    if (mode !== 'static_ip') {
      return { allowed: false, isTrial: false, quotaExceeded: false };
    }
    const quotaExceeded = specialQuota > 0 && specialUsed >= specialQuota;
    return { allowed: !quotaExceeded, isTrial: false, quotaExceeded };
  }

  // Free plan: allowed ONLY when one-time 1GB special trial credit is active & remaining
  if (specialQuota > 0) {
    const quotaExceeded = specialUsed >= specialQuota;
    return { allowed: !quotaExceeded, isTrial: true, quotaExceeded };
  }

  return { allowed: false, isTrial: false, quotaExceeded: false };
}

function sanitizeOutboundTlsFields(outbound: Record<string, unknown>): Record<string, unknown> {
  if (!outbound.tls || typeof outbound.tls !== 'object' || Array.isArray(outbound.tls)) {
    return outbound;
  }
  const rawTls = outbound.tls as Record<string, unknown>;
  const hasInvalidFragment = 'fragment' in rawTls && typeof rawTls.fragment !== 'boolean';
  const hasInvalidRecordFragment =
    'record_fragment' in rawTls && typeof rawTls.record_fragment !== 'boolean';
  const hasInvalidFallbackDelay =
    'fragment_fallback_delay' in rawTls && typeof rawTls.fragment_fallback_delay !== 'string';
  const needsRealityUtls =
    Boolean(
      rawTls.reality &&
        typeof rawTls.reality === 'object' &&
        !Array.isArray(rawTls.reality) &&
        (rawTls.reality as Record<string, unknown>).enabled === true
    ) && !rawTls.utls;

  // Fast-path: leave valid TLS/Reality/uTLS configuration 100% untouched
  if (!hasInvalidFragment && !hasInvalidRecordFragment && !hasInvalidFallbackDelay && !needsRealityUtls) {
    return outbound;
  }

  const tls = { ...rawTls };
  if (needsRealityUtls) {
    tls.utls = { enabled: true, fingerprint: 'chrome' };
  }
  if (hasInvalidFragment) {
    const rawFrag = tls.fragment;
    if (rawFrag && typeof rawFrag === 'object' && !Array.isArray(rawFrag)) {
      const fragObj = rawFrag as Record<string, unknown>;
      tls.fragment = typeof fragObj.enabled === 'boolean' ? fragObj.enabled : true;
    } else if (typeof rawFrag === 'string') {
      const lower = rawFrag.trim().toLowerCase();
      if (lower === 'true' || lower === '1') {
        tls.fragment = true;
      } else if (lower === 'false' || lower === '0') {
        tls.fragment = false;
      } else {
        delete tls.fragment;
      }
    } else {
      delete tls.fragment;
    }
  }
  if (hasInvalidRecordFragment) {
    if (
      tls.record_fragment &&
      typeof tls.record_fragment === 'object' &&
      !Array.isArray(tls.record_fragment)
    ) {
      const recObj = tls.record_fragment as Record<string, unknown>;
      tls.record_fragment = typeof recObj.enabled === 'boolean' ? recObj.enabled : true;
    } else {
      delete tls.record_fragment;
    }
  }
  if (hasInvalidFallbackDelay) {
    delete tls.fragment_fallback_delay;
  }
  return { ...outbound, tls };
}

function buildCoreOutboundNode(ob: OutboundRow, tag: string): SingboxOutboundConfig | null {
  switch (ob.protocol.toLowerCase()) {
    case 'vless': {
      const node: SingboxOutboundConfig = {
        type: 'vless',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        uuid: ob.uuid || '00000000-0000-0000-0000-000000000000',
        packet_encoding: 'xudp',
      };
      if (ob.tls_enabled === 1) {
        node.tls = {
          enabled: true,
          server_name: ob.tls_sni || 'learn.microsoft.com',
          utls: {
            enabled: true,
            fingerprint: 'chrome',
          },
          ...(ob.reality_public_key
            ? {
                reality: {
                  enabled: true,
                  public_key: ob.reality_public_key,
                  short_id: ob.reality_short_id || '',
                },
              }
            : {}),
        };
      }
      return enforceRealityUtls(node);
    }
    case 'vmess':
      return {
        type: 'vmess',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        uuid: ob.uuid || '00000000-0000-0000-0000-000000000000',
        security: 'auto',
        alter_id: 0,
      };
    case 'trojan':
      return {
        type: 'trojan',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        password: ob.password || 'sentra_pass',
        tls: {
          enabled: true,
          server_name: ob.tls_sni || ob.server_address,
          utls: { enabled: true, fingerprint: 'chrome' },
        },
      };
    case 'hysteria2':
      return {
        type: 'hysteria2',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        password: ob.password || 'sentra_pass',
        tls: {
          enabled: true,
          server_name: ob.tls_sni || ob.server_address,
        },
      };
    case 'tuic':
      return {
        type: 'tuic',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        uuid: ob.uuid || '00000000-0000-0000-0000-000000000000',
        password: ob.password || 'sentra_pass',
        congestion_control: 'bbr',
        tls: {
          enabled: true,
          server_name: ob.tls_sni || ob.server_address,
        },
      };
    case 'shadowsocks':
      return {
        type: 'shadowsocks',
        tag,
        server: ob.server_address,
        server_port: ob.server_port,
        method: 'aes-256-gcm',
        password: ob.password || 'sentra_pass',
      };
    default:
      return null;
  }
}

export function normalizeClientPlatform(raw?: string | null): ClientPlatform {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'android') return 'android';
  if (clean === 'ios' || clean === 'iphone' || clean === 'ipad') return 'ios';
  return 'windows';
}

export function buildClientRuntimeParams(
  platform: ClientPlatform,
  mode: ConnectionMode = 'web_browsing'
): ClientRuntimeParams {
  return {
    mixed_port: 20808,
    mtu: mode === 'gaming' ? 1280 : platform === 'android' ? 1400 : 1400,
    tun2socks_loglevel: 'warn',
    clash_api_port: 9090,
    telemetry_interval_sec: 60,
  };
}

export async function computeConfigShortHash(configJson: string): Promise<string> {
  const encoded = new TextEncoder().encode(configJson);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoded));
  let hex = '';
  for (let i = 0; i < 8; i += 1) {
    hex += digest[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export interface CompileClientOptions {
  mode?: ConnectionMode;
  platform?: ClientPlatform;
  runtimeParams?: Partial<ClientRuntimeParams>;
  preferFirstAsDefault?: boolean;
  includeClashApi?: boolean;
  ispProfile?: IranIspProfile | null;
  onError?: (source: string, errorDetails: string) => void;
}

function resolveValidatedOutboundFromRow(
  dob: DonatedOutboundRow,
  sourceLabel: string,
  onError?: (source: string, errorDetails: string) => void
): Record<string, unknown> | null {
  const bypassConditions = Number(dob.bypass_conditions || 0) === 1;
  const rawJson =
    dob.compiled_outbound_json && dob.compiled_outbound_json.trim().length > 0
      ? dob.compiled_outbound_json
      : dob.config_json;

  let jsonError: string | null = null;
  if (typeof rawJson === 'string' && rawJson.trim().length > 0) {
    try {
      const parsed = JSON.parse(rawJson) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Object.keys(parsed).length > 0) {
        const validated = validateSingboxOutbound(parsed, { bypassConditions });
        if (validated.ok) {
          return parsed;
        }
        jsonError = validated.error;
      } else {
        jsonError = 'empty_outbound_json';
      }
    } catch (err) {
      jsonError = err instanceof Error ? err.message : String(err);
    }
  } else {
    jsonError = 'missing_outbound_json';
  }

  // Fallback: parse valid raw_link so URI-only rows with empty/broken JSON are never silently dropped
  const rawLink = typeof dob.raw_link === 'string' ? dob.raw_link.trim() : '';
  if (rawLink) {
    const parsedFromUri = parseProxyUriToSingboxOutbound(rawLink, 0);
    if (parsedFromUri) {
      const validatedUri = validateSingboxOutbound(parsedFromUri, { bypassConditions });
      if (validatedUri.ok) {
        return parsedFromUri;
      }
      onError?.(
        sourceLabel,
        `Skipped non-compliant outbound (id=${dob.id}, tag=${dob.tag}): json=${jsonError}; raw_link=${validatedUri.error}`
      );
      return null;
    }
  }

  onError?.(
    sourceLabel,
    `Skipped non-compliant outbound (id=${dob.id}, tag=${dob.tag}): ${jsonError}`
  );
  return null;
}

/**
 * Compiles a strict sing-box 1.12+ / 1.14+ compliant client configuration JSON:
 * - Reads precompiled `compiled_outbound_json` (legacy fallback: `config_json`) and falls
 *   back to parsing valid `raw_link` when JSON is empty/malformed/non-compliant
 * - Validates every outbound against the strict sing-box 1.14+ protocol/transport whitelist
 * - Uses typed `dns.servers` with `{ type: "fakeip", tag: "dns-fakeip", ... }`
 * - Uses modern `route.rules` actions (`{ action: "sniff" }`, `{ protocol: "dns", action: "hijack-dns" }`)
 *   instead of deprecated `dns-out` outbound and inbound `sniff` fields
 * - Tailors inbounds & memory/routing knobs by platform (`windows`, `android`, `ios`)
 * - Preserves Iranian `.ir` & bank domain Split Tunneling (`direct`)
 * - Strictly omits deprecated `independent_cache` and non-schema `_sentra_meta`
 * - Enforces mandatory uTLS (`fingerprint: "chrome"` default) on all Reality outbounds
 */
export function compileClientSingboxConfig(
  outbounds: OutboundRow[],
  donatedOutbounds: DonatedOutboundRow[],
  options: CompileClientOptions = {}
): Record<string, unknown> {
  const mode: ConnectionMode = options.mode || 'web_browsing';
  const platform: ClientPlatform = normalizeClientPlatform(options.platform);
  const isAndroid = platform === 'android';
  const isIos = platform === 'ios';
  const isGaming = mode === 'gaming';
  const preferFirstAsDefault = Boolean(options.preferFirstAsDefault);
  const resolvedRuntime = {
    ...buildClientRuntimeParams(platform, mode),
    ...(options.runtimeParams || {}),
  };
  const mixedPort =
    Number.isInteger(resolvedRuntime.mixed_port) &&
    resolvedRuntime.mixed_port >= 1024 &&
    resolvedRuntime.mixed_port <= 65535
      ? resolvedRuntime.mixed_port
      : 20808;
  const clashApiPort =
    Number.isInteger(resolvedRuntime.clash_api_port) &&
    resolvedRuntime.clash_api_port >= 1024 &&
    resolvedRuntime.clash_api_port <= 65535
      ? resolvedRuntime.clash_api_port
      : 9090;
  const resolvedMtu =
    Number.isInteger(resolvedRuntime.mtu) &&
    resolvedRuntime.mtu >= 1280 &&
    resolvedRuntime.mtu <= 9000
      ? resolvedRuntime.mtu
      : 1400;

  const outboundTags: string[] = [];
  const concreteOutbounds: Record<string, unknown>[] = [];
  const tagAllocator = createUniqueTagAllocator(['Sentra Select', 'Sentra Auto', 'direct']);

  // 1. Healthy precompiled official & community donated outbounds (falls back to parsing
  //    raw_link when JSON is empty/malformed/non-compliant so URI-only rows are never dropped)
  for (const dob of donatedOutbounds) {
    const normalizedStatus = String(dob.status || '').trim().toLowerCase();
    if (normalizedStatus && normalizedStatus !== 'active') continue;
    const parsed = resolveValidatedOutboundFromRow(dob, 'singboxCompiler.ts', options.onError);
    if (!parsed) continue;
    const tag =
      typeof dob.display_name === 'string' && dob.display_name.trim().length > 0
        ? tagAllocator.reserveExact(dob.display_name.trim())
        : dob.label && dob.label.trim().length > 0
        ? tagAllocator.reserveExact(`${dob.is_official === 1 ? '👑 ' : '🤝 '}${dob.label.trim()}`)
        : tagAllocator.reserveForNode({
            countryCode: dob.country_code,
            countryName: dob.country_name,
          })!;
    const renamedOutbound = renameOutboundNonDestructively(parsed, tag);
    outboundTags.push(tag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedOutbound));
  }

  // 2. Active non-loopback core outbounds (strictly whitelisted protocols)
  const activeCoreOutbounds = outbounds.filter((ob) => ob.is_active !== 0);
  const hasRealNodes =
    outboundTags.length > 0 ||
    activeCoreOutbounds.some((ob) => ob.server_address !== '127.0.0.1');

  for (const ob of activeCoreOutbounds) {
    if (hasRealNodes && ob.server_address === '127.0.0.1') continue;
    const built = buildCoreOutboundNode(ob, ob.tag);
    if (!built) continue;
    const tag = tagAllocator.reserveExact(ob.tag);
    const renamedCore = renameOutboundNonDestructively(
      built as unknown as Record<string, unknown>,
      tag
    );
    outboundTags.push(tag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedCore));
  }

  // Fallback node only if pool is completely empty
  if (outboundTags.length === 0) {
    const fallbackTag = tagAllocator.reserveExact('Sentra Direct Fallback');
    outboundTags.push(fallbackTag);
    concreteOutbounds.push({
      type: 'direct',
      tag: fallbackTag,
    });
  }

  // Sort concrete tags by lowest jitter + latency for dedicated Low-Jitter Game Mode (`Sentra Game`)
  const nodeMetricsByTag = new Map<string, { jitter: number; latency: number }>();
  for (let i = 0; i < outboundTags.length; i += 1) {
    const tag = outboundTags[i];
    const matched = donatedOutbounds.find(
      (d) =>
        (d.display_name && tag.includes(d.display_name)) ||
        (d.tag && tag.includes(d.tag))
    );
    nodeMetricsByTag.set(tag, {
      jitter: Number(matched?.jitter_ms) > 0 ? Number(matched?.jitter_ms) : 25,
      latency: Number(matched?.latency_ms) > 0 ? Number(matched?.latency_ms) : 250,
    });
  }
  const gameOutboundTags = [...outboundTags].sort((a, b) => {
    const ma = nodeMetricsByTag.get(a) || { jitter: 50, latency: 300 };
    const mb = nodeMetricsByTag.get(b) || { jitter: 50, latency: 300 };
    const scoreA = ma.jitter * 3 + ma.latency;
    const scoreB = mb.jitter * 3 + mb.latency;
    return scoreA - scoreB;
  });

  const selectorOutbounds = isGaming
    ? ['Sentra Game', 'Sentra Auto', ...outboundTags, 'direct']
    : ['Sentra Auto', ...outboundTags, 'direct'];
  const defaultTarget = preferFirstAsDefault
    ? outboundTags[0] || 'Sentra Auto'
    : isGaming
    ? 'Sentra Game'
    : 'Sentra Auto';

  const allOutbounds: Record<string, unknown>[] = [
    {
      type: 'selector',
      tag: 'Sentra Select',
      outbounds: selectorOutbounds,
      default: defaultTarget,
    },
    {
      type: 'urltest',
      tag: 'Sentra Auto',
      outbounds: outboundTags,
      url: 'https://www.gstatic.com/generate_204',
      interval: isAndroid ? (isGaming ? '2m' : '5m') : isGaming ? '1m' : '3m',
      tolerance: isGaming ? 15 : 80,
      interrupt_exist_connections: false,
    },
    {
      type: 'urltest',
      tag: 'Sentra Game',
      outbounds: gameOutboundTags,
      url: 'https://www.gstatic.com/generate_204',
      interval: isAndroid ? '2m' : '1m',
      tolerance: 15,
      interrupt_exist_connections: false,
    },
    ...concreteOutbounds,
    {
      type: 'direct',
      tag: 'direct',
    },
  ];

  // Low-Ping Smart DNS Engine (sing-box 1.12+ / 1.14+ typed schema):
  // - `dns-direct`: low-ping Iranian domestic/anti-sanction UDP resolver (avoids poisoned ISP DNS)
  // - `dns-local`: OS fallback
  // - Global Encrypted (DoH/UDP via `Sentra Select`): 1.1.1.1, 9.9.9.9, 8.8.8.8, 94.140.14.14
  // - `dns-fakeip` is emitted ONLY on TUN-backed non-gaming Desktop/iOS builds, NEVER on Android `mixed-in`
  const preferredDomesticDns = resolvePreferredDomesticDnsForIsp(options.ispProfile?.id);
  const useFakeIp = !isGaming && !isAndroid;

  const dnsConfig: Record<string, unknown> = isGaming
    ? {
        servers: [
          {
            type: 'https',
            tag: 'dns-remote',
            server: '1.1.1.1',
            server_port: 443,
            path: '/dns-query',
            detour: 'Sentra Select',
          },
          {
            type: 'https',
            tag: 'dns-remote-quad9',
            server: '9.9.9.9',
            server_port: 443,
            path: '/dns-query',
            detour: 'Sentra Select',
          },
          {
            type: 'udp',
            tag: 'dns-remote-adguard',
            server: '94.140.14.14',
            server_port: 53,
            detour: 'Sentra Select',
          },
          {
            type: 'udp',
            tag: 'dns-direct',
            server: preferredDomesticDns,
            server_port: 53,
          },
          {
            type: 'local',
            tag: 'dns-local',
          },
        ],
        rules: [
          {
            domain_suffix: [...IR_SPLIT_TUNNEL_DOMAINS],
            server: 'dns-direct',
          },
          {
            domain_keyword: [...IR_SPLIT_TUNNEL_KEYWORDS],
            server: 'dns-direct',
          },
          {
            clash_mode: 'Direct',
            server: 'dns-direct',
          },
        ],
        final: 'dns-remote',
        strategy: 'ipv4_only',
      }
    : {
        servers: [
          ...(useFakeIp
            ? [
                {
                  type: 'fakeip',
                  tag: 'dns-fakeip',
                  inet4_range: '198.18.0.0/15',
                  inet6_range: 'fc00::/18',
                },
              ]
            : []),
          {
            type: 'https',
            tag: 'dns-doh',
            server: '1.1.1.1',
            server_port: 443,
            path: '/dns-query',
            detour: 'Sentra Select',
          },
          {
            type: 'https',
            tag: 'dns-doh-quad9',
            server: '9.9.9.9',
            server_port: 443,
            path: '/dns-query',
            detour: 'Sentra Select',
          },
          {
            type: 'https',
            tag: 'dns-doh-google',
            server: '8.8.8.8',
            server_port: 443,
            path: '/dns-query',
            detour: 'Sentra Select',
          },
          {
            type: 'udp',
            tag: 'dns-adguard',
            server: '94.140.14.14',
            server_port: 53,
            detour: 'Sentra Select',
          },
          {
            type: 'udp',
            tag: 'dns-direct',
            server: preferredDomesticDns,
            server_port: 53,
          },
          {
            type: 'local',
            tag: 'dns-local',
          },
        ],
        rules: [
          {
            domain_suffix: [...IR_SPLIT_TUNNEL_DOMAINS],
            server: 'dns-direct',
          },
          {
            domain_keyword: [...IR_SPLIT_TUNNEL_KEYWORDS],
            server: 'dns-direct',
          },
          {
            clash_mode: 'Direct',
            server: 'dns-direct',
          },
          ...(useFakeIp
            ? [
                {
                  clash_mode: 'Global',
                  server: 'dns-fakeip',
                },
                {
                  query_type: ['A', 'AAAA'],
                  server: 'dns-fakeip',
                },
              ]
            : [
                {
                  clash_mode: 'Global',
                  server: 'dns-doh',
                },
              ]),
        ],
        final: 'dns-doh',
        strategy: 'prefer_ipv4',
      };

  // Platform-tailored inbounds:
  // - Android (unrooted): local `mixed` inbound bridged by `libtun2socks.so` (zero TUN / Netlink syscalls)
  // - iOS: clean TUN inbound without Linux Netlink fields
  // - Windows: modern sing-box 1.12+/1.14+ TUN inbound (`address` array; sniffing moved to route rule_actions)
  const inbounds: Record<string, unknown>[] = isAndroid
    ? [
        {
          type: 'mixed',
          tag: 'mixed-in',
          listen: '127.0.0.1',
          listen_port: mixedPort,
          set_system_proxy: false,
        },
      ]
    : isIos
    ? [
        {
          type: 'tun',
          tag: 'tun-in',
          inet4_address: '172.19.0.1/30',
          mtu: resolvedMtu,
          auto_route: true,
          strict_route: true,
          stack: 'system',
        },
      ]
    : [
        isGaming
          ? {
              type: 'tun',
              tag: 'tun-in',
              interface_name: 'sentra-tun',
              address: ['172.19.0.1/30'],
              mtu: 1280,
              auto_route: true,
              strict_route: true,
              stack: 'system',
              endpoint_independent_nat: true,
              udp_timeout: '5m',
            }
          : {
              type: 'tun',
              tag: 'tun-in',
              interface_name: 'sentra-tun',
              address: ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'],
              mtu: 9000,
              auto_route: true,
              strict_route: true,
              stack: 'mixed',
            },
      ];

  // Modern sing-box 1.11+/1.14+ rule_actions: sniff + hijack-dns + Iran Direct + Dedicated Robrun & PoE 1/2 Game Routing
  const routeRules: Record<string, unknown>[] = [];
  if (!isGaming) {
    routeRules.push({
      action: 'sniff',
      timeout: '300ms',
    });
  }
  routeRules.push(
    {
      protocol: 'dns',
      action: 'hijack-dns',
    },
    {
      ip_is_private: true,
      outbound: 'direct',
    },
    {
      domain_suffix: [...IR_SPLIT_TUNNEL_DOMAINS],
      outbound: 'direct',
    },
    {
      domain_keyword: [...IR_SPLIT_TUNNEL_KEYWORDS],
      outbound: 'direct',
    },
    ...buildSingboxGameRoutingRules('Sentra Game'),
    {
      clash_mode: 'Direct',
      outbound: 'direct',
    },
    {
      clash_mode: 'Global',
      outbound: 'Sentra Select',
    }
  );

  const routeConfig: Record<string, unknown> = {
    default_domain_resolver: 'dns-direct',
    rules: routeRules,
    final: 'Sentra Select',
  };
  if (!isAndroid) {
    routeConfig.auto_detect_interface = true;
  }

  const config: Record<string, unknown> = {
    log: {
      level: isGaming || isAndroid || isIos ? 'warn' : 'info',
      timestamp: true,
    },
    dns: dnsConfig,
    inbounds,
    outbounds: allOutbounds,
    route: routeConfig,
  };

  if (options.includeClashApi !== false) {
    config.experimental = {
      clash_api: {
        external_controller: `127.0.0.1:${clashApiPort}`,
      },
      cache_file: {
        enabled: true,
        store_fakeip: useFakeIp,
      },
    };
  }

  return options.ispProfile ? applyIspTuningToSingboxConfig(config, options.ispProfile) : config;
}

export function buildSubscriptionUserInfoHeader(sub: SubscriptionRow): string {
  const expireEpoch = Math.floor(Date.parse(sub.expires_at) / 1000) || 0;
  return `upload=${sub.upload_bytes}; download=${sub.download_bytes}; total=${sub.traffic_limit_bytes}; expire=${expireEpoch}`;
}

export function compileV2RaySubscriptionBase64(
  donatedOutbounds: DonatedOutboundRow[],
  coreOutbounds: OutboundRow[]
): string {
  const lines: string[] = [];
  const nameAllocator = createUniqueTagAllocator();

  for (const dob of donatedOutbounds) {
    const displayName = nameAllocator.reserveForNode({
      displayName: dob.display_name,
      countryCode: dob.country_code,
      countryName: dob.country_name,
    })!;
    const validated = buildValidatedSubscriptionNode(dob, displayName);
    if (validated) {
      lines.push(validated.uri);
    }
  }
  for (const ob of coreOutbounds) {
    if (ob.server_address === '127.0.0.1' && lines.length > 0) continue;
    const displayName = nameAllocator.reserveForNode({
      countryCode: ob.country_code,
      countryName: null,
    })!;
    const validated = buildValidatedCoreNode(ob, displayName);
    if (validated) {
      lines.push(validated.uri);
    }
  }

  const rawText = lines.join('\n');
  const bytes = new TextEncoder().encode(rawText);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export async function generateWireguardGamingProfile(params: {
  subscription: SubscriptionRow;
  serverHost: string;
  serverPublicKey: string;
  port: number;
  keySalt: string;
}): Promise<{ filename: string; config: string }> {
  // Derive deterministic client interface key material per subscription token (no secrets hardcoded)
  const seed = new TextEncoder().encode(`${params.keySalt}:${params.subscription.token}:wg-gaming`);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', seed));
  // Clamp Curve25519 scalar per RFC 7748
  digest[0] &= 248;
  digest[31] &= 127;
  digest[31] |= 64;
  let bin = '';
  for (let i = 0; i < digest.length; i += 1) {
    bin += String.fromCharCode(digest[i]);
  }
  const clientPrivateKey = btoa(bin);

  const octet3 = (digest[1] % 250) + 1;
  const octet4 = (digest[2] % 250) + 2;
  const shortId = params.subscription.token.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 14) || 'client';

  const config = [
    `# Sentra Gaming WireGuard Profile (iOS / Low-Latency UDP)`,
    `# Tier: ${params.subscription.tier}`,
    `[Interface]`,
    `PrivateKey = ${clientPrivateKey}`,
    `Address = 10.66.${octet3}.${octet4}/32`,
    `DNS = 1.1.1.1, 8.8.8.8`,
    `MTU = 1280`,
    ``,
    `[Peer]`,
    `PublicKey = ${params.serverPublicKey}`,
    `AllowedIPs = 0.0.0.0/0, ::/0`,
    `Endpoint = ${params.serverHost}:${params.port}`,
    `PersistentKeepalive = 15`,
    ``,
  ].join('\n');

  return {
    filename: `sentra-gaming-${shortId}.conf`,
    config,
  };
}

/**
 * Wraps a single validated outbound inside a minimal sing-box 1.14+ skeleton
 * suitable for Stage-1 isolated `sing-box check -c <file>` validation in QualityEngine.
 */
export function compileSingleNodeCheckConfig(
  outbound: SingboxOutboundConfig
): Record<string, unknown> {
  const safeOutbound = sanitizeOutboundTlsFields({
    ...outbound,
    tag: 'node-check',
  });
  return {
    log: { level: 'warn' },
    dns: {
      servers: [
        {
          type: 'local',
          tag: 'dns-local',
        },
      ],
      final: 'dns-local',
    },
    inbounds: [
      {
        type: 'socks',
        tag: 'socks-in',
        listen: '127.0.0.1',
        listen_port: 10808,
      },
    ],
    outbounds: [
      safeOutbound,
      {
        type: 'direct',
        tag: 'direct',
      },
    ],
    route: {
      default_domain_resolver: 'dns-local',
      final: 'node-check',
    },
  };
}

/**
 * Filters healthy active donated outbounds for a given plan tier:
 * - `free`: web_browsing / download nodes
 * - `pro`: web_browsing / download + static_ip nodes
 * - `flow_plus`: all active nodes (web_browsing, download, static_ip, gaming)
 */
export function filterDonatedForPlanTier(
  donated: DonatedOutboundRow[],
  planTier: PlanTier
): DonatedOutboundRow[] {
  const active = donated.filter((row) => {
    const st = String(row.status || '').trim().toLowerCase();
    return !st || st === 'active';
  });
  if (planTier === 'flow_plus') {
    return active;
  }
  const hasExplicitTierOrAllowFlags = (row: DonatedOutboundRow): boolean => {
    const tierStr = String(row.assigned_tier || '').trim().toLowerCase();
    if (tierStr) return true;
    return (
      row.allow_web !== undefined ||
      row.allow_download !== undefined ||
      row.allow_gaming !== undefined ||
      row.allow_static_ip !== undefined
    );
  };
  if (planTier === 'pro') {
    return active.filter((row) => {
      if (!hasExplicitTierOrAllowFlags(row)) return true;
      const tierStr = String(row.assigned_tier || '').trim().toLowerCase();
      return (
        row.allow_web === 1 ||
        row.allow_download === 1 ||
        row.allow_static_ip === 1 ||
        tierStr === 'all' ||
        tierStr === 'web_browsing' ||
        tierStr === 'download' ||
        tierStr === 'static_ip' ||
        (!tierStr &&
          row.allow_web !== 0 &&
          row.allow_download !== 0 &&
          row.allow_static_ip !== 0)
      );
    });
  }
  return active.filter((row) => {
    if (!hasExplicitTierOrAllowFlags(row)) return true;
    const tierStr = String(row.assigned_tier || '').trim().toLowerCase();
    return (
      row.allow_web === 1 ||
      row.allow_download === 1 ||
      tierStr === 'all' ||
      tierStr === 'web_browsing' ||
      tierStr === 'download' ||
      (!tierStr && row.allow_web !== 0 && row.allow_download !== 0)
    );
  });
}

/**
 * Compiles the canonical prebuilt sing-box 1.14+ JSON bundle for a plan tier
 * (`free`, `pro`, `flow_plus`), stored in L1 RAM + L2 Cloudflare KV
 * (`cache:compiled_cfg_free_v1`, `cache:compiled_cfg_pro_v1`, `cache:compiled_cfg_flow_plus_v1`)
 * and verified end-to-end by QualityEngine Stage-2 `sing-box check`.
 */
export function compilePlanTierSingboxConfig(
  coreOutbounds: OutboundRow[],
  donatedOutbounds: DonatedOutboundRow[],
  planTier: PlanTier,
  options: Omit<CompileClientOptions, 'mode'> = {}
): { config: Record<string, unknown>; json: string; nodeCount: number } {
  const tierDonated = filterDonatedForPlanTier(donatedOutbounds, planTier);
  const tierCore = coreOutbounds.filter((ob) => {
    if (ob.is_active === 0) return false;
    if (planTier === 'flow_plus') return true;
    if (planTier === 'pro') return ob.mode_category !== 'gaming';
    return ob.mode_category === 'web_browsing' || ob.mode_category === 'download' || ob.mode_category === 'all';
  });

  const config = compileClientSingboxConfig(tierCore, tierDonated, {
    ...options,
    mode: 'web_browsing',
    includeClashApi: options.includeClashApi ?? true,
  });

  const outboundsArr = Array.isArray(config.outbounds)
    ? (config.outbounds as Array<Record<string, unknown>>)
    : [];
  const concreteCount = outboundsArr.filter(
    (o) => o.type !== 'selector' && o.type !== 'urltest' && o.type !== 'direct'
  ).length;

  return {
    config,
    json: JSON.stringify(config),
    nodeCount: concreteCount,
  };
}

export const IOS_IR_DIRECT_DOMAINS = [
  '.ir',
  '.shaparak.ir',
  '.bmi.ir',
  '.bankmellat.ir',
  '.digikala.com',
  '.snapp.ir',
  '.divar.ir',
  '.gov.ir',
  '.co.ir',
  '.aparat.com',
  '.torob.com',
  '.bazar.ir',
  'shaparak.ir',
  'bmi.ir',
  'bankmellat.ir',
  'digikala.com',
  'snapp.ir',
  'divar.ir',
  'tamin.ir',
  'bki.ir',
  'mellatbank.ir',
  'tejaratbank.ir',
  'banksepah.ir',
  'saderatbank.ir',
  'bankmelli.ir',
  'parsian-bank.ir',
  'pasargadbank.ir',
  'samanbank.ir',
] as const;

export interface CompileIosProfileOptions {
  planTier?: PlanTier;
  maxPerCountry?: number;
  preserveOrder?: boolean;
  onError?: (source: string, errorDetails: string) => void;
}

/**
 * Compiles a clean, iOS App Store `sing-box` compatible remote profile JSON:
 * - Selects up to `maxPerCountry` (default 5) top healthy nodes per country
 * - Strips all raw donated/ad remarks & uses strictly `{CountryName} #{index}` names
 * - Preserves original protocol, transport, SNI, Host, Path, Fingerprint & Reality/TLS without injecting `mux`
 * - Exposes `"SentraVPN"` selector (`default: "Sentra-Auto"`) and `"Sentra-Auto"` urltest (2m on gstatic generate_204)
 * - Uses iOS TUN inbound (`inet4_address: "172.19.0.1/30"`, `auto_route: true`, `strict_route: true`)
 * - Bypasses Iranian domains (`IOS_IR_DIRECT_DOMAINS`) directly without deprecated `geosite`/`geoip`
 */
export function compileIosSingboxProfile(
  coreOutbounds: OutboundRow[],
  donatedOutbounds: DonatedOutboundRow[],
  options: CompileIosProfileOptions = {}
): { config: Record<string, unknown>; nodeCount: number } {
  const planTier: PlanTier = options.planTier || 'free';
  const maxPerCountry = Math.max(1, Math.min(200, Math.floor(options.maxPerCountry ?? 50)));

  const filteredTierDonated = filterDonatedForPlanTier(donatedOutbounds, planTier);
  const tierDonated = options.preserveOrder
    ? filteredTierDonated
    : filteredTierDonated.sort((a, b) => {
        const scoreA = computeEffectiveNodeScore(a.health_score, a.client_fail_reports);
        const scoreB = computeEffectiveNodeScore(b.health_score, b.client_fail_reports);
        if (scoreB !== scoreA) return scoreB - scoreA;
        if ((b.is_official || 0) !== (a.is_official || 0)) {
          return (b.is_official || 0) - (a.is_official || 0);
        }
        const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
        const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
        return pingA - pingB;
      });

  const tierCore = coreOutbounds.filter((ob) => {
    if (ob.is_active === 0) return false;
    if (planTier === 'flow_plus') return true;
    if (planTier === 'pro') return ob.mode_category !== 'gaming';
    return ob.mode_category === 'web_browsing' || ob.mode_category === 'download' || ob.mode_category === 'all';
  });

  const tagAllocator = createUniqueTagAllocator(['SentraVPN', 'Sentra-Auto', 'direct']);
  const outboundTags: string[] = [];
  const concreteOutbounds: Record<string, unknown>[] = [];

  for (const dob of tierDonated) {
    const parsed = resolveValidatedOutboundFromRow(dob, 'singboxCompiler.ts (iOS)', options.onError);
    if (!parsed) continue;
    const cleanTag = tagAllocator.reserveForNode({
      displayName: dob.display_name,
      countryCode: dob.country_code,
      countryName: dob.country_name,
      maxPerCountry,
    });
    if (!cleanTag) continue;

    const renamedOutbound = renameOutboundNonDestructively(parsed, cleanTag);
    outboundTags.push(cleanTag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedOutbound));
  }

  const hasRealNodes =
    outboundTags.length > 0 ||
    tierCore.some((ob) => ob.server_address !== '127.0.0.1');

  for (const ob of tierCore) {
    if (hasRealNodes && ob.server_address === '127.0.0.1') continue;
    const cleanTag = tagAllocator.reserveForNode({
      countryCode: ob.country_code,
      countryName: null,
      maxPerCountry,
    });
    if (!cleanTag) continue;
    const built = buildCoreOutboundNode(ob, cleanTag);
    if (!built) continue;
    const renamedCore = renameOutboundNonDestructively(
      built as unknown as Record<string, unknown>,
      cleanTag
    );
    outboundTags.push(cleanTag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedCore));
  }

  const concreteCount = concreteOutbounds.length;

  if (outboundTags.length === 0) {
    const fallbackTag = tagAllocator.reserveExact(formatBrandedDisplayName('XX', 'Global', 1));
    outboundTags.push(fallbackTag);
    concreteOutbounds.push({
      type: 'direct',
      tag: fallbackTag,
    });
  }

  const config: Record<string, unknown> = {
    log: {
      level: 'info',
      timestamp: true,
    },
    dns: {
      servers: [
        {
          type: 'fakeip',
          tag: 'dns-fakeip',
          inet4_range: '198.18.0.0/15',
          inet6_range: 'fc00::/18',
        },
        {
          type: 'https',
          tag: 'dns-doh',
          server: '1.1.1.1',
          server_port: 443,
          path: '/dns-query',
          detour: 'SentraVPN',
        },
        {
          type: 'local',
          tag: 'dns-direct',
        },
      ],
      rules: [
        {
          domain_suffix: [...IOS_IR_DIRECT_DOMAINS],
          server: 'dns-direct',
        },
        {
          clash_mode: 'Direct',
          server: 'dns-direct',
        },
        {
          clash_mode: 'Global',
          server: 'dns-fakeip',
        },
        {
          query_type: ['A', 'AAAA'],
          server: 'dns-fakeip',
        },
      ],
      final: 'dns-doh',
      strategy: 'prefer_ipv4',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        inet4_address: '172.19.0.1/30',
        mtu: 1400,
        auto_route: true,
        strict_route: true,
        stack: 'system',
      },
    ],
    outbounds: [
      {
        type: 'selector',
        tag: 'SentraVPN',
        outbounds: ['Sentra-Auto', ...outboundTags, 'direct'],
        default: 'Sentra-Auto',
      },
      {
        type: 'urltest',
        tag: 'Sentra-Auto',
        outbounds: outboundTags,
        url: 'https://www.gstatic.com/generate_204',
        interval: '3m',
        tolerance: 80,
        interrupt_exist_connections: false,
      },
      ...concreteOutbounds,
      {
        type: 'direct',
        tag: 'direct',
      },
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-direct',
      rules: [
        {
          action: 'sniff',
          timeout: '300ms',
        },
        {
          protocol: 'dns',
          action: 'hijack-dns',
        },
        {
          ip_is_private: true,
          outbound: 'direct',
        },
        {
          domain_suffix: [...IOS_IR_DIRECT_DOMAINS],
          outbound: 'direct',
        },
        {
          clash_mode: 'Direct',
          outbound: 'direct',
        },
        {
          clash_mode: 'Global',
          outbound: 'SentraVPN',
        },
      ],
      final: 'SentraVPN',
    },
  };

  return { config, nodeCount: concreteCount };
}

export type IosExportTier = 'lite' | 'pro' | 'flow_plus';

export interface IosExportTierMeta {
  tier: IosExportTier;
  planTier: PlanTier;
  fileSuffix: 'Lite' | 'Pro' | 'FlowPlus';
  filename: string;
  profileTitle: string;
  displayFa: string;
}

const IOS_EXPORT_TIER_MAP: Record<IosExportTier, IosExportTierMeta> = {
  lite: {
    tier: 'lite',
    planTier: 'free',
    fileSuffix: 'Lite',
    filename: 'SentraVPN-Lite.json',
    profileTitle: 'SentraVPN (Lite)',
    displayFa: 'بخش رایگان (Lite)',
  },
  pro: {
    tier: 'pro',
    planTier: 'pro',
    fileSuffix: 'Pro',
    filename: 'SentraVPN-Pro.json',
    profileTitle: 'SentraVPN (Pro)',
    displayFa: 'بخش ویژه (Pro)',
  },
  flow_plus: {
    tier: 'flow_plus',
    planTier: 'flow_plus',
    fileSuffix: 'FlowPlus',
    filename: 'SentraVPN-FlowPlus.json',
    profileTitle: 'SentraVPN (Flow+)',
    displayFa: 'بخش پلاس (Flow+)',
  },
};

export function normalizeIosExportTier(raw?: string | null): IosExportTier | null {
  const clean = String(raw || '').trim().toLowerCase();
  if (clean === 'lite' || clean === 'pro' || clean === 'flow_plus') {
    return clean;
  }
  return null;
}

export function getIosExportTierMeta(tier: IosExportTier): IosExportTierMeta {
  return IOS_EXPORT_TIER_MAP[tier];
}

export function canPlanAccessIosExportTier(
  userPlanTier: PlanTier,
  targetTier: IosExportTier
): boolean {
  if (userPlanTier === 'flow_plus') return true;
  if (userPlanTier === 'pro') return targetTier === 'lite' || targetTier === 'pro';
  return targetTier === 'lite';
}

export interface CompileIosTierExportOptions {
  tier: IosExportTier;
  preserveOrder?: boolean;
  onError?: (source: string, errorDetails: string) => void;
}

/**
 * Compiles the full Quality-Engine-verified JSON node repository for a specific
 * plan section (`lite`, `pro`, `flow_plus`), compatible with both Hiddify and sing-box on iOS:
 * - Includes ALL healthy active Quality-Engine nodes belonging to `tier` (no Top-5 cap)
 * - Preserves original protocols & transport/TLS/Reality settings without injecting `mux`
 * - Uses standardized clean node tags strictly formatted as `{CountryName} #{index}`
 * - Exposes `"Auto-Best"` (`urltest`) and `"SentraVPN"` (`selector`) at top of `outbounds`
 * - Uses iOS TUN inbound (`172.19.0.1/30`) & Iranian domain direct split tunneling without `geosite`/`geoip`
 */
export function compileIosTierExportConfig(
  coreOutbounds: OutboundRow[],
  donatedOutbounds: DonatedOutboundRow[],
  options: CompileIosTierExportOptions
): { config: Record<string, unknown>; nodeCount: number; meta: IosExportTierMeta } {
  const meta = getIosExportTierMeta(options.tier);
  const planTier = meta.planTier;

  const sortHealthyDonated = (rows: DonatedOutboundRow[]): DonatedOutboundRow[] => {
    const healthy = rows.filter((row) => {
      const st = String(row.status || '').trim().toLowerCase();
      if (st && st !== 'active') return false;
      const baseHealth =
        typeof row.health_score === 'number' && Number.isFinite(row.health_score)
          ? row.health_score
          : 100;
      if (baseHealth <= 0) return false;
      return computeEffectiveNodeScore(baseHealth, row.client_fail_reports) > 0;
    });
    if (options.preserveOrder) {
      return healthy;
    }
    return healthy.sort((a, b) => {
      const scoreA = computeEffectiveNodeScore(a.health_score ?? 100, a.client_fail_reports);
      const scoreB = computeEffectiveNodeScore(b.health_score ?? 100, b.client_fail_reports);
      if (scoreB !== scoreA) return scoreB - scoreA;
      if ((b.is_official || 0) !== (a.is_official || 0)) {
        return (b.is_official || 0) - (a.is_official || 0);
      }
      const pingA = Number(a.latency_ms) > 0 ? Number(a.latency_ms) : 9999;
      const pingB = Number(b.latency_ms) > 0 ? Number(b.latency_ms) : 9999;
      return pingA - pingB;
    });
  };

  let healthyTierDonated = sortHealthyDonated(
    filterDonatedForPlanTier(donatedOutbounds, planTier)
  );

  let tierCore = coreOutbounds.filter((ob) => {
    if (ob.is_active === 0) return false;
    if (planTier === 'flow_plus') return true;
    if (planTier === 'pro') return ob.mode_category !== 'gaming';
    return (
      ob.mode_category === 'web_browsing' ||
      ob.mode_category === 'download' ||
      ob.mode_category === 'all'
    );
  });

  if (
    healthyTierDonated.length === 0 &&
    !tierCore.some((ob) => ob.is_active !== 0 && ob.server_address !== '127.0.0.1')
  ) {
    healthyTierDonated = sortHealthyDonated(donatedOutbounds);
    tierCore = coreOutbounds.filter(
      (ob) => ob.is_active !== 0 && ob.server_address !== '127.0.0.1'
    );
  }

  const tagAllocator = createUniqueTagAllocator(['Auto-Best', 'SentraVPN', 'direct']);
  const outboundTags: string[] = [];
  const concreteOutbounds: Record<string, unknown>[] = [];

  for (const dob of healthyTierDonated) {
    const parsed = resolveValidatedOutboundFromRow(
      dob,
      'singboxCompiler.ts (iOS Export)',
      options.onError
    );
    if (!parsed) continue;
    const cleanTag = tagAllocator.reserveForNode({
      displayName: dob.display_name,
      countryCode: dob.country_code,
      countryName: dob.country_name,
    })!;
    const renamedOutbound = renameOutboundNonDestructively(parsed, cleanTag);
    outboundTags.push(cleanTag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedOutbound));
  }

  const hasRealNodes =
    outboundTags.length > 0 ||
    tierCore.some((ob) => ob.server_address !== '127.0.0.1');

  for (const ob of tierCore) {
    if (hasRealNodes && ob.server_address === '127.0.0.1') continue;
    const cleanTag = tagAllocator.reserveForNode({
      countryCode: ob.country_code,
      countryName: null,
    })!;
    const built = buildCoreOutboundNode(ob, cleanTag);
    if (!built) continue;
    const renamedCore = renameOutboundNonDestructively(
      built as unknown as Record<string, unknown>,
      cleanTag
    );
    outboundTags.push(cleanTag);
    concreteOutbounds.push(sanitizeOutboundTlsFields(renamedCore));
  }

  const concreteCount = concreteOutbounds.length;

  if (outboundTags.length === 0) {
    const fallbackTag = tagAllocator.reserveExact(formatBrandedDisplayName('XX', 'Global', 1));
    outboundTags.push(fallbackTag);
    concreteOutbounds.push({
      type: 'direct',
      tag: fallbackTag,
    });
  }

  const config: Record<string, unknown> = {
    log: {
      level: 'info',
      timestamp: true,
    },
    dns: {
      servers: [
        {
          type: 'fakeip',
          tag: 'dns-fakeip',
          inet4_range: '198.18.0.0/15',
          inet6_range: 'fc00::/18',
        },
        {
          type: 'https',
          tag: 'dns-doh',
          server: '1.1.1.1',
          server_port: 443,
          path: '/dns-query',
          detour: 'SentraVPN',
        },
        {
          type: 'local',
          tag: 'dns-direct',
        },
      ],
      rules: [
        {
          domain_suffix: [...IOS_IR_DIRECT_DOMAINS],
          server: 'dns-direct',
        },
        {
          clash_mode: 'Direct',
          server: 'dns-direct',
        },
        {
          clash_mode: 'Global',
          server: 'dns-fakeip',
        },
        {
          query_type: ['A', 'AAAA'],
          server: 'dns-fakeip',
        },
      ],
      final: 'dns-doh',
      strategy: 'prefer_ipv4',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        inet4_address: '172.19.0.1/30',
        mtu: 1400,
        auto_route: true,
        strict_route: true,
        stack: 'system',
      },
    ],
    outbounds: [
      {
        type: 'urltest',
        tag: 'Auto-Best',
        outbounds: outboundTags,
        url: 'https://www.gstatic.com/generate_204',
        interval: '3m',
        tolerance: 80,
        interrupt_exist_connections: false,
      },
      {
        type: 'selector',
        tag: 'SentraVPN',
        outbounds: ['Auto-Best', ...outboundTags, 'direct'],
        default: 'Auto-Best',
      },
      {
        type: 'urltest',
        tag: 'Sentra Game',
        outbounds: outboundTags,
        url: 'https://www.gstatic.com/generate_204',
        interval: '2m',
        tolerance: 15,
        interrupt_exist_connections: false,
      },
      ...concreteOutbounds,
      {
        type: 'direct',
        tag: 'direct',
      },
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-direct',
      rules: [
        {
          action: 'sniff',
          timeout: '300ms',
        },
        {
          protocol: 'dns',
          action: 'hijack-dns',
        },
        {
          ip_is_private: true,
          outbound: 'direct',
        },
        {
          domain_suffix: [...IOS_IR_DIRECT_DOMAINS],
          outbound: 'direct',
        },
        ...buildSingboxGameRoutingRules('Sentra Game'),
        {
          clash_mode: 'Direct',
          outbound: 'direct',
        },
        {
          clash_mode: 'Global',
          outbound: 'SentraVPN',
        },
      ],
      final: 'SentraVPN',
    },
  };

  return { config, nodeCount: concreteCount, meta };
}

