import type { IranIspProfile } from '../../../shared/iranIsps';
import type { GamingAccessInfo, WgGamingNode, WgGamingNodeBenchmark } from '../types/sentra';
import { isValidDnsIpv4 } from '../data/gamingDns';
import { HYBRID_GAME_UDP_PORT_RANGES } from './hybridGamingConfig';
import {
  validateSingbox114Config,
  type SingboxConfigValidationResult,
} from './singboxConfig';

export const GAMING_TRIAL_DURATION_SECONDS = 86400; // 24 hours
export const GAMING_DNS_PLAN_PRICE_TOMAN = 80000;

export interface ClientGamingEntitlementState {
  allowed: boolean;
  accessSource:
    | 'pro'
    | 'flow_plus'
    | 'gaming_dns'
    | 'free_trial_active'
    | 'free_trial_unstarted'
    | 'trial_expired';
  planType: 'free' | 'gaming_dns' | 'pro' | 'flow_plus';
  isProOrFlow: boolean;
  isPaidGamingDns: boolean;
  isTrialActive: boolean;
  isTrialUnstarted: boolean;
  isTrialExpired: boolean;
  trialStartedAt: number | null;
  trialExpiresAt: number | null;
  trialRemainingSeconds: number;
  gamingDnsExpiresAt: number | null;
  gamingDnsRemainingSeconds: number;
  priceToman: number;
}

function toEpochSec(raw: unknown): number | null {
  if (raw === null || raw === undefined || raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return null;
  return n > 1e11 ? Math.floor(n / 1000) : Math.floor(n);
}

/**
 * Evaluates a user's live Gaming DNS access state from bootstrap / activate-session metadata.
 */
export function evaluateClientGamingAccess(
  input: {
    plan_tier?: string | null;
    plan_type?: string | null;
    tier?: string | null;
    status?: string | null;
    expires_at?: string | null;
    gaming_trial_started_at?: number | null;
    gaming_dns_expires_at?: number | null;
    gaming_access?: GamingAccessInfo | null;
  } | null | undefined,
  nowSec = Math.floor(Date.now() / 1000)
): ClientGamingEntitlementState {
  const ga = input?.gaming_access;
  const rawPlanTier = String(ga?.plan_tier || input?.plan_tier || 'free').toLowerCase();
  const rawTier = String(input?.tier || '').toLowerCase();
  const isProTier =
    rawPlanTier === 'pro' ||
    rawPlanTier === 'flow_plus' ||
    rawTier.includes('pro') ||
    rawTier.includes('flow');

  const subExpiresMs = input?.expires_at ? Date.parse(input.expires_at) : NaN;
  const subNotExpired = !Number.isFinite(subExpiresMs) || subExpiresMs > nowSec * 1000;
  const subStatusActive = !input?.status || input.status === 'active';
  const isPaidVpnActive = isProTier && subStatusActive && subNotExpired;

  const gamingDnsExpiresAt = toEpochSec(
    ga?.gaming_dns_expires_at ?? input?.gaming_dns_expires_at
  );
  const gamingDnsRemaining =
    gamingDnsExpiresAt !== null ? Math.max(0, gamingDnsExpiresAt - nowSec) : 0;
  const isPaidGamingDns = gamingDnsExpiresAt !== null && gamingDnsExpiresAt > nowSec;

  const trialStartedAt = toEpochSec(
    ga?.gaming_trial_started_at ?? input?.gaming_trial_started_at
  );
  const trialExpiresAt =
    trialStartedAt !== null ? trialStartedAt + GAMING_TRIAL_DURATION_SECONDS : null;
  const trialRemaining =
    trialExpiresAt !== null ? Math.max(0, trialExpiresAt - nowSec) : GAMING_TRIAL_DURATION_SECONDS;

  if (isPaidVpnActive) {
    const planType = rawPlanTier === 'flow_plus' || rawTier.includes('flow') ? 'flow_plus' : 'pro';
    return {
      allowed: true,
      accessSource: planType,
      planType,
      isProOrFlow: true,
      isPaidGamingDns,
      isTrialActive: false,
      isTrialUnstarted: false,
      isTrialExpired: false,
      trialStartedAt,
      trialExpiresAt,
      trialRemainingSeconds: 0,
      gamingDnsExpiresAt,
      gamingDnsRemainingSeconds: gamingDnsRemaining,
      priceToman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (isPaidGamingDns) {
    return {
      allowed: true,
      accessSource: 'gaming_dns',
      planType: 'gaming_dns',
      isProOrFlow: false,
      isPaidGamingDns: true,
      isTrialActive: false,
      isTrialUnstarted: false,
      isTrialExpired: false,
      trialStartedAt,
      trialExpiresAt,
      trialRemainingSeconds: 0,
      gamingDnsExpiresAt,
      gamingDnsRemainingSeconds: gamingDnsRemaining,
      priceToman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (trialStartedAt === null) {
    return {
      allowed: true,
      accessSource: 'free_trial_unstarted',
      planType: 'free',
      isProOrFlow: false,
      isPaidGamingDns: false,
      isTrialActive: false,
      isTrialUnstarted: true,
      isTrialExpired: false,
      trialStartedAt: null,
      trialExpiresAt: null,
      trialRemainingSeconds: GAMING_TRIAL_DURATION_SECONDS,
      gamingDnsExpiresAt,
      gamingDnsRemainingSeconds: 0,
      priceToman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  if (nowSec - trialStartedAt <= GAMING_TRIAL_DURATION_SECONDS) {
    return {
      allowed: true,
      accessSource: 'free_trial_active',
      planType: 'free',
      isProOrFlow: false,
      isPaidGamingDns: false,
      isTrialActive: true,
      isTrialUnstarted: false,
      isTrialExpired: false,
      trialStartedAt,
      trialExpiresAt,
      trialRemainingSeconds: trialRemaining,
      gamingDnsExpiresAt,
      gamingDnsRemainingSeconds: 0,
      priceToman: GAMING_DNS_PLAN_PRICE_TOMAN,
    };
  }

  return {
    allowed: false,
    accessSource: 'trial_expired',
    planType: 'free',
    isProOrFlow: false,
    isPaidGamingDns: false,
    isTrialActive: false,
    isTrialUnstarted: false,
    isTrialExpired: true,
    trialStartedAt,
    trialExpiresAt,
    trialRemainingSeconds: 0,
    gamingDnsExpiresAt,
    gamingDnsRemainingSeconds: 0,
    priceToman: GAMING_DNS_PLAN_PRICE_TOMAN,
  };
}

/**
 * Formats remaining trial seconds into compact countdown text (e.g., `23h 14m`).
 */
export function formatTrialCountdown(remainingSeconds: number, lang: 'en' | 'fa' = 'en'): string {
  const safe = Math.max(0, Math.floor(Number(remainingSeconds) || 0));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const seconds = safe % 60;

  if (lang === 'fa') {
    if (hours > 0) {
      return `${hours} ساعت و ${String(minutes).padStart(2, '0')} دقیقه`;
    }
    return `${minutes} دقیقه و ${String(seconds).padStart(2, '0')} ثانیه`;
  }

  if (hours > 0) {
    return `${hours}h ${String(minutes).padStart(2, '0')}m`;
  }
  return `${minutes}m ${String(seconds).padStart(2, '0')}s`;
}

/**
 * Resolves carrier-tuned WireGuard MTU strictly:
 * - `1280` for Iranian mobile & TD-LTE wireless carriers (MCI, Irancell, Rightel, Shatel Mobile, Mobinnet)
 * - `1380` for fixed broadband fiber/ADSL ISPs (Shatel, TCI, Asiatech, ParsOnline, Sabanet)
 */
export function resolveCarrierWgMtu(
  nodeMtu: number | null | undefined,
  ispProfile?: Pick<IranIspProfile, 'type' | 'id'> | null
): number {
  const base = Number.isFinite(Number(nodeMtu)) ? Math.round(Number(nodeMtu)) : 1320;
  const clamped = Math.min(1380, Math.max(1280, base));
  if (!ispProfile) return clamped;

  if (ispProfile.type === 'mobile' || ispProfile.type === 'wireless') {
    // MCI / Irancell / Rightel / Shatel Mobile / Mobinnet encapsulation safety
    return 1280;
  }
  // Fixed broadband (Shatel, TCI, Asiatech, ParsOnline, Sabanet)
  return 1380;
}

/**
 * Parses `host:port` (including IPv6 `[addr]:port`) cleanly.
 */
export function parseWgEndpoint(endpoint: string): { server: string; serverPort: number } {
  const clean = String(endpoint || '').trim();
  const match = /^(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]{1,253}):(\d{1,5})$/.exec(clean);
  if (!match) {
    return { server: clean.replace(/:\d+$/, '') || '127.0.0.1', serverPort: 51820 };
  }
  return {
    server: match[1].replace(/^\[|\]$/g, ''),
    serverPort: Math.min(65535, Math.max(1, Number(match[2]) || 51820)),
  };
}

/**
 * Scores & ranks WireGuard gaming nodes based on real user-ISP latency, jitter, packet loss,
 * game-specific affinity, target server region, and Iranian carrier regional routing.
 */
export function rankWireguardGamingNodes(
  nodes: WgGamingNode[],
  probeById: Map<
    number,
    { latencyMs: number | null; jitterMs: number | null; packetLossPct: number; reachable: boolean }
  >,
  options: {
    gameId?: string;
    targetRegion?: string | null;
    ispProfile?: Pick<IranIspProfile, 'id' | 'type'> | null;
  } = {}
): WgGamingNodeBenchmark[] {
  const cleanGame = String(options.gameId || 'all').trim().toLowerCase();
  const cleanTargetRegion = String(options.targetRegion || 'auto').trim().toUpperCase();
  const hasExplicitRegion = Boolean(cleanTargetRegion && cleanTargetRegion !== 'AUTO');

  const preferredRegions =
    options.ispProfile?.type === 'mobile' || options.ispProfile?.type === 'wireless'
      ? new Set(['AE', 'TR', 'DE', 'BH', 'OM'])
      : new Set(['DE', 'TR', 'AE', 'NL', 'FI', 'FR']);

  const scored: WgGamingNodeBenchmark[] = nodes.map((node) => {
    const probe = probeById.get(node.id);
    const reachable = Boolean(probe?.reachable && typeof probe.latencyMs === 'number');
    const latencyMs = reachable ? Math.round(probe!.latencyMs!) : null;
    const jitterMs = reachable && typeof probe?.jitterMs === 'number' ? Math.round(probe.jitterMs) : null;
    const packetLossPct = probe ? Math.min(100, Math.max(0, Math.round(probe.packetLossPct))) : 100;

    const games = Array.isArray(node.supported_games)
      ? node.supported_games.map((g) => String(g).toLowerCase())
      : String(node.supported_games || 'all')
          .split(/[,\s]+/)
          .map((g) => g.trim().toLowerCase())
          .filter(Boolean);

    const nodeRegion = String(node.region || '').trim().toUpperCase();
    const isGameSpecific = cleanGame !== 'all' && games.includes(cleanGame);
    const isGameCompatible = games.length === 0 || games.includes('all') || games.includes('*') || isGameSpecific;
    const isExactTargetRegion = hasExplicitRegion && nodeRegion === cleanTargetRegion;
    const isPreferredRegion = preferredRegions.has(nodeRegion);

    let score = Number.POSITIVE_INFINITY;
    if (reachable && latencyMs !== null) {
      // Lower score is better: weighted RTT + jitter penalty + heavy packet-loss penalty
      score =
        latencyMs +
        (jitterMs ?? 0) * 1.8 +
        packetLossPct * 8 -
        (isGameSpecific ? 12 : 0) -
        (isExactTargetRegion ? 30 : 0) +
        (hasExplicitRegion && !isExactTargetRegion ? 40 : 0) -
        (!hasExplicitRegion && isPreferredRegion ? 6 : 0) +
        (isGameCompatible ? 0 : 45);
    }

    return {
      node,
      latencyMs,
      jitterMs,
      packetLossPct,
      reachable,
      gameMatch: isGameSpecific,
      recommendedMtu: resolveCarrierWgMtu(node.recommended_mtu ?? node.mtu, options.ispProfile),
      score,
    };
  });

  return scored.sort((a, b) => {
    if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
    if (a.score !== b.score) return a.score - b.score;
    return (a.latencyMs ?? 9999) - (b.latencyMs ?? 9999);
  });
}

function sanitizeConfField(raw: unknown, fallback = ''): string {
  const cleaned = String(raw ?? fallback)
    .replace(/[\r\n\x00-\x1f\x7f]/g, '')
    .trim();
  return cleaned || fallback;
}

/**
 * Generates a standard copyable WireGuard `.conf` file for desktop/mobile WireGuard clients.
 */
export function buildWireguardConfText(
  node: WgGamingNode,
  options: {
    ispProfile?: Pick<IranIspProfile, 'type' | 'id'> | null;
    primaryDns?: string | null;
    localAddress?: string | null;
  } = {}
): string {
  const mtu = resolveCarrierWgMtu(node.recommended_mtu ?? node.mtu, options.ispProfile);
  const dns =
    options.primaryDns && isValidDnsIpv4(options.primaryDns)
      ? options.primaryDns.trim()
      : '10.202.10.10';
  const address = sanitizeConfField(options.localAddress, '10.66.66.2/32, fd42:42:42::2/128');
  const privateKey = sanitizeConfField(node.private_key_or_template, 'REPLACE_WITH_PRIVATE_KEY');
  const publicKey = sanitizeConfField(node.public_key);
  const allowedIps = sanitizeConfField(node.allowed_ips, '0.0.0.0/0, ::/0');
  const endpoint = sanitizeConfField(node.endpoint);
  const nodeName = sanitizeConfField(node.name, 'Sentra Gaming WireGuard');

  return [
    `# Sentra Gaming WireGuard — ${nodeName} (${sanitizeConfField(node.region, 'DE')})`,
    '[Interface]',
    `PrivateKey = ${privateKey}`,
    `Address = ${address}`,
    `DNS = ${dns}`,
    `MTU = ${mtu}`,
    '',
    '[Peer]',
    `PublicKey = ${publicKey}`,
    `AllowedIPs = ${allowedIps}`,
    `Endpoint = ${endpoint}`,
    'PersistentKeepalive = 25',
  ].join('\n');
}

/**
 * Builds a strict sing-box 1.14+ configuration routing selected game executables (`process_name` on Desktop),
 * game domains, and UDP game ports through the #1 optimal WireGuard gaming outbound
 * with Iranian carrier-tuned MTU (1280 for mobile/wireless, 1380 for fixed broadband).
 */
export function buildWireguardGamingSingboxConfig(params: {
  node: WgGamingNode;
  gameProfile?: {
    id?: string;
    testDomains?: string[];
    processNames?: string[];
  } | null;
  ispProfile?: IranIspProfile | null;
  primaryDns?: string | null;
  secondaryDns?: string | null;
  bypassIranSites?: boolean;
  platform?: 'android' | 'desktop';
  splitByProcess?: boolean;
}): SingboxConfigValidationResult {
  const {
    node,
    gameProfile,
    ispProfile = null,
    bypassIranSites = true,
    platform = 'desktop',
    splitByProcess = true,
  } = params;
  const parsedEp = parseWgEndpoint(node.endpoint);
  const server = node.server || parsedEp.server;
  const serverPort = node.server_port || parsedEp.serverPort;
  const mtu = resolveCarrierWgMtu(node.recommended_mtu ?? node.mtu, ispProfile);

  const safePrimaryDns =
    params.primaryDns && isValidDnsIpv4(params.primaryDns)
      ? params.primaryDns.trim()
      : '10.202.10.10';
  const safeSecondaryDns =
    params.secondaryDns &&
    isValidDnsIpv4(params.secondaryDns) &&
    params.secondaryDns.trim() !== safePrimaryDns
      ? params.secondaryDns.trim()
      : null;

  const gameDomains = Array.isArray(gameProfile?.testDomains)
    ? gameProfile!.testDomains
        .map((d) => String(d || '').trim().toLowerCase())
        .filter((d) => d.includes('.'))
    : ['auth.riotgames.com'];

  const isDesktop = platform !== 'android';
  const gameProcessNames =
    isDesktop && splitByProcess && Array.isArray(gameProfile?.processNames)
      ? Array.from(
          new Set(
            gameProfile!.processNames
              .map((p) => String(p || '').trim())
              .filter((p) => p.length > 0 && p.length <= 128)
          )
        )
      : [];

  const dnsServers: Array<Record<string, unknown>> = [
    {
      type: 'udp',
      tag: 'dns-gaming',
      server: safePrimaryDns,
      server_port: 53,
    },
  ];
  if (safeSecondaryDns) {
    dnsServers.push({
      type: 'udp',
      tag: 'dns-gaming-secondary',
      server: safeSecondaryDns,
      server_port: 53,
    });
  }

  const routeRules: Array<Record<string, unknown>> = [
    { action: 'sniff', timeout: '300ms' },
    { protocol: 'dns', action: 'hijack-dns' },
    { ip_is_private: true, outbound: 'direct' },
  ];

  // Desktop process-name routing: isolate selected game executables into the WireGuard gaming tunnel
  // while keeping background Windows updates / browsers direct.
  if (gameProcessNames.length > 0) {
    routeRules.push({
      process_name: gameProcessNames,
      outbound: 'wg-gaming-out',
    });
  }

  routeRules.push(
    {
      domain_suffix: gameDomains,
      outbound: 'wg-gaming-out',
    },
    {
      network: 'udp',
      port_range: HYBRID_GAME_UDP_PORT_RANGES,
      outbound: 'wg-gaming-out',
    }
  );

  const rawConfig: Record<string, unknown> = {
    log: {
      level: 'warn',
      timestamp: true,
    },
    dns: {
      servers: dnsServers,
      final: 'dns-gaming',
      strategy: 'prefer_ipv4',
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-wg-gaming',
        interface_name: 'sentra-wg-game',
        address: ['172.19.0.1/30'],
        mtu,
        auto_route: true,
        strict_route: true,
        stack: 'gvisor',
      },
    ],
    outbounds: [
      {
        type: 'wireguard',
        tag: 'wg-gaming-out',
        server,
        server_port: serverPort,
        local_address: ['10.66.66.2/32', 'fd42:42:42::2/128'],
        private_key: sanitizeConfField(node.private_key_or_template),
        peer_public_key: sanitizeConfField(node.public_key),
        mtu,
        workers: 2,
      },
      {
        type: 'direct',
        tag: 'direct',
      },
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-gaming',
      // On Desktop with process_name targeting, keep non-game background apps direct;
      // on Android (or when process split is disabled), route default traffic via WireGuard.
      final: gameProcessNames.length > 0 ? 'direct' : 'wg-gaming-out',
      rules: routeRules,
    },
  };

  return validateSingbox114Config(rawConfig, {
    platform,
    ispProfile,
    applyHysteresis: false,
    bypassIranSites,
  });
}

export interface PingSparklinePoint {
  index: number;
  x: number;
  y: number;
  ms: number | null;
  dropped: boolean;
}

export interface PingSparklineStats {
  windowSize: number;
  samples: Array<number | null>;
  avgMs: number | null;
  jitterMs: number | null;
  packetLossPct: number;
  minMs: number | null;
  maxMs: number | null;
  points: PingSparklinePoint[];
  polyline: string;
}

/**
 * Computes live Avg Ping, Jitter, Packet Loss %, and normalized SVG sparkline coordinates
 * for the last N samples (default 15). Null entries represent dropped/timed-out packets.
 */
export function computePingSparklineStats(
  rawSamples: Array<number | null | undefined>,
  options: { maxSamples?: number; width?: number; height?: number; padding?: number } = {}
): PingSparklineStats {
  const maxSamples = Math.max(2, options.maxSamples ?? 15);
  const width = options.width ?? 240;
  const height = options.height ?? 56;
  const pad = options.padding ?? 6;

  const sliced = (Array.isArray(rawSamples) ? rawSamples : [])
    .slice(-maxSamples)
    .map((v) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.round(v) : null));

  const valid = sliced.filter((v): v is number => v !== null);
  const total = sliced.length;

  if (total === 0) {
    return {
      windowSize: maxSamples,
      samples: [],
      avgMs: null,
      jitterMs: null,
      packetLossPct: 0,
      minMs: null,
      maxMs: null,
      points: [],
      polyline: '',
    };
  }

  const packetLossPct = Math.round(((total - valid.length) / total) * 100);
  const avgMs =
    valid.length > 0 ? Math.round(valid.reduce((s, x) => s + x, 0) / valid.length) : null;
  const minMs = valid.length > 0 ? Math.min(...valid) : null;
  const maxMs = valid.length > 0 ? Math.max(...valid) : null;

  let jitterMs: number | null = null;
  if (valid.length >= 2) {
    let diffSum = 0;
    for (let i = 1; i < valid.length; i++) {
      diffSum += Math.abs(valid[i] - valid[i - 1]);
    }
    jitterMs = Math.round(diffSum / (valid.length - 1));
  } else if (valid.length === 1) {
    jitterMs = 0;
  }

  const innerW = Math.max(10, width - pad * 2);
  const innerH = Math.max(10, height - pad * 2);
  const scaleMin = minMs !== null ? Math.max(0, minMs - 10) : 0;
  const scaleMax = maxMs !== null ? Math.max(scaleMin + 20, maxMs + 10) : 100;
  const span = Math.max(1, scaleMax - scaleMin);

  const stepX = total > 1 ? innerW / (total - 1) : 0;
  const points: PingSparklinePoint[] = sliced.map((ms, index) => {
    const x = Number((pad + (total > 1 ? index * stepX : innerW / 2)).toFixed(1));
    if (ms === null) {
      return { index, x, y: Number((height - pad).toFixed(1)), ms: null, dropped: true };
    }
    const norm = (ms - scaleMin) / span;
    const y = Number((pad + innerH * (1 - norm)).toFixed(1));
    return { index, x, y, ms, dropped: false };
  });

  const polyline = points
    .filter((p) => !p.dropped)
    .map((p) => `${p.x},${p.y}`)
    .join(' ');

  return {
    windowSize: maxSamples,
    samples: sliced,
    avgMs,
    jitterMs,
    packetLossPct,
    minMs,
    maxMs,
    points,
    polyline,
  };
}
