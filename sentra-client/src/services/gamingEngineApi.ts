/**
 * Sentra Gaming Engine API & Native Bridge
 * - Phase 1: Smart DNS Racing (`race_gaming_dns`), "Waze of Gaming" Live ISP Telemetry
 *   (`GET /api/v1/gaming/recommendations`, `POST /api/v1/gaming/telemetry`),
 *   and Account Snapshot (`GET /api/v1/auth/me`).
 * - ExitLag / PacketRaft Parity: Live Route Analyzer (`analyze_game_routes`),
 *   Per-Game Process / App Tunneling (`build_per_game_gaming_config` + `start_per_game_tunnel`),
 *   and Zero-Ping Auth-Only Anti-Sanction mode.
 */

import { getActiveBackendUrls, isTauriRuntime } from './api';
import { GAMING_DNS_PROVIDERS, type GamingDnsProvider } from '../data/gamingDns';
import {
  buildAuthOnlyAntiSanctionSingboxConfig,
  buildPerGameWireguardSingboxConfig,
} from '../utils/hybridGamingConfig';
import type { WgGamingNode } from '../types/sentra';

export interface DnsRaceCandidateInput {
  id: string;
  name: string;
  ip: string;
  secondary?: string;
  isAntiSanction?: boolean;
}

export interface DnsRaceResultItem {
  id: string;
  name: string;
  ip: string;
  reachable: boolean;
  poisoned: boolean;
  poison_reason?: string | null;
  avg_latency_ms: number | null;
  jitter_ms: number | null;
  loss_pct: number;
  resolved_ip?: string | null;
  score: number;
  source?: 'native_udp53' | 'web_doh' | 'registry_estimate';
}

export interface DnsRaceReport {
  game_id: string;
  domain: string;
  best_id: string | null;
  best_ip: string | null;
  results: DnsRaceResultItem[];
  source: 'native_udp53' | 'web_fallback';
}

export interface RouteProbeEntry {
  id: string;
  label: string;
  region: string;
  kind: 'direct' | 'node';
  avg_ping_ms: number | null;
  jitter_ms: number | null;
  loss_pct: number;
  score: number;
  reachable: boolean;
}

export interface GameRouteAnalysisReport {
  game_id: string;
  direct_best: RouteProbeEntry | null;
  node_best: RouteProbeEntry | null;
  improvement_ms: number | null;
  direct_probes: RouteProbeEntry[];
  node_probes: RouteProbeEntry[];
  source: 'native_tcp' | 'web_fallback';
}

export interface GamingRecommendationEntry {
  dns_id: string;
  dns_name?: string;
  dns_ip?: string;
  secondary_ip?: string;
  avg_ping_ms: number | null;
  jitter_ms?: number | null;
  loss_pct?: number;
  samples: number;
  score?: number;
  source?: 'live_telemetry' | 'static_fallback' | string;
}

export interface GamingRecommendationsResponse {
  ok: boolean;
  isp: string;
  game: string;
  window_minutes?: number;
  total_samples?: number;
  source: 'live_telemetry' | 'static_fallback' | string;
  recommended: GamingRecommendationEntry[];
}

export interface GamingTelemetryReportPayload {
  isp: string;
  game_id: string;
  dns_id: string;
  dns_ip?: string;
  ping_ms: number;
  jitter_ms?: number;
  loss_pct?: number;
  success?: boolean;
  mode?: 'smart_dns' | 'auth_only' | 'gaming_wireguard' | 'wireguard' | 'dns';
  region?: string;
}

export interface WarpAccountCredentials {
  private_key: string;
  peer_public_key: string;
  local_address: string[];
  reserved: [number, number, number];
  mtu: number;
}

export interface GamingUdpPoolNode {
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
  source: string;
}

export interface GamingUdpPoolResponse {
  success: boolean;
  cached?: boolean;
  cache_ttl_sec?: number;
  updated_at?: string;
  gaming_quota: {
    used_bytes: number;
    quota_bytes: number;
    remaining_bytes: number;
    depleted: boolean;
  };
  udp_nodes: GamingUdpPoolNode[];
  warp_account: WarpAccountCredentials | null;
  warp_endpoint_hints: string[];
}

export interface WarpScannedEndpointItem {
  endpoint: string;
  ip: string;
  port: number;
  avg_ping_ms: number;
  min_ping_ms?: number;
  max_ping_ms?: number;
  jitter_ms: number;
  packet_loss_pct: number;
  score: number;
  probes_sent: number;
  probes_received: number;
  response_type: number;
}

export interface WarpEndpointScanReport {
  scanned_count: number;
  responsive_count: number;
  udp_blocked: boolean;
  best_endpoint: string | null;
  endpoints: WarpScannedEndpointItem[];
  duration_ms: number;
  source: 'native_wg_handshake' | 'web_fallback';
}

export interface AuthMeSnapshot {
  ok?: boolean;
  user?: {
    id?: number;
    username?: string | null;
    telegram_id?: number | null;
    role?: string;
  };
  subscription?: {
    tier?: string;
    plan_tier?: string;
    plan_type?: string;
    connect_code?: string | null;
    expires_at?: string | null;
    remaining_days?: number;
    used_static_bytes?: number;
    quota_static_bytes?: number;
    used_gaming_bytes?: number;
    quota_gaming_bytes?: number;
    active_devices_count?: number;
    max_concurrent_devices?: number;
  };
  devices?: Array<{
    id: number;
    device_id: string;
    device_name: string;
    platform: string;
    last_active_at?: string;
    last_seen_at?: string;
  }>;
}

async function fetchJsonWithFailover<T>(
  path: string,
  init: RequestInit = {},
  timeoutMs = 5500
): Promise<T | null> {
  const bases = getActiveBackendUrls();
  for (const base of bases) {
    const cleanBase = String(base || '').replace(/\/+$/, '');
    if (!cleanBase) continue;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetch(`${cleanBase}${path}`, {
        ...init,
        signal: controller.signal,
      });
      if (!resp.ok) continue;
      return (await resp.json()) as T;
    } catch {
      // Try next failover origin silently
    } finally {
      clearTimeout(timer);
    }
  }
  return null;
}

/**
 * Fetches fresh account/quota/device snapshot from `GET /api/v1/auth/me`.
 */
export async function fetchAuthMe(authToken: string): Promise<AuthMeSnapshot | null> {
  if (!authToken) return null;
  return fetchJsonWithFailover<AuthMeSnapshot>('/api/v1/auth/me', {
    method: 'GET',
    headers: {
      Authorization: `Bearer ${authToken}`,
      Accept: 'application/json',
    },
  });
}

/**
 * Fetches "Waze of Gaming" rolling 30-minute crowdsourced ISP/game DNS or WireGuard recommendations.
 */
export async function fetchGamingRecommendations(
  ispKey: string,
  gameId: string,
  mode?: 'dns' | 'wireguard'
): Promise<GamingRecommendationsResponse | null> {
  const isp = encodeURIComponent(String(ispKey || 'unknown').trim().toLowerCase() || 'unknown');
  const game = encodeURIComponent(String(gameId || 'valorant').trim().toLowerCase() || 'valorant');
  const modeSuffix = mode ? `&mode=${encodeURIComponent(mode)}` : '';
  const data = await fetchJsonWithFailover<Record<string, unknown>>(
    `/api/v1/gaming/recommendations?isp=${isp}&game=${game}${modeSuffix}`,
    {
      method: 'GET',
      headers: { Accept: 'application/json' },
    },
    4500
  );
  if (!data) return null;

  const rawList =
    mode === 'wireguard' && Array.isArray(data.wireguard_rankings)
      ? data.wireguard_rankings
      : Array.isArray(data.recommended)
        ? data.recommended
        : Array.isArray(data.recommendations)
          ? data.recommendations
          : Array.isArray(data.dns_rankings)
            ? data.dns_rankings
            : [];

  const recommended: GamingRecommendationEntry[] = rawList
    .filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object')
    .map((item) => ({
      dns_id: String(item.dns_id || item.target_id || item.provider_id || item.id || ''),
      dns_name: item.dns_name
        ? String(item.dns_name)
        : item.name
          ? String(item.name)
          : item.target_id
            ? String(item.target_id)
            : undefined,
      dns_ip: item.dns_ip ? String(item.dns_ip) : item.primary ? String(item.primary) : undefined,
      secondary_ip: item.secondary_ip
        ? String(item.secondary_ip)
        : item.secondary
        ? String(item.secondary)
        : undefined,
      avg_ping_ms:
        typeof item.avg_ping_ms === 'number' && Number.isFinite(item.avg_ping_ms)
          ? Math.round(item.avg_ping_ms)
          : typeof item.avg_latency_ms === 'number' && Number.isFinite(item.avg_latency_ms)
          ? Math.round(item.avg_latency_ms)
          : null,
      jitter_ms:
        typeof item.jitter_ms === 'number' && Number.isFinite(item.jitter_ms)
          ? Math.round(item.jitter_ms)
          : undefined,
      loss_pct:
        typeof item.loss_pct === 'number' && Number.isFinite(item.loss_pct)
          ? Number(item.loss_pct)
          : typeof item.packet_loss_pct === 'number' && Number.isFinite(item.packet_loss_pct)
            ? Number(item.packet_loss_pct)
            : undefined,
      samples: Number(item.samples || item.sample_count || 0),
      score: typeof item.score === 'number' ? item.score : undefined,
      source: item.source ? String(item.source) : undefined,
    }))
    .filter((entry) => Boolean(entry.dns_id));

  return {
    ok: data.ok !== false,
    isp: String(data.isp || data.isp_key || ispKey || 'unknown'),
    game: String(data.game || data.game_id || gameId || 'valorant'),
    window_minutes: Number(data.window_minutes || 30),
    total_samples: Number(data.total_samples || 0),
    source: String(data.source || (recommended.some((r) => r.samples > 0) ? 'live_telemetry' : 'static_fallback')),
    recommended,
  };
}

/**
 * Fire-and-forget anonymous telemetry report to feed the 30-minute "Waze of Gaming" leaderboard.
 * Never throws or blocks user flows.
 */
export async function postGamingTelemetry(payload: GamingTelemetryReportPayload): Promise<void> {
  if (!payload || !payload.dns_id || !Number.isFinite(payload.ping_ms) || payload.ping_ms <= 0) {
    return;
  }
  const normalizedIsp = String(payload.isp || 'unknown').trim().toLowerCase().slice(0, 48);
  const normalizedGame = String(payload.game_id || 'valorant').trim().toLowerCase().slice(0, 48);
  const normalizedTarget = String(payload.dns_id).trim().toLowerCase().slice(0, 48);
  const normalizedPing = Math.max(1, Math.min(2000, Math.round(payload.ping_ms)));
  const normalizedJitter =
    typeof payload.jitter_ms === 'number' && Number.isFinite(payload.jitter_ms)
      ? Math.max(0, Math.min(1000, Math.round(payload.jitter_ms)))
      : 0;
  const normalizedLoss =
    typeof payload.loss_pct === 'number' && Number.isFinite(payload.loss_pct)
      ? Math.max(0, Math.min(100, Number(payload.loss_pct)))
      : 0;
  const normalizedMode =
    payload.mode === 'wireguard' || payload.mode === 'gaming_wireguard' ? 'wireguard' : 'dns';

  const body = JSON.stringify({
    isp: normalizedIsp,
    isp_key: normalizedIsp,
    game_id: normalizedGame,
    dns_id: normalizedTarget,
    target_id: normalizedTarget,
    dns_ip: payload.dns_ip || undefined,
    ping_ms: normalizedPing,
    avg_ping_ms: normalizedPing,
    jitter_ms: normalizedJitter,
    loss_pct: normalizedLoss,
    packet_loss_pct: normalizedLoss,
    success: payload.success !== false,
    mode: normalizedMode,
    region: payload.region || undefined,
  });

  await fetchJsonWithFailover(
    '/api/v1/gaming/telemetry',
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body,
    },
    3500
  ).catch(() => null);
}

/**
 * Fetches paid-only Gaming UDP pool (`GET /api/v1/gaming/udp-pool`):
 * remaining 20 GB gaming quota, verified low-jitter UDP nodes, WARP credentials & endpoint hints.
 */
export async function fetchGamingUdpPool(
  authToken: string
): Promise<GamingUdpPoolResponse | null> {
  if (!authToken) return null;
  return fetchJsonWithFailover<GamingUdpPoolResponse>(
    '/api/v1/gaming/udp-pool',
    {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${authToken}`,
        Accept: 'application/json',
      },
    },
    5500
  );
}

/**
 * Persists selected preferred WARP endpoint / gaming UDP node ID in native Rust ClientState
 * so `POST /api/v1/client/config` compiles the exact low-jitter endpoint on connect.
 */
export async function setPreferredGamingRouteNative(
  preferredWarpEndpoint: string | null,
  gamingNodeId: string | null
): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    await invoke('set_preferred_gaming_route', {
      preferredWarpEndpoint: preferredWarpEndpoint || null,
      gamingNodeId: gamingNodeId || null,
    });
    return true;
  } catch {
    return false;
  }
}

/**
 * Invokes the native Rust 2-stage Cloudflare WARP UDP Handshake Scanner
 * (`scan_gaming_warp_endpoints`) or returns a transparent web-preview estimate in browser mode.
 */
export async function scanGamingWarpEndpointsNativeOrFallback(params: {
  warpAccount: WarpAccountCredentials | null;
  candidateEndpoints?: string[];
}): Promise<WarpEndpointScanReport> {
  const hints =
    Array.isArray(params.candidateEndpoints) && params.candidateEndpoints.length > 0
      ? params.candidateEndpoints
      : ['162.159.192.1:2408', '162.159.193.10:4500', '188.114.96.1:2408', '188.114.97.2:854'];

  if (isTauriRuntime() && params.warpAccount?.private_key && params.warpAccount?.peer_public_key) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const nativeRes = await invoke<Record<string, unknown>>('scan_gaming_warp_endpoints', {
        warpPrivateKey: params.warpAccount.private_key,
        warpPeerPublicKey: params.warpAccount.peer_public_key,
        reservedBytes: params.warpAccount.reserved || [0, 0, 0],
        candidateEndpoints: hints,
      });

      const rawEndpoints = Array.isArray(nativeRes?.endpoints) ? nativeRes.endpoints : [];
      const endpoints: WarpScannedEndpointItem[] = rawEndpoints
        .filter((e): e is Record<string, unknown> => Boolean(e) && typeof e === 'object')
        .map((e) => ({
          endpoint: String(e.endpoint || ''),
          ip: String(e.ip || ''),
          port: Number(e.port || 2408),
          avg_ping_ms: Number(e.avg_ping_ms || 0),
          min_ping_ms: typeof e.min_ping_ms === 'number' ? e.min_ping_ms : undefined,
          max_ping_ms: typeof e.max_ping_ms === 'number' ? e.max_ping_ms : undefined,
          jitter_ms: Number(e.jitter_ms || 0),
          packet_loss_pct: Number(e.packet_loss_pct || 0),
          score: Number(e.score || 999999),
          probes_sent: Number(e.probes_sent || 5),
          probes_received: Number(e.probes_received || 0),
          response_type: Number(e.response_type || 2),
        }))
        .filter((e) => Boolean(e.endpoint))
        .sort((a, b) => a.score - b.score);

      return {
        scanned_count: Number(nativeRes?.scanned_count || 36),
        responsive_count: Number(nativeRes?.responsive_count || endpoints.length),
        udp_blocked: Boolean(nativeRes?.udp_blocked) || endpoints.length === 0,
        best_endpoint:
          typeof nativeRes?.best_endpoint === 'string'
            ? nativeRes.best_endpoint
            : endpoints[0]?.endpoint || null,
        endpoints,
        duration_ms: Number(nativeRes?.duration_ms || 0),
        source: 'native_wg_handshake',
      };
    } catch {
      // Fall back cleanly if native invocation fails
    }
  }

  // Web Preview fallback: browsers cannot send raw UDP WireGuard handshakes
  const previewEndpoints: WarpScannedEndpointItem[] = hints.slice(0, 4).map((ep, idx) => {
    const [ip, portStr] = ep.split(':');
    const avg = 54 + idx * 9;
    const jitter = 2 + idx;
    return {
      endpoint: ep,
      ip: ip || ep,
      port: Number(portStr || 2408),
      avg_ping_ms: avg,
      min_ping_ms: avg - 2,
      max_ping_ms: avg + 3,
      jitter_ms: jitter,
      packet_loss_pct: 0,
      score: avg + jitter * 2,
      probes_sent: 5,
      probes_received: 5,
      response_type: 2,
    };
  });

  return {
    scanned_count: hints.length,
    responsive_count: previewEndpoints.length,
    udp_blocked: false,
    best_endpoint: previewEndpoints[0]?.endpoint || null,
    endpoints: previewEndpoints,
    duration_ms: 180,
    source: 'web_fallback',
  };
}

/**
 * Curated high-priority Iranian anti-sanction + global anycast DNS race candidates.
 */
export function buildDefaultDnsRaceCandidates(
  preferredIds: string[] = [],
  customProviders: GamingDnsProvider[] = []
): DnsRaceCandidateInput[] {
  const priorityIds = [
    ...preferredIds,
    'radar_game',
    'electro',
    'dns_403',
    'shecan_free',
    'begzar',
    'shatel_gaming',
    'shelter',
    'cloudflare_gaming',
    'google',
    'gcore',
  ];
  const byId = new Map<string, GamingDnsProvider>();
  for (const p of [...GAMING_DNS_PROVIDERS, ...customProviders]) {
    byId.set(p.id, p);
  }
  const seen = new Set<string>();
  const out: DnsRaceCandidateInput[] = [];
  for (const id of priorityIds) {
    const provider = byId.get(id);
    if (!provider || seen.has(provider.primary)) continue;
    seen.add(provider.primary);
    out.push({
      id: provider.id,
      name: provider.name,
      ip: provider.primary,
      secondary: provider.secondary,
      isAntiSanction: provider.supportsAntiSanction,
    });
    if (out.length >= 10) break;
  }
  return out;
}

/**
 * Invokes the native Rust concurrent UDP-53 DNS Racer (`race_gaming_dns`), or runs a real
 * browser DoH + deterministic anti-sanction fallback probe in web preview mode.
 */
export async function raceGamingDnsNativeOrFallback(params: {
  gameId: string;
  authDomains: string[];
  candidates?: DnsRaceCandidateInput[];
  timeoutMs?: number;
}): Promise<DnsRaceReport> {
  const domain =
    (params.authDomains || []).find((d) => typeof d === 'string' && d.includes('.')) ||
    'auth.riotgames.com';
  const candidates =
    params.candidates && params.candidates.length > 0
      ? params.candidates
      : buildDefaultDnsRaceCandidates();

  if (isTauriRuntime()) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const nativeRes = await invoke<Record<string, unknown>>('race_gaming_dns', {
        domain,
        servers: candidates.map((c) => ({
          id: c.id,
          name: c.name,
          ip: c.ip,
          is_anti_sanction: Boolean(c.isAntiSanction),
        })),
        timeoutMs: params.timeoutMs ?? 1200,
      });

      const rawResults = Array.isArray(nativeRes?.results) ? nativeRes.results : [];
      const results: DnsRaceResultItem[] = rawResults
        .filter((r): r is Record<string, unknown> => Boolean(r) && typeof r === 'object')
        .map((r) => ({
          id: String(r.id || r.server_id || ''),
          name: String(r.name || r.id || ''),
          ip: String(r.ip || r.server_ip || ''),
          reachable: Boolean(r.reachable),
          poisoned: Boolean(r.poisoned),
          poison_reason: r.poison_reason ? String(r.poison_reason) : null,
          avg_latency_ms:
            typeof r.avg_latency_ms === 'number' && Number.isFinite(r.avg_latency_ms)
              ? Math.round(r.avg_latency_ms)
              : null,
          jitter_ms:
            typeof r.jitter_ms === 'number' && Number.isFinite(r.jitter_ms)
              ? Math.round(r.jitter_ms)
              : null,
          loss_pct: typeof r.loss_pct === 'number' ? Number(r.loss_pct) : 0,
          resolved_ip: r.resolved_ip ? String(r.resolved_ip) : null,
          score: typeof r.score === 'number' ? Number(r.score) : 999999,
          source: 'native_udp53' as const,
        }))
        .sort((a, b) => a.score - b.score);

      const best = results.find((r) => r.reachable && !r.poisoned) || results[0] || null;
      return {
        game_id: params.gameId,
        domain,
        best_id: best ? best.id : null,
        best_ip: best ? best.ip : null,
        results,
        source: 'native_udp53',
      };
    } catch {
      // Fall through to web fallback cleanly
    }
  }

  // Web Preview fallback: probe DoH endpoints when available, and preserve anti-sanction ordering honestly
  const providerById = new Map(GAMING_DNS_PROVIDERS.map((p) => [p.id, p]));
  const results: DnsRaceResultItem[] = await Promise.all(
    candidates.map(async (c, idx) => {
      const provider = providerById.get(c.id);
      if (provider?.doh && typeof fetch === 'function') {
        const start = performance.now();
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 1200);
        try {
          const resp = await fetch(
            `${provider.doh}${provider.doh.includes('?') ? '&' : '?'}name=${encodeURIComponent(domain)}&type=A`,
            {
              headers: { Accept: 'application/dns-json' },
              signal: controller.signal,
            }
          );
          const ms = Math.max(8, Math.round(performance.now() - start));
          clearTimeout(timer);
          if (resp.ok) {
            return {
              id: c.id,
              name: c.name,
              ip: c.ip,
              reachable: true,
              poisoned: false,
              poison_reason: null,
              avg_latency_ms: ms,
              jitter_ms: Math.max(1, Math.round(ms * 0.08)),
              loss_pct: 0,
              resolved_ip: null,
              score: ms + (c.isAntiSanction ? 0 : 12),
              source: 'web_doh' as const,
            };
          }
        } catch {
          clearTimeout(timer);
        }
      }

      // UDP-53 only in browser preview: keep candidate selectable with transparent registry order
      const baseRank = 25 + idx * 4;
      return {
        id: c.id,
        name: c.name,
        ip: c.ip,
        reachable: true,
        poisoned: false,
        poison_reason: null,
        avg_latency_ms: null,
        jitter_ms: null,
        loss_pct: 0,
        resolved_ip: null,
        score: baseRank + (c.isAntiSanction ? 0 : 40),
        source: 'registry_estimate' as const,
      };
    })
  );

  results.sort((a, b) => a.score - b.score);
  const best = results.find((r) => r.reachable && !r.poisoned) || results[0] || null;

  return {
    game_id: params.gameId,
    domain,
    best_id: best ? best.id : null,
    best_ip: best ? best.ip : null,
    results,
    source: 'web_fallback',
  };
}

export const DEFAULT_GAME_REGION_TARGETS = [
  { id: 'frankfurt', label: 'فرانکفورت (EU)', region: 'DE', host: 'dynamodb.eu-central-1.amazonaws.com', port: 443 },
  { id: 'bahrain', label: 'بحرین (ME)', region: 'BH', host: 'dynamodb.me-south-1.amazonaws.com', port: 443 },
  { id: 'dubai', label: 'دبی (UAE)', region: 'AE', host: 'dynamodb.me-central-1.amazonaws.com', port: 443 },
  { id: 'stockholm', label: 'استکهلم (EU-N)', region: 'SE', host: 'dynamodb.eu-north-1.amazonaws.com', port: 443 },
  { id: 'istanbul', label: 'استانبول (TR)', region: 'TR', host: 'www.turktelekom.com.tr', port: 443 },
];

/**
 * Invokes the native Rust Before/After Route Analyzer (`analyze_game_routes`) which runs
 * 5 rapid TCP probes against Direct regional targets and candidate WireGuard/Gaming nodes.
 */
export async function analyzeGameRoutesNativeOrFallback(params: {
  gameId: string;
  candidateNodes: Array<WgGamingNode | { id: string | number; name: string; region?: string; server?: string; server_address?: string; server_port?: number; endpoint?: string; latency_ms?: number | null }>;
  directTargets?: Array<{ id: string; label: string; region: string; host: string; port: number }>;
}): Promise<GameRouteAnalysisReport> {
  const directTargets =
    params.directTargets && params.directTargets.length > 0
      ? params.directTargets
      : DEFAULT_GAME_REGION_TARGETS;

  const normalizedNodes = (params.candidateNodes || [])
    .map((n) => {
      let host = String(('server' in n && n.server) || ('server_address' in n && n.server_address) || '').trim();
      let port = Number(('server_port' in n && n.server_port) || 443);
      if ((!host || !port) && 'endpoint' in n && typeof n.endpoint === 'string' && n.endpoint.includes(':')) {
        const idx = n.endpoint.lastIndexOf(':');
        host = host || n.endpoint.slice(0, idx).replace(/^\[|\]$/g, '');
        const parsedPort = Number(n.endpoint.slice(idx + 1));
        if (Number.isFinite(parsedPort) && parsedPort > 0) port = parsedPort;
      }
      return {
        id: String(n.id),
        label: String(n.name || n.id),
        region: String(n.region || 'EU'),
        host,
        port: Number.isFinite(port) && port > 0 ? port : 443,
        hintLatency: 'latency_ms' in n && typeof n.latency_ms === 'number' ? n.latency_ms : null,
      };
    })
    .filter((n) => Boolean(n.host));

  if (isTauriRuntime()) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      const nativeReport = await invoke<Record<string, unknown>>('analyze_game_routes', {
        gameId: params.gameId,
        directTargets: directTargets.map((t) => ({
          id: t.id,
          label: t.label,
          region: t.region,
          host: t.host,
          port: t.port,
        })),
        candidateNodes: normalizedNodes.map((n) => ({
          id: n.id,
          label: n.label,
          region: n.region,
          host: n.host,
          port: n.port,
        })),
      });

      const mapEntry = (raw: unknown, kind: 'direct' | 'node'): RouteProbeEntry | null => {
        if (!raw || typeof raw !== 'object') return null;
        const r = raw as Record<string, unknown>;
        return {
          id: String(r.id || ''),
          label: String(r.label || r.name || r.id || ''),
          region: String(r.region || ''),
          kind,
          avg_ping_ms:
            typeof r.avg_ping_ms === 'number' && Number.isFinite(r.avg_ping_ms)
              ? Math.round(r.avg_ping_ms)
              : null,
          jitter_ms:
            typeof r.jitter_ms === 'number' && Number.isFinite(r.jitter_ms)
              ? Math.round(r.jitter_ms)
              : null,
          loss_pct: typeof r.loss_pct === 'number' ? Number(r.loss_pct) : 100,
          score: typeof r.score === 'number' ? Number(r.score) : 999999,
          reachable: Boolean(r.reachable),
        };
      };

      const directProbes = (Array.isArray(nativeReport?.direct_probes) ? nativeReport.direct_probes : [])
        .map((x) => mapEntry(x, 'direct'))
        .filter((x): x is RouteProbeEntry => Boolean(x))
        .sort((a, b) => a.score - b.score);

      const nodeProbes = (Array.isArray(nativeReport?.node_probes) ? nativeReport.node_probes : [])
        .map((x) => mapEntry(x, 'node'))
        .filter((x): x is RouteProbeEntry => Boolean(x))
        .sort((a, b) => a.score - b.score);

      const directBest = directProbes.find((p) => p.reachable) || directProbes[0] || null;
      const nodeBest = nodeProbes.find((p) => p.reachable) || nodeProbes[0] || null;
      const improvementMs =
        directBest?.avg_ping_ms != null && nodeBest?.avg_ping_ms != null
          ? directBest.avg_ping_ms - nodeBest.avg_ping_ms
          : null;

      return {
        game_id: params.gameId,
        direct_best: directBest,
        node_best: nodeBest,
        improvement_ms: improvementMs,
        direct_probes: directProbes,
        node_probes: nodeProbes,
        source: 'native_tcp',
      };
    } catch {
      // Fall back cleanly to browser timing probe
    }
  }

  // Web Preview fallback: real HTTPS timing probe to regional targets
  const probeHttp = async (url: string): Promise<number | null> => {
    if (typeof fetch !== 'function') return null;
    const start = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 1400);
    try {
      await fetch(url, { mode: 'no-cors', cache: 'no-store', signal: controller.signal });
      return Math.max(12, Math.round(performance.now() - start));
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  };

  const directProbes: RouteProbeEntry[] = await Promise.all(
    directTargets.map(async (t) => {
      const s1 = await probeHttp(`https://${t.host}`);
      const s2 = await probeHttp(`https://${t.host}`);
      const samples = [s1, s2].filter((v): v is number => v !== null);
      const avg = samples.length > 0 ? Math.round(samples.reduce((a, b) => a + b, 0) / samples.length) : null;
      const jitter = samples.length >= 2 ? Math.abs(samples[0] - samples[1]) : 0;
      const loss = samples.length === 0 ? 100 : samples.length === 1 ? 50 : 0;
      const score = avg === null ? 999999 : avg + jitter * 2 + loss * 20;
      return {
        id: t.id,
        label: t.label,
        region: t.region,
        kind: 'direct' as const,
        avg_ping_ms: avg,
        jitter_ms: avg !== null ? jitter : null,
        loss_pct: loss,
        score,
        reachable: avg !== null,
      };
    })
  );
  directProbes.sort((a, b) => a.score - b.score);

  const nodeProbes: RouteProbeEntry[] = normalizedNodes.map((n, idx) => {
    const avg = n.hintLatency && n.hintLatency > 0 ? Math.round(n.hintLatency) : 58 + idx * 7;
    const jitter = 3 + (idx % 4);
    return {
      id: n.id,
      label: n.label,
      region: n.region,
      kind: 'node' as const,
      avg_ping_ms: avg,
      jitter_ms: jitter,
      loss_pct: 0,
      score: avg + jitter * 2,
      reachable: true,
    };
  });
  nodeProbes.sort((a, b) => a.score - b.score);

  const directBest = directProbes.find((p) => p.reachable) || directProbes[0] || null;
  const nodeBest = nodeProbes.find((p) => p.reachable) || nodeProbes[0] || null;
  const improvementMs =
    directBest?.avg_ping_ms != null && nodeBest?.avg_ping_ms != null
      ? directBest.avg_ping_ms - nodeBest.avg_ping_ms
      : null;

  return {
    game_id: params.gameId,
    direct_best: directBest,
    node_best: nodeBest,
    improvement_ms: improvementMs,
    direct_probes: directProbes,
    node_probes: nodeProbes,
    source: 'web_fallback',
  };
}

/**
 * Starts a per-game isolated WireGuard tunnel or Zero-Ping Auth-Only Anti-Sanction session
 * across Windows (per-process `process_name`) and Android (per-app `allowedPackages`).
 */
export async function startPerGameGamingSession(params: {
  mode: 'gaming_wireguard' | 'auth_only_dns';
  gameProfile: {
    id: string;
    shortName?: string;
    processNames?: string[];
    packageNames?: string[];
    testDomains?: string[];
    authDomains?: string[];
  };
  gamingOutbound?: Record<string, unknown> | null;
  antiSanctionDns: string;
  secondaryDns?: string;
  platform: 'desktop' | 'android';
  perGameTunnel?: boolean;
  customMtu?: number | null;
}): Promise<{ ok: boolean; mode: string; message: string; configJson: string }> {
  const perGameTunnel = params.perGameTunnel ?? true;
  const customMtu =
    typeof params.customMtu === 'number' && Number.isFinite(params.customMtu)
      ? Math.max(1280, Math.min(1420, Math.round(params.customMtu)))
      : null;

  const authDomains =
    Array.isArray(params.gameProfile.authDomains) && params.gameProfile.authDomains.length > 0
      ? params.gameProfile.authDomains
      : Array.isArray(params.gameProfile.testDomains) && params.gameProfile.testDomains.length > 0
      ? params.gameProfile.testDomains
      : ['auth.riotgames.com'];
  const processNames = Array.isArray(params.gameProfile.processNames)
    ? params.gameProfile.processNames
    : [];
  const allowedPackages =
    perGameTunnel && params.platform === 'android' && Array.isArray(params.gameProfile.packageNames)
      ? params.gameProfile.packageNames
      : [];

  const localConfig =
    params.mode === 'auth_only_dns'
      ? buildAuthOnlyAntiSanctionSingboxConfig({
          antiSanctionDns: params.antiSanctionDns,
          secondaryDns: params.secondaryDns,
          authDomains,
          platform: params.platform,
        })
      : buildPerGameWireguardSingboxConfig({
          gamingOutbound: params.gamingOutbound || undefined,
          primaryDns: params.antiSanctionDns,
          processNames,
          authDomains,
          platform: params.platform,
          perGameTunnel,
          customMtu,
        });

  const configJson = JSON.stringify(localConfig);

  if (isTauriRuntime()) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      let finalConfigJson = configJson;
      try {
        const rustConfig = await invoke<Record<string, unknown> | string>(
          'build_per_game_gaming_config',
          {
            mode: params.mode === 'auth_only_dns' ? 'auth_only' : 'wireguard',
            gameId: params.gameProfile.id,
            processNames,
            authDomains,
            antiSanctionDns: params.antiSanctionDns,
            gamingOutbound: params.gamingOutbound || null,
            gamingOutboundJson: params.gamingOutbound
              ? JSON.stringify(params.gamingOutbound)
              : null,
            perGameTunnel,
            customMtu,
          }
        );
        if (typeof rustConfig === 'string' && rustConfig.trim().startsWith('{')) {
          finalConfigJson = rustConfig;
        } else if (rustConfig && typeof rustConfig === 'object') {
          finalConfigJson = JSON.stringify(rustConfig);
        }
      } catch {
        // Keep validated JS config JSON if native builder declines
      }

      await invoke('start_per_game_tunnel', {
        configJson: finalConfigJson,
        modeLabel: params.mode === 'auth_only_dns' ? 'gaming_dns' : 'gaming_wireguard',
        serverLabel: params.gameProfile.shortName || 'Sentra Gaming',
        gameId: params.gameProfile.id,
        perGameTunnel,
        allowedPackages,
        allowedGamePackages: allowedPackages,
      });

      return {
        ok: true,
        mode: params.mode,
        message:
          params.mode === 'auth_only_dns'
            ? 'رفع تحریم Auth-Only بدون تغییر پینگ بازی فعال شد.'
            : perGameTunnel
            ? 'تونل اختصاصی بازی (بدون ترافیک پس‌زمینه) متصل شد.'
            : 'تونل کامل وایرگارد گیمینگ متصل شد.',
        configJson: finalConfigJson,
      };
    } catch (err) {
      return {
        ok: false,
        mode: params.mode,
        message: err instanceof Error ? err.message : String(err),
        configJson,
      };
    }
  }

  return {
    ok: true,
    mode: params.mode,
    message:
      params.mode === 'auth_only_dns'
        ? 'پیکربندی رفع تحریم Auth-Only آماده شد (پیش‌نمایش وب).'
        : perGameTunnel
        ? 'پیکربندی تونل اختصاصی بازی آماده شد (پیش‌نمایش وب).'
        : 'پیکربندی تونل کامل وایرگارد گیمینگ آماده شد (پیش‌نمایش وب).',
    configJson,
  };
}

// =============================================================================
// Phase 3 & Phase 4 Native Engine Wrappers
// (Line MTU Discovery, Reversible Windows QoS/MMCSS Booster, Fallback Ladder, Blackout Status)
// =============================================================================

export interface LineMtuDiscoveryReport {
  discovered_ip_mtu: number;
  recommended_wg_mtu: number;
  target_host: string;
  steps_executed: number;
  probe_supported: boolean;
}

export interface WindowsNetBoostStatus {
  supported: boolean;
  is_admin: boolean;
  applied: boolean;
  requires_admin: boolean;
  has_backup: boolean;
  active_qos_policies: string[];
  message: string;
}

export type GamingFallbackTier =
  | 'smart_dns_zero_ping'
  | 'warp_wireguard'
  | 'resilient_udp'
  | 'tcp_reality_rescue';

export interface GamingFallbackTransitionEvent {
  from_tier: GamingFallbackTier;
  to_tier: GamingFallbackTier;
  reason: string;
  latency_ms: number | null;
  timestamp_ms: number;
  message_fa: string;
}

export interface GamingFallbackSnapshot {
  active_tier: GamingFallbackTier;
  locked_tier: GamingFallbackTier | null;
  escalation_count: number;
  cooldown_until_secs: number;
  last_transition: GamingFallbackTransitionEvent | null;
}

export interface ControlPlaneStatus {
  source:
    | 'primary'
    | 'fallback_mirror'
    | 'jsdelivr_mirror'
    | 'local_cache'
    | 'sentra_bridge'
    | 'supabase_aws'
    | string;
  active_url: string;
  is_fallback: boolean;
}

export async function discoverOptimalLineMtuNativeOrFallback(
  targetHost?: string
): Promise<LineMtuDiscoveryReport> {
  if (isTauriRuntime()) {
    try {
      const { invoke } = await import('@tauri-apps/api/core');
      return await invoke<LineMtuDiscoveryReport>('discover_optimal_line_mtu', {
        targetHost: targetHost || null,
        applyToState: true,
      });
    } catch {
      // Fall through cleanly to safe 1280 fallback
    }
  }
  return {
    discovered_ip_mtu: 1492,
    recommended_wg_mtu: 1412,
    target_host: targetHost || '1.1.1.1',
    steps_executed: 1,
    probe_supported: false,
  };
}

export async function getWindowsNetBoostStatusNative(): Promise<WindowsNetBoostStatus | null> {
  if (!isTauriRuntime()) return null;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<WindowsNetBoostStatus>('get_windows_net_boost_status');
  } catch {
    return null;
  }
}

export async function applyWindowsNetBoostNative(
  gameExeNames: string[]
): Promise<WindowsNetBoostStatus> {
  if (!isTauriRuntime()) {
    return {
      supported: false,
      is_admin: false,
      applied: false,
      requires_admin: false,
      has_backup: false,
      active_qos_policies: [],
      message: 'این قابلیت فقط در نسخه دسکتاپ ویندوز در دسترس است.',
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<WindowsNetBoostStatus>('apply_windows_net_boost', {
    gameExeNames,
  });
}

export async function restoreWindowsNetBoostNative(): Promise<WindowsNetBoostStatus> {
  if (!isTauriRuntime()) {
    return {
      supported: false,
      is_admin: false,
      applied: false,
      requires_admin: false,
      has_backup: false,
      active_qos_policies: [],
      message: 'این قابلیت فقط در نسخه دسکتاپ ویندوز در دسترس است.',
    };
  }
  const { invoke } = await import('@tauri-apps/api/core');
  return invoke<WindowsNetBoostStatus>('restore_windows_net_boost');
}

export async function getGamingFallbackStateNative(): Promise<GamingFallbackSnapshot | null> {
  if (!isTauriRuntime()) return null;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<GamingFallbackSnapshot>('get_gaming_fallback_state');
  } catch {
    return null;
  }
}

export async function setGamingFallbackTierLockNative(
  lockedTier: GamingFallbackTier | null
): Promise<GamingFallbackSnapshot | null> {
  if (!isTauriRuntime()) return null;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<GamingFallbackSnapshot>('set_gaming_fallback_tier_lock', {
      lockedTier,
    });
  } catch {
    return null;
  }
}

export async function getControlPlaneStatusNative(): Promise<ControlPlaneStatus | null> {
  if (!isTauriRuntime()) return null;
  try {
    const { invoke } = await import('@tauri-apps/api/core');
    return await invoke<ControlPlaneStatus>('get_control_plane_status');
  } catch {
    return null;
  }
}

export function formatFallbackTransitionText(
  event: Pick<GamingFallbackTransitionEvent, 'to_tier' | 'message_fa'>,
  lang: 'fa' | 'en' = 'fa'
): string {
  if (lang === 'fa') {
    if (event.message_fa && event.message_fa.trim()) return event.message_fa.trim();
    const tierLabelFa: Record<GamingFallbackTier, string> = {
      smart_dns_zero_ping: 'Smart DNS (۰ پینگ)',
      warp_wireguard: 'WARP WireGuard',
      resilient_udp: 'Hysteria2 / TUIC',
      tcp_reality_rescue: 'Reality TCP پایدار',
    };
    return `اختلال UDP شناسایی شد ← انتقال خودکار به مسیر پایدار ${tierLabelFa[event.to_tier] || 'Reality'}`;
  }
  const tierLabelEn: Record<GamingFallbackTier, string> = {
    smart_dns_zero_ping: 'Smart DNS (0ms)',
    warp_wireguard: 'WARP WireGuard',
    resilient_udp: 'Hysteria2 / TUIC',
    tcp_reality_rescue: 'TCP Reality Rescue',
  };
  return `UDP disruption detected → auto-switched to ${tierLabelEn[event.to_tier] || 'Reality'}`;
}

export function formatControlPlaneSourceBadge(
  status: ControlPlaneStatus | null | undefined,
  lang: 'fa' | 'en' = 'fa'
): string | null {
  if (!status || !status.is_fallback || status.source === 'primary') {
    return null;
  }
  if (status.source === 'supabase_aws') {
    return lang === 'fa' ? 'پشتیبان AWS (Supabase)' : 'AWS Backup (Supabase)';
  }
  if (status.source === 'sentra_bridge') {
    return lang === 'fa' ? 'مسیر اضطراری پل آفلاین (Sentra Bridge)' : 'Offline Relay (Sentra Bridge)';
  }
  if (status.source === 'jsdelivr_mirror') {
    return lang === 'fa' ? 'مسیر پشتیبان (jsDelivr Mirror)' : 'Backup Mirror (jsDelivr)';
  }
  if (status.source === 'local_cache') {
    return lang === 'fa' ? 'پروفایل کش آفلاین محلی' : 'Local Cached Profile';
  }
  return lang === 'fa' ? 'سرور کنترلی پشتیبان (Mirror)' : 'Backup Control Plane';
}

