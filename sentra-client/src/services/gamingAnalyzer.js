/**
 * High-Speed Concurrent Gaming DNS Benchmarking & Activation Engine
 * - Worker pool concurrency = 15, timeout = 1400ms per probe (~4-5s full 60-server scan)
 * - Native Tauri: pure Rust UDP port-53 resolution + 4-sample TCP connect ping/jitter/loss
 * - Web Preview: real DoH (dns-json + RFC 8484 wireformat fallback) + 4-sample HTTPS timing
 * - Honest reporting: UDP-only servers in browser sandbox report `udp_only` (zero fake pings)
 */

import { buildAdaptiveUnknownIspProfile } from '../../../shared/iranIsps.js';
import { isValidDnsIpv4 } from '../data/gamingDns';
import { getActiveBackendUrls, isTauriRuntime } from './api';
import {
  buildWireguardConfText,
  buildWireguardGamingSingboxConfig,
  parseWgEndpoint,
  rankWireguardGamingNodes,
  resolveCarrierWgMtu,
} from '../utils/wireguardGamingConfig';

export const BENCHMARK_CONCURRENCY = 15;
export const PROBE_TIMEOUT_MS = 1400;
const WEB_GAMING_DNS_STORAGE_KEY = 'sentra_web_active_gaming_dns_v1';

/**
 * Checks whether an IPv4 answer is a known Iranian DPI/ISP sinkhole or non-routable trap.
 * @param {string} ip
 * @returns {string | null}
 */
export function classifySinkholeIpv4(ip) {
  const clean = String(ip || '').trim();
  const parts = clean.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map(Number);
  if (nums.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return null;

  if (nums[0] === 10 && nums[1] === 10 && nums[2] === 34) {
    return 'sinkhole_10_10_34';
  }
  if (nums[0] === 0 || nums[0] === 127) {
    return 'sinkhole_loopback';
  }
  if ((nums[0] === 169 && nums[1] === 254) || (nums[0] === 192 && nums[1] === 168)) {
    return 'sinkhole_private';
  }
  if (nums[0] >= 224) {
    return 'sinkhole_invalid';
  }
  return null;
}

/**
 * Builds a minimal RFC 1035 DNS A query packet for DoH wireformat fallback.
 * @param {string} domain
 * @returns {Uint8Array}
 */
function buildWireDnsQuery(domain) {
  const clean = String(domain || '').trim().replace(/\.+$/, '').toLowerCase();
  const labels = clean.split('.').filter(Boolean);
  const bytes = [
    0xab, 0xcd, // ID
    0x01, 0x00, // Standard query, RD=1
    0x00, 0x01, // QDCOUNT=1
    0x00, 0x00, // ANCOUNT=0
    0x00, 0x00, // NSCOUNT=0
    0x00, 0x00, // ARCOUNT=0
  ];
  for (const lbl of labels) {
    bytes.push(lbl.length & 0x3f);
    for (let i = 0; i < lbl.length; i += 1) {
      bytes.push(lbl.charCodeAt(i) & 0x7f);
    }
  }
  bytes.push(0x00); // root
  bytes.push(0x00, 0x01); // QTYPE A
  bytes.push(0x00, 0x01); // QCLASS IN
  return new Uint8Array(bytes);
}

/**
 * Encodes Uint8Array to base64url without padding.
 * @param {Uint8Array} buf
 * @returns {string}
 */
function toBase64Url(buf) {
  let bin = '';
  for (let i = 0; i < buf.length; i += 1) {
    bin += String.fromCharCode(buf[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Parses RCODE and IPv4 A records from an RFC 1035 wireformat packet.
 * @param {Uint8Array} buf
 * @returns {{ rcode: number; ips: string[] }}
 */
function parseWireDnsResponse(buf) {
  if (!buf || buf.length < 12) {
    throw new Error('Malformed DNS response');
  }
  const rcode = buf[3] & 0x0f;
  const qdCount = (buf[4] << 8) | buf[5];
  const anCount = (buf[6] << 8) | buf[7];

  const skipName = (start) => {
    let idx = start;
    let hops = 0;
    while (idx < buf.length && hops < 64) {
      hops += 1;
      const len = buf[idx];
      if (len === 0) return idx + 1;
      if ((len & 0xc0) === 0xc0) return idx + 2;
      idx += 1 + len;
    }
    return buf.length;
  };

  let offset = 12;
  for (let i = 0; i < qdCount; i += 1) {
    offset = skipName(offset) + 4;
  }

  const ips = [];
  for (let i = 0; i < anCount && offset + 10 <= buf.length; i += 1) {
    offset = skipName(offset);
    if (offset + 10 > buf.length) break;
    const rtype = (buf[offset] << 8) | buf[offset + 1];
    const rclass = (buf[offset + 2] << 8) | buf[offset + 3];
    const rdLength = (buf[offset + 8] << 8) | buf[offset + 9];
    offset += 10;
    if (offset + rdLength > buf.length) break;
    if (rtype === 1 && rclass === 1 && rdLength === 4) {
      ips.push(`${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`);
    }
    offset += rdLength;
  }

  return { rcode, ips };
}

/**
 * Performs a timeout-bounded fetch.
 * @param {string} url
 * @param {RequestInit} init
 * @param {number} timeoutMs
 * @returns {Promise<Response>}
 */
async function fetchWithTimeout(url, init, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Resolves a domain via DoH using dns-json first, then RFC 8484 wireformat GET fallback.
 * @param {string} dohBase
 * @param {string} domain
 * @param {number} timeoutMs
 * @returns {Promise<{ latencyMs: number; rcode: number; ips: string[] }>}
 */
async function querySingleDomainDoh(dohBase, domain, timeoutMs) {
  const sep = dohBase.includes('?') ? '&' : '?';
  const jsonUrl = `${dohBase}${sep}name=${encodeURIComponent(domain)}&type=A`;
  const started = performance.now();

  try {
    const resp = await fetchWithTimeout(
      jsonUrl,
      {
        method: 'GET',
        headers: { Accept: 'application/dns-json' },
        cache: 'no-store',
      },
      timeoutMs
    );
    if (resp.ok) {
      const ct = resp.headers.get('content-type') || '';
      if (ct.includes('json')) {
        const data = await resp.json();
        const rcode = typeof data?.Status === 'number' ? data.Status : 0;
        const ips = Array.isArray(data?.Answer)
          ? data.Answer.filter((a) => a && a.type === 1 && typeof a.data === 'string').map((a) =>
              a.data.trim()
            )
          : [];
        return {
          latencyMs: Math.max(1, Math.round(performance.now() - started)),
          rcode,
          ips,
        };
      }
    }
  } catch {
    // Fallback to wireformat DoH below
  }

  const wireStart = performance.now();
  const wireParam = toBase64Url(buildWireDnsQuery(domain));
  const wireUrl = `${dohBase}${sep}dns=${wireParam}`;
  const wireResp = await fetchWithTimeout(
    wireUrl,
    {
      method: 'GET',
      headers: { Accept: 'application/dns-message' },
      cache: 'no-store',
    },
    timeoutMs
  );
  if (!wireResp.ok) {
    throw new Error(`HTTP_${wireResp.status}`);
  }
  const ab = await wireResp.arrayBuffer();
  const parsed = parseWireDnsResponse(new Uint8Array(ab));
  return {
    latencyMs: Math.max(1, Math.round(performance.now() - wireStart)),
    rcode: parsed.rcode,
    ips: parsed.ips,
  };
}

/**
 * Resolves AAAA (IPv6) records via DoH dns-json to benchmark dual-stack routes.
 * @param {string} dohBase
 * @param {string} domain
 * @param {number} timeoutMs
 * @returns {Promise<{ latencyMs: number; rcode: number; ipv6s: string[] }>}
 */
async function querySingleDomainDohAaaa(dohBase, domain, timeoutMs) {
  const sep = dohBase.includes('?') ? '&' : '?';
  const jsonUrl = `${dohBase}${sep}name=${encodeURIComponent(domain)}&type=AAAA`;
  const started = performance.now();
  const resp = await fetchWithTimeout(
    jsonUrl,
    {
      method: 'GET',
      headers: { Accept: 'application/dns-json' },
      cache: 'no-store',
    },
    timeoutMs
  );
  if (!resp.ok) {
    throw new Error(`HTTP_${resp.status}`);
  }
  const data = await resp.json();
  const rcode = typeof data?.Status === 'number' ? data.Status : 0;
  const ipv6s = Array.isArray(data?.Answer)
    ? data.Answer.filter((a) => a && a.type === 28 && typeof a.data === 'string').map((a) =>
        a.data.trim()
      )
    : [];
  return {
    latencyMs: Math.max(1, Math.round(performance.now() - started)),
    rcode,
    ipv6s,
  };
}

/**
 * 4-sample HTTPS reachability & jitter probe for browser web preview.
 * @param {string[]} webProbeUrls
 * @param {number} timeoutMs
 * @returns {Promise<{ gamePingMs: number | null; jitterMs: number | null; packetLossPct: number; samplesMs: number[] }>}
 */
async function probeGameHttps4Samples(webProbeUrls, timeoutMs) {
  const urls =
    Array.isArray(webProbeUrls) && webProbeUrls.length > 0
      ? webProbeUrls
      : ['https://auth.riotgames.com'];
  /** @type {number[]} */
  const samples = [];
  const total = 4;

  for (let i = 0; i < total; i += 1) {
    const targetUrl = urls[i % urls.length];
    const started = performance.now();
    try {
      await fetchWithTimeout(
        targetUrl,
        {
          method: 'HEAD',
          mode: 'no-cors',
          cache: 'no-store',
        },
        timeoutMs
      );
      samples.push(Math.max(1, Math.round(performance.now() - started)));
    } catch {
      // sample dropped/timed out
    }
  }

  if (samples.length === 0) {
    return { gamePingMs: null, jitterMs: null, packetLossPct: 100, samplesMs: [] };
  }

  const avg = Math.round(samples.reduce((sum, v) => sum + v, 0) / samples.length);
  let jitter = 0;
  if (samples.length >= 2) {
    let diffSum = 0;
    for (let i = 1; i < samples.length; i += 1) {
      diffSum += Math.abs(samples[i] - samples[i - 1]);
    }
    jitter = Math.round(diffSum / (samples.length - 1));
  }
  const lossPct = Math.round(((total - samples.length) / total) * 100);
  return { gamePingMs: avg, jitterMs: jitter, packetLossPct: lossPct, samplesMs: samples };
}

/**
 * Invokes Tauri's native Rust `probe_gaming_dns` command.
 * @param {string} dnsIp
 * @param {string[]} domains
 * @param {number} probePort
 * @param {number} timeoutMs
 */
async function invokeNativeProbe(dnsIp, domains, probePort, timeoutMs) {
  const w = /** @type {any} */ (window);
  const invoker = w.__TAURI__?.core?.invoke || w.__TAURI_INTERNALS__?.invoke;
  if (!invoker) {
    throw new Error('Tauri runtime unavailable');
  }
  return invoker('probe_gaming_dns', {
    dnsIp,
    domains,
    probePort,
    timeoutMs,
  });
}

/**
 * Invokes any Tauri command cleanly.
 * @param {string} cmd
 * @param {Record<string, unknown>} [args]
 */
async function invokeTauriRaw(cmd, args) {
  const w = /** @type {any} */ (window);
  const invoker = w.__TAURI__?.core?.invoke || w.__TAURI_INTERNALS__?.invoke;
  if (!invoker) {
    throw new Error('Tauri runtime unavailable');
  }
  return invoker(cmd, args);
}

/**
 * Probes a single DNS provider using native UDP in Tauri, or DoH + HTTPS in Web preview.
 * When `options.ipv6Supported` is enabled and the provider exposes an IPv6 pair, benchmarks
 * IPv6 AAAA resolution alongside IPv4.
 * @param {any} provider
 * @param {any} gameProfile
 * @param {number} [timeoutMs]
 * @param {{ ipv6Supported?: boolean }} [options]
 */
export async function probeSingleGamingDns(
  provider,
  gameProfile,
  timeoutMs = PROBE_TIMEOUT_MS,
  options = {}
) {
  const domains = Array.isArray(gameProfile?.testDomains)
    ? gameProfile.testDomains
    : ['auth.riotgames.com'];
  const probePort = Number(gameProfile?.probePort || 443);
  const shouldProbeIpv6 = Boolean(options?.ipv6Supported && provider?.ipv6Primary);

  if (isTauriRuntime()) {
    try {
      const native = await invokeNativeProbe(provider.primary, domains, probePort, timeoutMs);
      return {
        provider,
        dnsLatencyMs: native.dns_latency_ms ?? null,
        resolvedIps: Array.isArray(native.resolved_ips) ? native.resolved_ips : [],
        isPoisoned: Boolean(native.is_poisoned),
        blockReason: native.block_reason || null,
        gamePingMs: native.game_ping_ms ?? null,
        jitterMs: native.jitter_ms ?? null,
        packetLossPct:
          typeof native.packet_loss_pct === 'number' ? native.packet_loss_pct : 100,
        samplesMs: Array.isArray(native.samples_ms) ? native.samples_ms : [],
        sanctionStatus: native.sanction_status || 'timeout',
        probeMode: 'udp_native',
      };
    } catch (err) {
      return {
        provider,
        dnsLatencyMs: null,
        resolvedIps: [],
        isPoisoned: false,
        blockReason: err instanceof Error ? err.message : 'native_probe_error',
        gamePingMs: null,
        jitterMs: null,
        packetLossPct: 100,
        samplesMs: [],
        sanctionStatus: 'timeout',
        probeMode: 'udp_native',
      };
    }
  }

  // Browser Web Preview: honest DoH benchmark when doh URL is available; udp_only otherwise
  if (!provider.doh) {
    return {
      provider,
      dnsLatencyMs: null,
      resolvedIps: [],
      isPoisoned: false,
      blockReason: 'desktop_udp_required',
      gamePingMs: null,
      jitterMs: null,
      packetLossPct: 0,
      samplesMs: [],
      sanctionStatus: 'udp_only',
      probeMode: 'udp_only',
    };
  }

  /** @type {number[]} */
  const dnsLatencies = [];
  /** @type {string[]} */
  const resolvedIps = [];
  let isPoisoned = false;
  /** @type {string | null} */
  let blockReason = null;
  let hadTimeout = false;

  const targetDomains = domains.slice(0, 2);
  const responses = await Promise.all(
    targetDomains.map(async (domain) => {
      try {
        const res = await querySingleDomainDoh(provider.doh, domain, timeoutMs);
        return { ok: true, res };
      } catch (e) {
        return { ok: false, err: e instanceof Error ? e.message : 'timeout' };
      }
    })
  );

  for (const item of responses) {
    if (!item.ok) {
      hadTimeout = true;
      if (!blockReason) blockReason = item.err;
      continue;
    }
    const { latencyMs, rcode, ips } = item.res;
    dnsLatencies.push(latencyMs);
    if (rcode === 3) {
      isPoisoned = true;
      if (!blockReason) blockReason = 'nxdomain';
      continue;
    }
    if (rcode !== 0) {
      isPoisoned = true;
      if (!blockReason) blockReason = `dns_rcode_${rcode}`;
      continue;
    }
    for (const ip of ips) {
      const sinkhole = classifySinkholeIpv4(ip);
      if (sinkhole) {
        isPoisoned = true;
        if (!blockReason) blockReason = sinkhole;
      }
      if (!resolvedIps.includes(ip)) {
        resolvedIps.push(ip);
      }
    }
  }

  const avgDnsMs =
    dnsLatencies.length > 0
      ? Math.round(dnsLatencies.reduce((s, x) => s + x, 0) / dnsLatencies.length)
      : null;

  if (isPoisoned) {
    return {
      provider,
      dnsLatencyMs: avgDnsMs,
      resolvedIps,
      isPoisoned: true,
      blockReason,
      gamePingMs: null,
      jitterMs: null,
      packetLossPct: 100,
      samplesMs: [],
      sanctionStatus: 'blocked',
      probeMode: 'doh_web',
    };
  }

  if (resolvedIps.length === 0) {
    return {
      provider,
      dnsLatencyMs: avgDnsMs,
      resolvedIps,
      isPoisoned: false,
      blockReason: blockReason || (hadTimeout ? 'dns_timeout' : 'empty_a_records'),
      gamePingMs: null,
      jitterMs: null,
      packetLossPct: 100,
      samplesMs: [],
      sanctionStatus: 'timeout',
      probeMode: 'doh_web',
    };
  }

  const [probe, ipv6Probe] = await Promise.all([
    probeGameHttps4Samples(gameProfile?.webProbeUrls, timeoutMs),
    shouldProbeIpv6
      ? querySingleDomainDohAaaa(provider.doh, targetDomains[0], timeoutMs)
          .then((res) => ({
            ipv6Reachable: res.rcode === 0 && res.ipv6s.length > 0,
            ipv6LatencyMs: res.latencyMs,
            ipv6ResolvedIps: res.ipv6s,
          }))
          .catch(() => ({
            ipv6Reachable: false,
            ipv6LatencyMs: null,
            ipv6ResolvedIps: [],
          }))
      : Promise.resolve({
          ipv6Reachable: false,
          ipv6LatencyMs: null,
          ipv6ResolvedIps: [],
        }),
  ]);

  return {
    provider,
    dnsLatencyMs: avgDnsMs,
    resolvedIps,
    ipv6LatencyMs: ipv6Probe.ipv6LatencyMs,
    ipv6Reachable: ipv6Probe.ipv6Reachable,
    ipv6ResolvedIps: ipv6Probe.ipv6ResolvedIps,
    isPoisoned: false,
    blockReason: probe.gamePingMs !== null ? null : 'game_timeout',
    gamePingMs: probe.gamePingMs,
    jitterMs: probe.jitterMs,
    packetLossPct: probe.packetLossPct,
    samplesMs: probe.samplesMs,
    sanctionStatus: probe.gamePingMs !== null ? 'passed' : 'timeout',
    probeMode: 'doh_web',
  };
}

/**
 * Computes deterministic gaming score (lower is better; poisoned/timeout penalized).
 * @param {any} result
 * @returns {number}
 */
export function computeGamingDnsScore(result) {
  if (!result || result.sanctionStatus !== 'passed' || typeof result.gamePingMs !== 'number') {
    return Number.POSITIVE_INFINITY;
  }
  const ping = result.gamePingMs;
  const jitter = typeof result.jitterMs === 'number' ? result.jitterMs : 0;
  const loss = typeof result.packetLossPct === 'number' ? result.packetLossPct : 0;
  const dns = typeof result.dnsLatencyMs === 'number' ? result.dnsLatencyMs : 0;
  return Math.round(ping + jitter * 1.5 + loss * 8 + dns * 0.25);
}

const STATUS_RANK = {
  passed: 0,
  udp_only: 1,
  timeout: 2,
  blocked: 3,
};

/**
 * Ranks benchmark results live: passed lowest score -> udp_only -> timeout -> blocked.
 * @param {any[]} results
 * @returns {any[]}
 */
export function rankProvidersForGaming(results) {
  return [...results]
    .map((r) => ({ ...r, score: computeGamingDnsScore(r) }))
    .sort((a, b) => {
      const rankA = STATUS_RANK[a.sanctionStatus] ?? 9;
      const rankB = STATUS_RANK[b.sanctionStatus] ?? 9;
      if (rankA !== rankB) return rankA - rankB;
      if (a.score !== b.score) return a.score - b.score;
      const dnsA = a.dnsLatencyMs ?? 99999;
      const dnsB = b.dnsLatencyMs ?? 99999;
      if (dnsA !== dnsB) return dnsA - dnsB;
      return String(a.provider?.name || '').localeCompare(String(b.provider?.name || ''));
    });
}

/**
 * Finds the top working provider and automatic #2 working fallback provider.
 * @param {any[]} sortedResults
 */
export function extractTopGamingProviders(sortedResults) {
  const passed = sortedResults.filter((r) => r.sanctionStatus === 'passed');
  const bestProvider = passed[0] || null;
  const fallbackSecondaryProvider =
    passed.find(
      (r) =>
        bestProvider &&
        r.provider.id !== bestProvider.provider.id &&
        r.provider.primary !== bestProvider.provider.primary &&
        isValidDnsIpv4(r.provider.primary)
    ) || null;
  return { bestProvider, fallbackSecondaryProvider };
}

/**
 * Resolves effective Secondary DNS: prefers #2 ranked working provider IPv4 when different,
 * otherwise uses the chosen provider's own secondary IP.
 * @param {any} chosenProvider
 * @param {any[]} sortedResults
 * @returns {{ secondaryDns: string; isAutoFallback: boolean; fallbackName: string | null }}
 */
export function resolveEffectiveSecondaryDns(chosenProvider, sortedResults) {
  const workingAlternate = (sortedResults || []).find(
    (r) =>
      r.sanctionStatus === 'passed' &&
      r.provider?.id !== chosenProvider?.id &&
      r.provider?.primary !== chosenProvider?.primary &&
      isValidDnsIpv4(r.provider?.primary)
  );
  if (workingAlternate) {
    return {
      secondaryDns: workingAlternate.provider.primary,
      isAutoFallback: true,
      fallbackName: workingAlternate.provider.name,
    };
  }
  return {
    secondaryDns: chosenProvider?.secondary || '',
    isAutoFallback: false,
    fallbackName: null,
  };
}

/**
 * Runs a fixed-concurrency worker pool across all Gaming DNS servers, emitting live sorted snapshots.
 * @param {any} gameProfile
 * @param {any[]} providers
 * @param {{
 *   concurrency?: number;
 *   timeoutMs?: number;
 *   ipv6Supported?: boolean;
 *   signal?: AbortSignal;
 *   prober?: (provider: any, gameProfile: any, timeoutMs: number, options?: { ipv6Supported?: boolean }) => Promise<any>;
 *   onProgress?: (snapshot: {
 *     completed: number;
 *     total: number;
 *     sortedResults: any[];
 *     bestProvider: any | null;
 *     fallbackSecondaryProvider: any | null;
 *   }) => void;
 * }} [options]
 */
export async function analyzeGamingConnection(gameProfile, providers, options = {}) {
  const list = Array.isArray(providers) ? providers : [];
  const total = list.length;
  const concurrency = Math.max(1, Math.min(options.concurrency || BENCHMARK_CONCURRENCY, total || 1));
  const timeoutMs = options.timeoutMs || PROBE_TIMEOUT_MS;
  const ipv6Supported = Boolean(options.ipv6Supported);
  const prober = options.prober || probeSingleGamingDns;
  const signal = options.signal;

  if (total === 0) {
    return {
      completed: 0,
      total: 0,
      sortedResults: [],
      bestProvider: null,
      fallbackSecondaryProvider: null,
      cancelled: false,
    };
  }

  /** @type {any[]} */
  const collected = [];
  let cursor = 0;
  let completed = 0;

  const emitProgress = () => {
    const sortedResults = rankProvidersForGaming(collected);
    const { bestProvider, fallbackSecondaryProvider } = extractTopGamingProviders(sortedResults);
    if (typeof options.onProgress === 'function') {
      options.onProgress({
        completed,
        total,
        sortedResults,
        bestProvider,
        fallbackSecondaryProvider,
      });
    }
    return { sortedResults, bestProvider, fallbackSecondaryProvider };
  };

  const worker = async () => {
    while (true) {
      if (signal?.aborted) break;
      const idx = cursor;
      cursor += 1;
      if (idx >= total) break;

      const provider = list[idx];
      let result;
      try {
        result = await prober(provider, gameProfile, timeoutMs, { ipv6Supported });
      } catch (err) {
        result = {
          provider,
          dnsLatencyMs: null,
          resolvedIps: [],
          isPoisoned: false,
          blockReason: err instanceof Error ? err.message : 'probe_failed',
          gamePingMs: null,
          jitterMs: null,
          packetLossPct: 100,
          samplesMs: [],
          sanctionStatus: 'timeout',
          probeMode: isTauriRuntime() ? 'udp_native' : 'doh_web',
        };
      }

      if (signal?.aborted) break;
      collected.push(result);
      completed += 1;
      emitProgress();
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));

  const finalState = emitProgress();
  return {
    completed,
    total,
    sortedResults: finalState.sortedResults,
    bestProvider: finalState.bestProvider,
    fallbackSecondaryProvider: finalState.fallbackSecondaryProvider,
    cancelled: Boolean(signal?.aborted),
  };
}

/**
 * Builds a game- and ISP-aware candidate pool from `GAMING_DNS_PROVIDERS`.
 * - For `dns_ping_boost` games: prioritizes ultra-low-ping global/regional anycast resolvers
 *   and game-specific recommendations first (no unnecessary anti-sanction rerouting).
 * - For `anti_sanction_dns` games: prioritizes game-specific anti-sanction resolvers,
 *   crowdsourced ISP winners, and Iranian gaming DNS providers first.
 *
 * @param {any} gameProfile
 * @param {any} activeIspProfile
 * @param {any} ispInfo
 * @param {any[]} allProviders
 * @param {{ includeUdpOnly?: boolean; limit?: number }} [options]
 * @returns {any[]}
 */
export function buildGameAwareDnsCandidatePool(
  gameProfile,
  activeIspProfile,
  ispInfo,
  allProviders = [],
  options = {}
) {
  const includeUdpOnly = options.includeUdpOnly ?? isTauriRuntime();
  const limit = Number(options.limit || 24);
  const isDnsPingBoost = gameProfile?.optimizationType === 'dns_ping_boost';

  /** @type {Set<string>} */
  const priorityIds = new Set();
  const gameRecs = Array.isArray(gameProfile?.recommendedDnsIds) ? gameProfile.recommendedDnsIds : [];
  for (const rawId of gameRecs) {
    if (rawId) priorityIds.add(String(rawId).trim());
  }

  const telemetryRecs = Array.isArray(ispInfo?.recommendations) ? ispInfo.recommendations : [];
  for (const item of telemetryRecs) {
    if (item?.dns_id) priorityIds.add(String(item.dns_id).trim());
  }

  const ispRecs = [
    ...(Array.isArray(activeIspProfile?.recommendedDns) ? activeIspProfile.recommendedDns : []),
    ...(Array.isArray(ispInfo?.recommendedDns) ? ispInfo.recommendedDns : []),
    ...(Array.isArray(ispInfo?.recommended_dns_ids) ? ispInfo.recommended_dns_ids : []),
  ];
  for (const rawId of ispRecs) {
    if (rawId) priorityIds.add(String(rawId).trim());
  }

  const prioritized = [];
  const tier2 = [];
  const tier3 = [];
  for (const provider of allProviders) {
    if (!provider || !provider.id) continue;
    if (!includeUdpOnly && !provider.doh) continue;
    if (priorityIds.has(provider.id)) {
      prioritized.push(provider);
    } else if (isDnsPingBoost) {
      if (provider.category === 'gaming-pro' || provider.category === 'global-fast') {
        tier2.push(provider);
      } else {
        tier3.push(provider);
      }
    } else if (provider.supportsAntiSanction || provider.category === 'gaming-pro') {
      tier2.push(provider);
    } else {
      tier3.push(provider);
    }
  }

  // Keep explicit gameProfile.recommendedDnsIds at the very front in their declared priority order
  const gameRecOrder = new Map(gameRecs.map((id, idx) => [String(id).trim(), idx]));
  prioritized.sort((a, b) => {
    const aIdx = gameRecOrder.has(a.id) ? gameRecOrder.get(a.id) : 999;
    const bIdx = gameRecOrder.has(b.id) ? gameRecOrder.get(b.id) : 999;
    if (aIdx !== bIdx) return aIdx - bIdx;
    return 0;
  });

  return [...prioritized, ...tier2, ...tier3].slice(0, limit);
}

/**
 * Applies the selected Gaming DNS via native sing-box direct DNS-only TUN (Desktop)
 * or Android DNS-only VpnService (zero-tunnel overhead), or activates the Web preview session banner.
 * @param {{
 *   provider: any;
 *   secondaryDnsOverride?: string;
 *   gameProfile: any;
 *   lang: 'en' | 'fa';
 * }} params
 */
export async function connectGamingDns({ provider, secondaryDnsOverride, gameProfile, lang }) {
  const effectiveSecondary =
    typeof secondaryDnsOverride === 'string' && secondaryDnsOverride.trim()
      ? secondaryDnsOverride.trim()
      : provider.secondary || '';
  const gameName = gameProfile?.name?.[lang] || gameProfile?.shortName || 'All Games';
  const gameId = gameProfile?.id || 'all';
  const optimizationType = gameProfile?.optimizationType || 'anti_sanction_dns';

  if (isTauriRuntime()) {
    const clientState = await invokeTauriRaw('apply_gaming_dns', {
      providerId: provider.id,
      providerName: provider.name,
      primaryDns: provider.primary,
      secondaryDns: effectiveSecondary,
      gameId,
      gameName,
      optimizationType,
    });
    return clientState?.active_gaming_dns || null;
  }

  /** @type {import('../types/sentra').ActiveGamingDnsState} */
  const webState = {
    provider_id: provider.id,
    provider_name: provider.name,
    primary_dns: provider.primary,
    secondary_dns: effectiveSecondary,
    game_id: gameId,
    game_name: gameName,
    applied_at: new Date().toISOString(),
    apply_mode: 'web_guide',
    optimization_type: optimizationType,
  };
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(WEB_GAMING_DNS_STORAGE_KEY, JSON.stringify(webState));
    } catch {
      // ignore storage errors
    }
  }
  return webState;
}

/**
 * Disconnects active Gaming DNS TUN and restores default ISP/system DNS.
 */
export async function disconnectGamingDns() {
  if (isTauriRuntime()) {
    await invokeTauriRaw('restore_default_dns');
    return null;
  }
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.removeItem(WEB_GAMING_DNS_STORAGE_KEY);
    } catch {
      // ignore storage errors
    }
  }
  return null;
}

/**
 * Loads currently active Gaming DNS state from Tauri backend or browser preview storage.
 */
export async function getActiveGamingDns() {
  if (isTauriRuntime()) {
    try {
      const res = await invokeTauriRaw('get_active_gaming_dns');
      return res || null;
    } catch {
      return null;
    }
  }
  if (typeof localStorage === 'undefined') return null;
  try {
    const raw = localStorage.getItem(WEB_GAMING_DNS_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed.primary_dns === 'string' ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Automatically detects the user's ISP/ASN via Cloudflare Worker (`GET /api/network/isp`).
 * Never returns a dead state: if the endpoint is unreachable or the ASN is unrecognized,
 * synthesizes an `adaptive_unknown` profile (`mtu: 1360`, adaptive TLS fragmentation).
 * @param {string} [gameId]
 */
export async function detectNetworkIsp(gameId = 'all') {
  const urls = getActiveBackendUrls();
  const cleanGameId = encodeURIComponent(String(gameId || 'all').trim() || 'all');

  for (const baseUrl of urls) {
    const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
    const target = `${cleanBase}/api/network/isp?game_id=${cleanGameId}`;
    try {
      const res = await fetchWithTimeout(
        target,
        {
          method: 'GET',
          headers: { Accept: 'application/json' },
          cache: 'no-store',
        },
        4500
      );
      if (!res.ok) continue;
      const data = await res.json();
      if (data && data.success) {
        if (!data.id) {
          const adaptive = buildAdaptiveUnknownIspProfile({
            asn: data.asn ?? null,
            asOrganization: data.raw_org ?? null,
          });
          return {
            ...data,
            id: adaptive.id,
            nameEn: adaptive.nameEn,
            nameFa: adaptive.nameFa,
            type: adaptive.type,
            network_type: adaptive.networkType,
            mtu: adaptive.mtu,
            is_adaptive_fallback: true,
            matched_by: 'adaptive_fallback',
            tuning: adaptive.tuning,
            recommendedDns: adaptive.recommendedDns,
            recommended_dns: adaptive.recommendedDns,
            recommended_dns_ids: adaptive.recommendedDns,
          };
        }
        return data;
      }
    } catch {
      // try next backend mirror
    }
  }

  const offlineAdaptive = buildAdaptiveUnknownIspProfile();
  return {
    success: true,
    id: offlineAdaptive.id,
    nameEn: offlineAdaptive.nameEn,
    nameFa: offlineAdaptive.nameFa,
    type: offlineAdaptive.type,
    network_type: offlineAdaptive.networkType,
    mtu: offlineAdaptive.mtu,
    is_adaptive_fallback: true,
    isp_name: offlineAdaptive.nameEn,
    dpi_profile: offlineAdaptive.dpiProfile,
    asn: null,
    country: 'XX',
    raw_org: null,
    matched_by: 'adaptive_fallback',
    game_id: gameId,
    tuning: offlineAdaptive.tuning,
    recommendedDns: offlineAdaptive.recommendedDns,
    recommended_dns: offlineAdaptive.recommendedDns,
    recommended_dns_ids: offlineAdaptive.recommendedDns,
    recommendations: offlineAdaptive.recommendedDns.map((dnsId) => ({
      dns_id: dnsId,
      avg_ping_ms: null,
      success_count: 0,
      source: 'curated_preset',
    })),
  };
}

/**
 * Deep Connection Analyzer for unknown / adaptive ISPs:
 * Probes baseline RTT, jitter, packet loss, and TLS handshake behavior across clean edge
 * endpoints and synthesizes an optimal `adaptive_unknown` profile (`mtu: 1360`, adaptive
 * `tlsFragment` toggle).
 * @param {{
 *   asn?: number | null;
 *   asOrganization?: string | null;
 *   timeoutMs?: number;
 *   probeUrlFn?: (url: string, timeoutMs: number) => Promise<number | null>;
 * }} [options]
 */
export async function runAdaptiveConnectionProbe(options = {}) {
  const timeoutMs = Number(options.timeoutMs || 2200);
  const defaultProbeUrl = async (url, limitMs) => {
    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      await fetchWithTimeout(
        url,
        { method: 'HEAD', mode: 'no-cors', cache: 'no-store' },
        limitMs
      );
      return Math.max(
        1,
        Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
      );
    } catch {
      return null;
    }
  };

  const probeUrl = options.probeUrlFn || defaultProbeUrl;
  const targets = [
    'https://cp.cloudflare.com/generate_204',
    'https://1.1.1.1/cdn-cgi/trace',
    'https://www.gstatic.com/generate_204',
    'https://cp.cloudflare.com/generate_204',
  ];

  const samples = [];
  for (const url of targets) {
    const ms = await probeUrl(url, timeoutMs);
    if (typeof ms === 'number' && Number.isFinite(ms)) {
      samples.push(ms);
    }
  }

  const packetLossPct = Math.round(((targets.length - samples.length) / targets.length) * 100);
  const avgLatencyMs =
    samples.length > 0
      ? Math.round(samples.reduce((acc, v) => acc + v, 0) / samples.length)
      : null;

  let jitterMs = null;
  if (samples.length >= 2) {
    let diffSum = 0;
    for (let i = 1; i < samples.length; i += 1) {
      diffSum += Math.abs(samples[i] - samples[i - 1]);
    }
    jitterMs = Math.round(diffSum / (samples.length - 1));
  }

  // Enable TLS fragmentation whenever packet loss > 0, RTT >= 140ms, jitter >= 35ms, or probe blocked
  const preferTlsFragment =
    avgLatencyMs === null ||
    packetLossPct > 0 ||
    avgLatencyMs >= 140 ||
    (jitterMs !== null && jitterMs >= 35);

  const profile = buildAdaptiveUnknownIspProfile({
    asn: options.asn ?? null,
    asOrganization: options.asOrganization ?? null,
    preferTlsFragment,
    avgLatencyMs,
    packetLossPct,
  });

  return {
    profile,
    avgLatencyMs,
    jitterMs,
    packetLossPct,
    tlsFragmentRecommended: preferTlsFragment,
    safeMtu: 1360,
    measuredAt: new Date().toISOString(),
  };
}

/**
 * Submits anonymized Gaming DNS benchmark latency telemetry (`POST /api/gaming/telemetry`)
 * for crowdsourced ISP recommendations (zero user identifiers sent).
 * @param {{ ispName: string; gameId: string; dnsId: string; pingMs: number }} payload
 */
export async function submitGamingDnsTelemetry({ ispName, gameId, dnsId, pingMs }) {
  if (
    !ispName ||
    !dnsId ||
    typeof pingMs !== 'number' ||
    !Number.isFinite(pingMs) ||
    pingMs <= 0 ||
    pingMs > 2500
  ) {
    return false;
  }
  const urls = getActiveBackendUrls();
  for (const baseUrl of urls) {
    const cleanBase = String(baseUrl || '').replace(/\/+$/, '');
    const target = `${cleanBase}/api/gaming/telemetry`;
    try {
      const res = await fetchWithTimeout(
        target,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            isp_name: String(ispName).trim().slice(0, 64),
            game_id: String(gameId || 'all').trim().slice(0, 32),
            dns_id: String(dnsId).trim().slice(0, 64),
            ping_ms: Math.round(pingMs),
          }),
        },
        3500
      );
      if (res.ok) return true;
    } catch {
      // ignore non-critical background telemetry error
    }
  }
  return false;
}

/**
 * Detects whether the active client network supports IPv6 / AAAA resolution
 * (common on Irancell and MCI dual-stack cellular bearers).
 * @param {{ timeoutMs?: number; fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<{ supported: boolean; latencyMs: number | null; source: string; checkedAt: string }>}
 */
export async function detectIpv6Support(options = {}) {
  const timeoutMs = Number(options.timeoutMs || 2200);
  const fetchFn = options.fetchImpl || fetch;
  const probes = [
    {
      source: 'ipv6_edge',
      url: 'https://[2606:4700:4700::1111]/cdn-cgi/trace',
      init: { method: 'GET', mode: /** @type {RequestMode} */ ('no-cors'), cache: /** @type {RequestCache} */ ('no-store') },
    },
    {
      source: 'doh_aaaa',
      url: 'https://cloudflare-dns.com/dns-query?name=one.one.one.one&type=AAAA',
      init: { method: 'GET', headers: { Accept: 'application/dns-json' }, cache: /** @type {RequestCache} */ ('no-store') },
    },
  ];

  for (const probe of probes) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const started = performance.now();
    try {
      const resp = await fetchFn(probe.url, { ...probe.init, signal: controller.signal });
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      if (probe.source === 'ipv6_edge') {
        if (resp.type === 'opaque' || resp.ok) {
          return {
            supported: true,
            latencyMs,
            source: probe.source,
            checkedAt: new Date().toISOString(),
          };
        }
      } else if (resp.ok) {
        const data = await resp.json().catch(() => null);
        const hasAaaa =
          Array.isArray(data?.Answer) &&
          data.Answer.some((ans) => ans && ans.type === 28 && typeof ans.data === 'string');
        if (hasAaaa) {
          return {
            supported: true,
            latencyMs,
            source: probe.source,
            checkedAt: new Date().toISOString(),
          };
        }
      }
    } catch {
      // try next probe
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    supported: false,
    latencyMs: null,
    source: 'none',
    checkedAt: new Date().toISOString(),
  };
}

/**
 * Dual-Hop Live Ping Probe: simultaneously measures
 *  1) Local ISP Gateway / Edge latency (Worker health or Cloudflare 1.1.1.1 edge)
 *  2) Target Game Server endpoint latency
 * so players can immediately distinguish local Wi-Fi/ISP jitter from remote game-server lag.
 *
 * @param {any} gameProfile
 * @param {{
 *   timeoutMs?: number;
 *   probeUrlFn?: (url: string, timeoutMs: number) => Promise<number | null>;
 * }} [options]
 * @returns {Promise<{
 *   localEdgeMs: number | null;
 *   localEdgeOk: boolean;
 *   gameEndpointMs: number | null;
 *   gameEndpointOk: boolean;
 *   deltaMs: number | null;
 *   bottleneck: 'healthy' | 'local' | 'game' | 'offline';
 *   measuredAt: string;
 * }>}
 */
export async function probeDualHopLatency(gameProfile, options = {}) {
  const timeoutMs = Number(options.timeoutMs || 2500);

  const defaultProbeUrl = async (url, limitMs) => {
    const started = performance.now();
    try {
      await fetchWithTimeout(
        url,
        {
          method: 'HEAD',
          mode: 'no-cors',
          cache: 'no-store',
        },
        limitMs
      );
      return Math.max(1, Math.round(performance.now() - started));
    } catch {
      return null;
    }
  };

  const probeUrl = options.probeUrlFn || defaultProbeUrl;
  const backendBase = String(getActiveBackendUrls()[0] || '').replace(/\/+$/, '');
  const localEdgeCandidates = [
    ...(backendBase ? [`${backendBase}/api/v1/health`] : []),
    'https://1.1.1.1/cdn-cgi/trace',
  ];
  const gameTargets =
    Array.isArray(gameProfile?.webProbeUrls) && gameProfile.webProbeUrls.length > 0
      ? gameProfile.webProbeUrls
      : ['https://auth.riotgames.com'];

  const probeLocal = async () => {
    for (const url of localEdgeCandidates) {
      const ms = await probeUrl(url, timeoutMs);
      if (typeof ms === 'number' && Number.isFinite(ms)) {
        return ms;
      }
    }
    return null;
  };

  const probeGame = async () => {
    for (const url of gameTargets.slice(0, 2)) {
      const ms = await probeUrl(url, timeoutMs);
      if (typeof ms === 'number' && Number.isFinite(ms)) {
        return ms;
      }
    }
    return null;
  };

  const [localEdgeMs, gameEndpointMs] = await Promise.all([probeLocal(), probeGame()]);
  const localEdgeOk = typeof localEdgeMs === 'number';
  const gameEndpointOk = typeof gameEndpointMs === 'number';
  const deltaMs =
    localEdgeOk && gameEndpointOk ? Math.max(0, gameEndpointMs - localEdgeMs) : null;

  /** @type {'healthy' | 'local' | 'game' | 'offline'} */
  let bottleneck = 'healthy';
  if (!localEdgeOk && !gameEndpointOk) {
    bottleneck = 'offline';
  } else if (!localEdgeOk || (localEdgeMs !== null && localEdgeMs >= 130)) {
    bottleneck = 'local';
  } else if (!gameEndpointOk || (gameEndpointMs !== null && gameEndpointMs >= 180)) {
    bottleneck = 'game';
  }

  return {
    localEdgeMs,
    localEdgeOk,
    gameEndpointMs,
    gameEndpointOk,
    deltaMs,
    bottleneck,
    measuredAt: new Date().toISOString(),
  };
}

const WEB_WG_GAMING_STORAGE_KEY = 'sentra_web_active_wg_gaming_v1';

/**
 * Probes a single WireGuard gaming endpoint (4 RTT samples) to measure real latency, jitter, and loss.
 * Uses native Tauri TCP/UDP probe when available, or real fetch/no-cors timing in web preview.
 */
async function probeSingleWgEndpoint(node, timeoutMs = 1500, signal) {
  const { server, serverPort } = parseWgEndpoint(node.endpoint || `${node.server}:${node.server_port}`);
  const tauriInvoker =
    typeof window !== 'undefined'
      ? window.__TAURI__?.core?.invoke || window.__TAURI_INTERNALS__?.invoke
      : null;

  const samples = [];
  const sampleCount = 4;

  for (let i = 0; i < sampleCount; i++) {
    if (signal?.aborted) break;
    if (tauriInvoker) {
      try {
        const ms = await tauriInvoker('ping_server', {
          host: server,
          port: serverPort,
          timeoutMs,
        });
        if (typeof ms === 'number' && Number.isFinite(ms) && ms > 0 && ms < timeoutMs) {
          samples.push(Math.round(ms));
          continue;
        }
      } catch {
        // Fall through to HTTP RTT check
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const onAbort = () => controller.abort();
    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      await fetch(`https://${server}`, {
        method: 'HEAD',
        mode: 'no-cors',
        cache: 'no-store',
        signal: controller.signal,
      });
      const elapsed = Math.max(
        1,
        Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
      );
      if (elapsed < timeoutMs) {
        samples.push(elapsed);
      }
    } catch (err) {
      const elapsed = Math.max(
        1,
        Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
      );
      // Fast TCP RST/TLS rejection on a valid reachable server still reflects real RTT when < 75% timeout
      const isAbort = err instanceof Error && err.name === 'AbortError';
      if (!isAbort && elapsed > 2 && elapsed < timeoutMs * 0.75) {
        samples.push(elapsed);
      }
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    }
  }

  if (samples.length === 0) {
    return {
      latencyMs: null,
      jitterMs: null,
      packetLossPct: 100,
      reachable: false,
    };
  }

  const avg = Math.round(samples.reduce((a, b) => a + b, 0) / samples.length);
  let jitter = 0;
  if (samples.length >= 2) {
    let diffSum = 0;
    for (let i = 1; i < samples.length; i++) {
      diffSum += Math.abs(samples[i] - samples[i - 1]);
    }
    jitter = Math.round(diffSum / (samples.length - 1));
  }
  const packetLossPct = Math.round(((sampleCount - samples.length) / sampleCount) * 100);

  return {
    latencyMs: avg,
    jitterMs: jitter,
    packetLossPct,
    reachable: true,
  };
}

/**
 * Probes regional competitive game server gateways (BH, AE, DE, TR) concurrently
 * and returns live RTT measurements plus the lowest-ping recommended region.
 * @param {any} gameProfile
 * @param {{ timeoutMs?: number; probeUrlFn?: (url: string, timeoutMs: number) => Promise<number | null> }} [options]
 */
export async function probeGameServerRegions(gameProfile, options = {}) {
  const timeoutMs = Number(options.timeoutMs || 2200);
  const endpoints = gameProfile?.regionEndpoints || {
    BH: 'https://dynamodb.me-south-1.amazonaws.com/ping',
    AE: 'https://dynamodb.me-central-1.amazonaws.com/ping',
    DE: 'https://dynamodb.eu-central-1.amazonaws.com/ping',
    TR: 'https://www.turktelekom.com.tr',
  };

  const defaultProbeUrl = async (url, limitMs) => {
    const started = typeof performance !== 'undefined' ? performance.now() : Date.now();
    try {
      await fetchWithTimeout(
        url,
        {
          method: 'HEAD',
          mode: 'no-cors',
          cache: 'no-store',
        },
        limitMs
      );
      return Math.max(
        1,
        Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - started)
      );
    } catch {
      return null;
    }
  };

  const probeUrl = options.probeUrlFn || defaultProbeUrl;
  const entries = Object.entries(endpoints);
  /** @type {Record<string, number | null>} */
  const pings = {};

  await Promise.all(
    entries.map(async ([regionCode, url]) => {
      if (!url) {
        pings[regionCode] = null;
        return;
      }
      pings[regionCode] = await probeUrl(String(url), timeoutMs);
    })
  );

  let bestRegion = null;
  let bestPingMs = Number.POSITIVE_INFINITY;
  for (const [code, ms] of Object.entries(pings)) {
    if (typeof ms === 'number' && Number.isFinite(ms) && ms < bestPingMs) {
      bestPingMs = ms;
      bestRegion = code;
    }
  }

  return {
    pings,
    bestRegion,
    bestPingMs: Number.isFinite(bestPingMs) ? bestPingMs : null,
    measuredAt: new Date().toISOString(),
  };
}

/**
 * Benchmarks all active WireGuard gaming nodes from the user's real connection and ranks them
 * combining real endpoint latency + jitter + packet loss + selected game + target region + Iranian ISP profile.
 */
export async function benchmarkWireguardGamingNodes(
  nodes,
  options = {}
) {
  const list = Array.isArray(nodes) ? nodes : [];
  const { gameId = 'all', targetRegion = 'auto', ispProfile = null, signal, prober } = options;
  const probeFn = typeof prober === 'function' ? prober : probeSingleWgEndpoint;
  const probeById = new Map();

  await Promise.all(
    list.map(async (node) => {
      if (signal?.aborted) return;
      const metrics = await probeFn(node, 1500, signal);
      probeById.set(node.id, metrics);
    })
  );

  const ranked = rankWireguardGamingNodes(list, probeById, { gameId, targetRegion, ispProfile });
  return {
    ranked,
    bestNode: ranked.find((r) => r.reachable) || ranked[0] || null,
  };
}

/**
 * Compiles and connects the selected WireGuard gaming node via sing-box (Tauri native)
 * or saves active tunnel preview state + copyable `.conf` in Web Preview.
 */
export async function connectWireguardGamingNode({
  node,
  gameProfile,
  ispProfile = null,
  primaryDns = '10.202.10.10',
  secondaryDns = null,
  bypassIranSites = true,
  platform = 'desktop',
}) {
  const mtu = resolveCarrierWgMtu(node.recommended_mtu ?? node.mtu, ispProfile);
  const compiled = buildWireguardGamingSingboxConfig({
    node,
    gameProfile,
    ispProfile,
    primaryDns,
    secondaryDns,
    bypassIranSites,
    platform,
  });

  if (!compiled.valid) {
    throw new Error(compiled.errors.join(' | ') || 'Invalid WireGuard sing-box configuration.');
  }

  const confText = buildWireguardConfText(node, { ispProfile, primaryDns });
  let applyMode = 'web_preview';

  if (isTauriRuntime()) {
    const tauriInvoker =
      window.__TAURI__?.core?.invoke || window.__TAURI_INTERNALS__?.invoke;
    if (tauriInvoker) {
      await tauriInvoker('start_vpn_with_config', {
        configJson: JSON.stringify(compiled.config),
      }).catch(async () => {
        await tauriInvoker('connect_vpn', {
          config: compiled.config,
        });
      });
      applyMode = 'singbox_wireguard_tun';
    }
  }

  const activeState = {
    node_id: node.id,
    node_name: node.name,
    region: node.region,
    endpoint: node.endpoint,
    mtu,
    game_id: gameProfile?.id || 'all',
    applied_at: new Date().toISOString(),
    apply_mode: applyMode,
    conf_text: confText,
  };

  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.setItem(WEB_WG_GAMING_STORAGE_KEY, JSON.stringify(activeState));
    } catch {
      // ignore storage quota
    }
  }

  return {
    activeState,
    singboxConfig: compiled.config,
    confText,
  };
}

export async function disconnectWireguardGamingNode() {
  if (isTauriRuntime()) {
    const tauriInvoker =
      window.__TAURI__?.core?.invoke || window.__TAURI_INTERNALS__?.invoke;
    if (tauriInvoker) {
      await tauriInvoker('disconnect_vpn').catch(() => {
        // non-fatal
      });
    }
  }
  if (typeof localStorage !== 'undefined') {
    try {
      localStorage.removeItem(WEB_WG_GAMING_STORAGE_KEY);
    } catch {
      // ignore
    }
  }
}

/**
 * Scans installed desktop games via native Rust `scan_installed_games` Tauri command.
 * Returns an empty array cleanly on Web preview mode.
 * @returns {Promise<Array<{ id: string; name: string; launcher: string; install_path?: string | null }>>}
 */
export async function scanInstalledGames() {
  if (!isTauriRuntime()) return [];
  try {
    const detected = await invokeTauriRaw('scan_installed_games');
    return Array.isArray(detected) ? detected : [];
  } catch {
    return [];
  }
}




