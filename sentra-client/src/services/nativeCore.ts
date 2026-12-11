/**
 * Thin TypeScript Bridge to Native Rust Core (`sentra-core` via Tauri IPC)
 *
 * - Desktop / Android Tauri runtime (`isTauriRuntime() === true`):
 *   Delegates Iranian ISP catalog/matching, sing-box 1.14+ JSON config generation,
 *   high-concurrency Tokio TCP server latency racing, and SIMD/AEAD fast-path diagnostics
 *   directly to compiled Rust commands in `sentra-core` / `sentra-connect`.
 * - Web preview runtime (`!isTauriRuntime()`):
 *   Provides lightweight browser-compatible fallbacks so Web diagnostic mode and
 *   Playwright Synthetic QA remain 100% functional.
 */

import {
  IRAN_ISP_PROFILES,
  resolveIranIspOrAdaptive,
  type IranIspProfile,
} from '../../../shared/iranIsps.js';
import { invokeTauri, isTauriRuntime, pingServerNode } from './api';

export interface NativeIspMatchResult {
  profile: IranIspProfile;
  matchedBy: string;
  asn: number | null;
  isAdaptiveFallback: boolean;
}

export interface RaceLatencyTarget {
  id: string;
  host: string;
  port: number;
}

export interface RaceLatencyResult {
  id: string;
  host: string;
  port: number;
  latencyMs: number | null;
  reachable: boolean;
}

export interface FirefoxBridgeBuildInput {
  protocol?: 'http' | 'socks';
  host?: string;
  port: number;
  tag?: string;
  makeDefault?: boolean;
}

export interface NativeSingboxProfileRequest {
  outbounds: Record<string, unknown>[];
  routingMode?: 'tunnel' | 'system_proxy' | 'proxy';
  platform?: 'windows' | 'macos' | 'linux' | 'android';
  mixedPort?: number;
  clashApiPort?: number;
  iranBypass?: boolean;
  includeGeoipIrRuleset?: boolean;
  ispId?: string | null;
  ispProfile?: IranIspProfile | null;
  firefoxBridge?: FirefoxBridgeBuildInput | null;
  gaming?: {
    enabled: boolean;
    gameProcesses?: string[];
    gameUdpPorts?: number[];
    gamingDnsServer?: string | null;
  } | null;
  tunInterfaceName?: string | null;
}

export interface FastPathSelfTestReport {
  simdBackend: string;
  blake3Verified: boolean;
  chacha20Poly1305Verified: boolean;
  xorSimdParityVerified: boolean;
  sampleDigestHex: string;
}

/**
 * Fetches the authoritative 20 Iranian ISP profiles from Rust `sentra-core` on native
 * platforms, with transparent fallback to `shared/iranIsps.js` in Web mode.
 */
export async function getIranIspProfilesNative(): Promise<IranIspProfile[]> {
  if (isTauriRuntime()) {
    try {
      const profiles = await invokeTauri<IranIspProfile[]>('get_iran_isp_profiles');
      if (Array.isArray(profiles) && profiles.length > 0) {
        return profiles;
      }
    } catch {
      // Fall through to bundled shared catalog
    }
  }
  return IRAN_ISP_PROFILES;
}

/**
 * Resolves an Iranian ISP (or `adaptive_unknown` fallback with MTU 1360) via Rust `sentra-core`
 * on native platforms, or `shared/iranIsps.js` on Web.
 */
export async function detectIranIspNative(params: {
  asn?: number | null;
  asOrganization?: string | null;
  ispId?: string | null;
}): Promise<NativeIspMatchResult> {
  if (isTauriRuntime()) {
    try {
      const result = await invokeTauri<NativeIspMatchResult>('detect_iran_isp', {
        asn: typeof params.asn === 'number' && Number.isInteger(params.asn) ? params.asn : null,
        asOrganization: params.asOrganization || null,
        ispId: params.ispId || null,
      });
      if (result?.profile) {
        return result;
      }
    } catch {
      // Fall through to shared JS resolver
    }
  }

  const fallback = resolveIranIspOrAdaptive({
    asn: params.asn ?? null,
    asOrganization: params.asOrganization ?? null,
  });
  return {
    profile: fallback.profile,
    matchedBy: fallback.matchedBy,
    asn: fallback.asn,
    isAdaptiveFallback: fallback.isAdaptiveFallback,
  };
}

/**
 * Builds a complete sing-box 1.14+ JSON configuration in native Rust (`sentra-core::config_gen`).
 * Returns `null` in Web mode so callers can retain browser-side fallback behavior.
 */
export async function buildSingboxProfileNative(
  request: NativeSingboxProfileRequest
): Promise<Record<string, unknown> | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  return invokeTauri<Record<string, unknown>>('build_singbox_profile_native', { request });
}

/**
 * Races multiple VPN server endpoints concurrently inside Rust Tokio (single IPC call),
 * returning results sorted fastest-first. Falls back cleanly to per-node probes if needed.
 */
export async function raceServerLatenciesNative(
  targets: RaceLatencyTarget[],
  timeoutMs = 1800
): Promise<RaceLatencyResult[]> {
  if (!Array.isArray(targets) || targets.length === 0) {
    return [];
  }

  if (isTauriRuntime()) {
    try {
      const raced = await invokeTauri<RaceLatencyResult[]>('race_server_latencies_native', {
        targets,
        timeoutMs,
      });
      if (Array.isArray(raced)) {
        return raced;
      }
    } catch {
      // Fall back to sequential/parallel single-node probe below
    }
  }

  const results = await Promise.all(
    targets.map(async (target): Promise<RaceLatencyResult> => {
      try {
        const ms = await pingServerNode(target.host, target.port);
        return {
          id: target.id,
          host: target.host,
          port: target.port,
          latencyMs: typeof ms === 'number' && Number.isFinite(ms) ? Math.round(ms) : null,
          reachable: typeof ms === 'number' && Number.isFinite(ms),
        };
      } catch {
        return {
          id: target.id,
          host: target.host,
          port: target.port,
          latencyMs: null,
          reachable: false,
        };
      }
    })
  );

  return results.sort((a, b) => (a.latencyMs ?? Number.MAX_SAFE_INTEGER) - (b.latencyMs ?? Number.MAX_SAFE_INTEGER));
}

/**
 * Runs the Rust `sentra-core::fastpath` SIMD/AEAD/BLAKE3 self-test on native builds.
 */
export async function runFastPathSelfTestNative(): Promise<FastPathSelfTestReport | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  try {
    return await invokeTauri<FastPathSelfTestReport>('fastpath_self_test');
  } catch {
    return null;
  }
}
