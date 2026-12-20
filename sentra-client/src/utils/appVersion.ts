import { SENTRA_CLIENT_VERSION } from '../constants';

/**
 * Strips whitespace and any leading `v` / `V` prefix from a version string
 * so `"v1.0.39"`, `" V1.0.39 "`, and `"1.0.39"` all normalize to `"1.0.39"`.
 */
export function normalizeVersion(raw: string | null | undefined): string {
  if (!raw || typeof raw !== 'string') return '';
  return raw.trim().replace(/^v+/i, '').trim();
}

/**
 * Parses a semver string into numeric `[major, minor, patch]` tuple.
 * Returns `null` for non-numeric or malformed version strings.
 */
export function parseSemverParts(
  raw: string | null | undefined
): [number, number, number] | null {
  const cleaned = normalizeVersion(raw).split(/[-+]/)[0]?.trim() || '';
  if (!cleaned) return null;
  const parts = cleaned.split('.');
  if (parts.length === 0 || parts.length > 3) return null;
  const nums: [number, number, number] = [0, 0, 0];
  for (let i = 0; i < parts.length; i += 1) {
    if (!/^\d+$/.test(parts[i])) return null;
    nums[i] = Number.parseInt(parts[i], 10);
  }
  return nums;
}

/**
 * Numerically compares two semver strings (`major`, `minor`, `patch`).
 * Returns `1` if `a > b`, `-1` if `a < b`, and `0` if equal or unparseable.
 */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] > pb[i] ? 1 : -1;
  }
  return 0;
}

/**
 * Strict semver comparison: returns `true` ONLY when `latest > current`.
 * Never triggers on equal versions (`"v1.0.39"` vs `"1.0.39"`) or older releases.
 */
export function isNewerVersion(latest: string, current: string): boolean {
  return compareSemver(latest, current) > 0;
}

let cachedRuntimeVersion: string | null = null;
let runtimeVersionPromise: Promise<string> | null = null;

function isTauriEnvironment(): boolean {
  if (typeof window === 'undefined') return false;
  const w = window as unknown as {
    __TAURI_INTERNALS__?: unknown;
    __TAURI__?: unknown;
  };
  return Boolean(w.__TAURI_INTERNALS__ || w.__TAURI__);
}

/**
 * Returns the cached runtime app version (once resolved from Tauri) or falls back
 * to the build-time `SENTRA_CLIENT_VERSION` in browser/PWA or pre-init states.
 */
export function getCachedRuntimeAppVersion(): string {
  return cachedRuntimeVersion || SENTRA_CLIENT_VERSION;
}

/**
 * Allows tests to reset cached runtime version cleanly.
 */
export function resetRuntimeAppVersionCacheForTests(override?: string | null): void {
  cachedRuntimeVersion = override ? normalizeVersion(override) || null : null;
  runtimeVersionPromise = null;
}

/**
 * Resolves the real installed app version dynamically via `@tauri-apps/api/app`
 * (`getVersion()`) on Desktop/Android Tauri runtimes, falling back cleanly to
 * the build-time `SENTRA_CLIENT_VERSION` in browser/PWA mode.
 */
export async function resolveRuntimeAppVersion(): Promise<string> {
  if (cachedRuntimeVersion) {
    return cachedRuntimeVersion;
  }

  if (!isTauriEnvironment()) {
    return SENTRA_CLIENT_VERSION;
  }

  if (!runtimeVersionPromise) {
    runtimeVersionPromise = (async () => {
      try {
        const { getVersion } = await import('@tauri-apps/api/app');
        const nativeVersion = normalizeVersion(await getVersion());
        if (nativeVersion && parseSemverParts(nativeVersion)) {
          cachedRuntimeVersion = nativeVersion;
          return nativeVersion;
        }
      } catch {
        // Fall through to build-time version if Tauri app API is unavailable
      }
      cachedRuntimeVersion = SENTRA_CLIENT_VERSION;
      return SENTRA_CLIENT_VERSION;
    })();
  }

  return runtimeVersionPromise;
}
