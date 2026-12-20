import {
  DEFAULT_EDGE_ORIGIN,
  getDefaultEdgeCache,
  resolveEdgeOrigin,
} from './edgeCache.ts';
import type { Env } from './types.ts';

export const GITHUB_REPO_OWNER = 'illidan904';
export const GITHUB_REPO_NAME = 'SentraVpn';
export const GITHUB_LATEST_RELEASE_API_URL = `https://api.github.com/repos/${GITHUB_REPO_OWNER}/${GITHUB_REPO_NAME}/releases/latest`;
export const GITHUB_LATEST_RELEASE_PAGE_URL = `https://github.com/${GITHUB_REPO_OWNER}/${GITHUB_REPO_NAME}/releases/latest`;
export const GITHUB_RELEASE_CACHE_TTL_SECONDS = 600; // 10 minutes
export const GITHUB_RELEASE_CACHE_PATH = '/__edge_cache/v1/github/latest-release';

const ALLOWED_GITHUB_ASSET_HOSTS = new Set([
  'github.com',
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
  'codeload.github.com',
]);

const GITHUB_FETCH_TIMEOUT_MS = 4500;
const FALLBACK_COOLDOWN_MS = 15_000;

export interface GithubReleaseAssetRaw {
  name?: string;
  browser_download_url?: string;
  size?: number;
  content_type?: string;
}

export interface GithubReleaseApiPayload {
  tag_name?: string;
  name?: string;
  published_at?: string;
  html_url?: string;
  body?: string | null;
  assets?: GithubReleaseAssetRaw[];
}

export interface LatestGithubRelease {
  version: string;
  publishedAt: string | null;
  androidUrl: string;
  androidSizeMb: number | null;
  androidFilename: string;
  windowsUrl: string;
  windowsSizeMb: number | null;
  windowsFilename: string;
  releaseNotes: string;
  releasePageUrl: string;
  isFallback: boolean;
}

interface MemoryReleaseCacheEntry {
  value: LatestGithubRelease;
  expiresAtMs: number;
}

let memoryReleaseCache: MemoryReleaseCacheEntry | null = null;

export function resetGithubReleaseCacheForTests(): void {
  memoryReleaseCache = null;
}

/**
 * Validates that a release asset URL uses HTTPS and points strictly to an
 * allowlisted GitHub Releases download host (preventing SSRF or open redirects).
 */
export function isAllowedGithubDownloadUrl(rawUrl: string | null | undefined): boolean {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase();
    if (!ALLOWED_GITHUB_ASSET_HOSTS.has(host)) return false;
    if (host === 'github.com') {
      const expectedPrefix = `/${GITHUB_REPO_OWNER.toLowerCase()}/${GITHUB_REPO_NAME.toLowerCase()}/`;
      if (!parsed.pathname.toLowerCase().startsWith(expectedPrefix)) {
        return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Sanitizes an asset filename for safe use in `Content-Disposition` headers.
 */
export function sanitizeDownloadFilename(
  rawName: string | null | undefined,
  fallback: string
): string {
  const base = String(rawName || '')
    .split(/[\\/]/)
    .pop()
    ?.trim() || '';
  const cleaned = base
    .replace(/[^A-Za-z0-9._-]/g, '-')
    .replace(/^\.+/, '')
    .replace(/-{2,}/g, '-')
    .slice(0, 120);
  return cleaned || fallback;
}

function bytesToMegabytes(sizeBytes: unknown): number | null {
  const n = Number(sizeBytes);
  if (!Number.isFinite(n) || n <= 0) return null;
  return Math.round((n / (1024 * 1024)) * 10) / 10;
}

function scoreAndroidApk(filenameLower: string): number {
  if (!filenameLower.endsWith('.apk')) return 0;
  if (
    filenameLower.includes('arm64') ||
    filenameLower.includes('armv8') ||
    filenameLower.includes('aarch64')
  ) {
    return 300;
  }
  if (filenameLower.includes('universal')) {
    return 200;
  }
  return 100;
}

function scoreWindowsInstaller(filenameLower: string): number {
  if (filenameLower.endsWith('.exe')) {
    if (filenameLower.includes('setup') || filenameLower.includes('installer')) {
      return 300;
    }
    if (filenameLower.includes('x64') || filenameLower.includes('amd64')) {
      return 260;
    }
    return 220;
  }
  if (filenameLower.endsWith('.msi')) {
    return 200;
  }
  return 0;
}

export function selectReleaseAssets(assets: GithubReleaseAssetRaw[] | undefined): {
  android: { url: string; sizeMb: number | null; filename: string } | null;
  windows: { url: string; sizeMb: number | null; filename: string } | null;
} {
  if (!Array.isArray(assets) || assets.length === 0) {
    return { android: null, windows: null };
  }

  let bestAndroid: { score: number; url: string; sizeMb: number | null; filename: string } | null = null;
  let bestWindows: { score: number; url: string; sizeMb: number | null; filename: string } | null = null;

  for (const asset of assets) {
    if (!asset || typeof asset !== 'object') continue;
    const rawName = typeof asset.name === 'string' ? asset.name.trim() : '';
    const rawUrl =
      typeof asset.browser_download_url === 'string' ? asset.browser_download_url.trim() : '';
    if (!rawName || !isAllowedGithubDownloadUrl(rawUrl)) continue;

    const lower = rawName.toLowerCase();

    const androidScore = scoreAndroidApk(lower);
    if (androidScore > 0 && (!bestAndroid || androidScore > bestAndroid.score)) {
      bestAndroid = {
        score: androidScore,
        url: rawUrl,
        sizeMb: bytesToMegabytes(asset.size),
        filename: sanitizeDownloadFilename(rawName, 'SentraVPN-Android.apk'),
      };
    }

    const windowsScore = scoreWindowsInstaller(lower);
    if (windowsScore > 0 && (!bestWindows || windowsScore > bestWindows.score)) {
      bestWindows = {
        score: windowsScore,
        url: rawUrl,
        sizeMb: bytesToMegabytes(asset.size),
        filename: sanitizeDownloadFilename(rawName, 'SentraVPN-Windows-Setup-x64.exe'),
      };
    }
  }

  return {
    android: bestAndroid
      ? { url: bestAndroid.url, sizeMb: bestAndroid.sizeMb, filename: bestAndroid.filename }
      : null,
    windows: bestWindows
      ? { url: bestWindows.url, sizeMb: bestWindows.sizeMb, filename: bestWindows.filename }
      : null,
  };
}

export function buildFallbackGithubRelease(): LatestGithubRelease {
  return {
    version: 'latest',
    publishedAt: null,
    androidUrl: GITHUB_LATEST_RELEASE_PAGE_URL,
    androidSizeMb: null,
    androidFilename: 'SentraVPN-Android.apk',
    windowsUrl: GITHUB_LATEST_RELEASE_PAGE_URL,
    windowsSizeMb: null,
    windowsFilename: 'SentraVPN-Windows-Setup-x64.exe',
    releaseNotes: '',
    releasePageUrl: GITHUB_LATEST_RELEASE_PAGE_URL,
    isFallback: true,
  };
}

/**
 * Normalizes a GitHub Release tag (e.g. `"v1.0.39"`, `" V1.0.39 "`, `"1.0.39"`)
 * into a clean semver string (`"1.0.39"`) consistent with Tauri `latest.json`.
 */
export function normalizeReleaseVersion(rawVersion: string | null | undefined): string {
  if (!rawVersion || typeof rawVersion !== 'string') return '';
  return rawVersion.trim().replace(/^v+/i, '').trim();
}

export function parseGithubReleasePayload(
  payload: GithubReleaseApiPayload | null | undefined
): LatestGithubRelease | null {
  if (!payload || typeof payload !== 'object') return null;
  const normalizedVersion = normalizeReleaseVersion(payload.tag_name);
  if (!normalizedVersion) return null;

  const publishedAt =
    typeof payload.published_at === 'string' && payload.published_at.trim()
      ? payload.published_at.trim()
      : null;

  const releasePageUrl = isAllowedGithubDownloadUrl(payload.html_url)
    ? String(payload.html_url).trim()
    : GITHUB_LATEST_RELEASE_PAGE_URL;

  const { android, windows } = selectReleaseAssets(payload.assets);

  const releaseNotes =
    typeof payload.body === 'string'
      ? payload.body.trim().slice(0, 600)
      : '';

  return {
    version: normalizedVersion,
    publishedAt,
    androidUrl: android ? android.url : GITHUB_LATEST_RELEASE_PAGE_URL,
    androidSizeMb: android ? android.sizeMb : null,
    androidFilename: android ? android.filename : 'SentraVPN-Android.apk',
    windowsUrl: windows ? windows.url : GITHUB_LATEST_RELEASE_PAGE_URL,
    windowsSizeMb: windows ? windows.sizeMb : null,
    windowsFilename: windows ? windows.filename : 'SentraVPN-Windows-Setup-x64.exe',
    releaseNotes,
    releasePageUrl,
    isFallback: false,
  };
}

function buildGithubReleaseCacheKey(env: Env): Request {
  const origin = resolveEdgeOrigin(env.PUBLIC_BASE_URL || DEFAULT_EDGE_ORIGIN);
  return new Request(`${origin}${GITHUB_RELEASE_CACHE_PATH}`, {
    method: 'GET',
  });
}

function isValidCachedRelease(raw: unknown): raw is LatestGithubRelease {
  if (!raw || typeof raw !== 'object') return false;
  const obj = raw as Partial<LatestGithubRelease>;
  return (
    typeof obj.version === 'string' &&
    obj.version.length > 0 &&
    typeof obj.androidUrl === 'string' &&
    typeof obj.windowsUrl === 'string' &&
    isAllowedGithubDownloadUrl(obj.androidUrl) &&
    isAllowedGithubDownloadUrl(obj.windowsUrl)
  );
}

/**
 * Fetches the latest GitHub Release for `illidan904/SentraVpn` and caches it
 * for 10 minutes (600s) in Cloudflare Cache API (`caches.default`) with an
 * L1 in-memory fallback when running outside Workers (e.g. local Node tests).
 */
export async function getLatestGithubRelease(
  env: Env,
  ctx?: ExecutionContext
): Promise<LatestGithubRelease> {
  const edgeCache = getDefaultEdgeCache();
  const cacheKey = buildGithubReleaseCacheKey(env);

  if (edgeCache) {
    try {
      const hit = await edgeCache.match(cacheKey);
      if (hit) {
        const parsed = (await hit.json()) as unknown;
        if (isValidCachedRelease(parsed)) {
          const normalized = parsed.isFallback
            ? parsed.version
            : normalizeReleaseVersion(parsed.version) || parsed.version;
          return normalized === parsed.version
            ? parsed
            : { ...parsed, version: normalized };
        }
      }
    } catch {
      // Ignore cache read error and proceed to upstream fetch
    }
  } else if (memoryReleaseCache && Date.now() < memoryReleaseCache.expiresAtMs) {
    return memoryReleaseCache.value;
  }

  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'SentraVPN-Worker',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  const githubToken = (env.GITHUB_TOKEN || '').trim();
  if (githubToken) {
    headers.Authorization = `Bearer ${githubToken}`;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), GITHUB_FETCH_TIMEOUT_MS);

  try {
    const resp = await fetch(GITHUB_LATEST_RELEASE_API_URL, {
      method: 'GET',
      headers,
      signal: controller.signal,
    });

    if (!resp.ok) {
      const fallback = buildFallbackGithubRelease();
      if (!edgeCache) {
        memoryReleaseCache = {
          value: fallback,
          expiresAtMs: Date.now() + FALLBACK_COOLDOWN_MS,
        };
      }
      return fallback;
    }

    const rawJson = (await resp.json().catch(() => null)) as GithubReleaseApiPayload | null;
    const parsed = parseGithubReleasePayload(rawJson);
    if (!parsed) {
      const fallback = buildFallbackGithubRelease();
      if (!edgeCache) {
        memoryReleaseCache = {
          value: fallback,
          expiresAtMs: Date.now() + FALLBACK_COOLDOWN_MS,
        };
      }
      return fallback;
    }

    if (edgeCache) {
      const cacheResponse = new Response(JSON.stringify(parsed), {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': `public, max-age=${GITHUB_RELEASE_CACHE_TTL_SECONDS}`,
        },
      });
      const putPromise = edgeCache.put(cacheKey, cacheResponse).catch(() => undefined);
      if (ctx && typeof ctx.waitUntil === 'function') {
        ctx.waitUntil(putPromise);
      } else {
        await putPromise;
      }
    } else {
      memoryReleaseCache = {
        value: parsed,
        expiresAtMs: Date.now() + GITHUB_RELEASE_CACHE_TTL_SECONDS * 1000,
      };
    }

    return parsed;
  } catch {
    const fallback = buildFallbackGithubRelease();
    if (!edgeCache) {
      memoryReleaseCache = {
        value: fallback,
        expiresAtMs: Date.now() + FALLBACK_COOLDOWN_MS,
      };
    }
    return fallback;
  } finally {
    clearTimeout(timeoutId);
  }
}
