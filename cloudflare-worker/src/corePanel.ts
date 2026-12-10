import { validateExternalHttpsUrl } from './security.ts';
import { ensureSchemaColumns } from './supportSessions.ts';
import { upstashDel, upstashGet, upstashSet } from './upstash.ts';
import type { CorePanelRow, CorePanelType, Env } from './types.ts';

export const CORE_PANEL_TYPES: readonly CorePanelType[] = [
  'pasarguard',
  'marzban',
  '3xui',
  'hiddify',
] as const;

export const CORE_PANEL_TYPE_LABELS: Record<CorePanelType, string> = {
  pasarguard: 'پاسارگارد (PasarGuard)',
  marzban: 'مرزبان (Marzban)',
  '3xui': '3x-ui (X-UI)',
  hiddify: 'هیدیفای (Hiddify)',
};

const CORE_PANEL_REQUEST_TIMEOUT_MS = 8500;
const CORE_PANEL_TOKEN_TTL_SEC = 3600;
const GIB_BYTES = 1024 * 1024 * 1024;

const CORE_PANEL_META_TTL_SEC = 86400;

export function corePanelTokenCacheKey(panelId: number): string {
  return `cache:core_panel:token:${panelId}`;
}

export function corePanelMetaCacheKey(panelId: number): string {
  return `cache:core_panel:meta:${panelId}`;
}

export function isCorePanelType(raw: unknown): raw is CorePanelType {
  return typeof raw === 'string' && (CORE_PANEL_TYPES as readonly string[]).includes(raw);
}

/**
 * Ensures `core_panels` table and `panel_id` / `core_username` / `core_sub_url`
 * columns on `users` & `subscriptions` exist in D1 (delegated to WeakSet-cached guard).
 */
export async function ensureCorePanelsSchema(db: D1Database): Promise<void> {
  await ensureSchemaColumns(db);
}

const PANEL_UI_AND_API_SUFFIX_PATTERNS: readonly RegExp[] = [
  /\/api\/v\d+\/admins?\/token$/i,
  /\/api\/admins?\/token$/i,
  /\/api\/docs(?:\/.*)?$/i,
  /\/api\/redoc(?:\/.*)?$/i,
  /\/dashboard(?:\/.*)?$/i,
  /\/panel\/inbounds(?:\/.*)?$/i,
  /\/panel(?:\/.*)?$/i,
  /\/login(?:\/.*)?$/i,
  /\/docs(?:\/.*)?$/i,
  /\/redoc(?:\/.*)?$/i,
  /\/api$/i,
];

function stripPanelPathSuffixes(rawPathname: string): string {
  let cleanPath = rawPathname.replace(/\/{2,}/g, '/').replace(/\/+$/, '');
  if (!cleanPath || cleanPath === '/') return '';

  let changed = true;
  while (changed && cleanPath) {
    changed = false;
    for (const pattern of PANEL_UI_AND_API_SUFFIX_PATTERNS) {
      const next = cleanPath.replace(pattern, '').replace(/\/+$/, '');
      if (next !== cleanPath) {
        cleanPath = next;
        changed = true;
        break;
      }
    }
  }

  return cleanPath === '/' ? '' : cleanPath;
}

/**
 * Normalizes a panel URL by trimming whitespace, dropping query/hash fragments,
 * removing trailing slashes, and stripping common browser UI or API suffixes
 * (`/dashboard`, `/login`, `/panel`, `/api/docs`, `/docs`, `/api`) while
 * preserving genuine custom reverse-proxy subpaths.
 */
export function normalizePanelBaseUrl(rawUrl: string): string {
  const cleanedInput = String(rawUrl || '')
    .trim()
    .replace(/^`+|`+$/g, '')
    .trim();
  const parsed = new URL(cleanedInput);
  const cleanPath = stripPanelPathSuffixes(parsed.pathname);
  const normalized = cleanPath ? `${parsed.origin}${cleanPath}` : parsed.origin;
  return normalized.replace(/\/+$/, '');
}

function safeNormalizeStoredPanelBaseUrl(rawUrl: string): string {
  try {
    return normalizePanelBaseUrl(rawUrl);
  } catch {
    return String(rawUrl || '').trim().replace(/\/+$/, '');
  }
}

/**
 * Validates and normalizes an upstream panel base URL (`http://` or `https://`),
 * blocking SSRF targets and stripping UI/API suffixes and trailing slashes.
 */
export function normalizeCorePanelBaseUrl(
  rawUrl: string
): { ok: true; baseUrl: string } | { ok: false; error: string } {
  try {
    const cleanedInput = String(rawUrl || '')
      .trim()
      .replace(/^`+|`+$/g, '')
      .trim();
    const parsed = validateExternalHttpsUrl(cleanedInput);
    if (parsed.username || parsed.password) {
      return {
        ok: false,
        error: 'نام کاربری و رمز عبور نباید داخل URL قرار بگیرند؛ در مرحله بعدی ارسال کنید.',
      };
    }
    return { ok: true, baseUrl: normalizePanelBaseUrl(parsed.toString()) };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'آدرس پنل نامعتبر است.',
    };
  }
}

export interface ParsedCorePanelCredentials {
  username: string | null;
  secret: string;
  inboundId: number;
}

/**
 * Parses Telegram wizard credential inputs:
 * - `pasarguard` / `marzban`: `username:password`
 * - `3xui`: `username:password:inbound_id` (`inbound_id` optional, defaults to `1`)
 * - `hiddify`: `Hiddify-API-Key`
 */
export function parseCorePanelCredentialsInput(
  panelType: CorePanelType,
  rawInput: string
): { ok: true; value: ParsedCorePanelCredentials } | { ok: false; error: string } {
  const cleaned = String(rawInput || '')
    .trim()
    .replace(/^`+|`+$/g, '')
    .trim();

  if (!cleaned || /[\r\n]/.test(cleaned)) {
    return {
      ok: false,
      error: 'اطلاعات احراز هویت نمی‌تواند خالی یا چندخطی باشد.',
    };
  }

  if (panelType === 'hiddify') {
    if (cleaned.length < 4) {
      return {
        ok: false,
        error: 'کلید Hiddify-API-Key نامعتبر است. لطفاً مقدار کامل کلید API را ارسال کنید.',
      };
    }
    return {
      ok: true,
      value: {
        username: null,
        secret: cleaned,
        inboundId: 1,
      },
    };
  }

  const firstColon = cleaned.indexOf(':');
  if (firstColon <= 0) {
    return {
      ok: false,
      error:
        panelType === '3xui'
          ? 'فرمت نادرست است. لطفاً به شکل username:password:inbound_id (یا username:password) ارسال کنید.'
          : 'فرمت نادرست است. لطفاً به شکل username:password ارسال کنید.',
    };
  }

  const username = cleaned.slice(0, firstColon).trim();
  const rest = cleaned.slice(firstColon + 1);

  if (!username || !rest) {
    return {
      ok: false,
      error: 'نام کاربری و رمز عبور نمی‌توانند خالی باشند.',
    };
  }

  if (panelType === '3xui') {
    const lastColon = rest.lastIndexOf(':');
    if (lastColon > 0) {
      const maybeInbound = rest.slice(lastColon + 1).trim();
      const maybePass = rest.slice(0, lastColon);
      if (/^\d+$/.test(maybeInbound) && maybePass.length > 0) {
        const inboundId = Number(maybeInbound);
        if (!Number.isSafeInteger(inboundId) || inboundId < 1 || inboundId > 999999) {
          return {
            ok: false,
            error: 'شناسه Inbound باید یک عدد صحیح بزرگ‌تر از صفر باشد.',
          };
        }
        return {
          ok: true,
          value: {
            username,
            secret: maybePass,
            inboundId,
          },
        };
      }
    }
  }

  return {
    ok: true,
    value: {
      username,
      secret: rest,
      inboundId: 1,
    },
  };
}

function normalizeCoreSubUrl(baseUrl: string, rawSubUrl: unknown, fallbackPath: string): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const candidate = typeof rawSubUrl === 'string' ? rawSubUrl.trim() : '';
  if (!candidate) {
    return `${cleanBase}${fallbackPath.startsWith('/') ? fallbackPath : `/${fallbackPath}`}`;
  }
  if (/^https?:\/\//i.test(candidate)) {
    return candidate;
  }
  if (candidate.startsWith('/')) {
    return `${cleanBase}${candidate}`;
  }
  return `${cleanBase}/${candidate}`;
}

async function fetchWithTimeout(url: string, init: RequestInit): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), CORE_PANEL_REQUEST_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function safeParseJson(resp: Response): Promise<Record<string, unknown> | null> {
  const text = await resp.text().catch(() => '');
  if (!text) return null;
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return { _raw: text.slice(0, 300) };
  }
}

function extractResponseError(
  resp: Response,
  data: Record<string, unknown> | null,
  context?: { method: string; path: string }
): string {
  const detail =
    (typeof data?.detail === 'string' && data.detail) ||
    (typeof data?.msg === 'string' && data.msg) ||
    (typeof data?.message === 'string' && data.message) ||
    (typeof data?.error === 'string' && data.error) ||
    (typeof data?._raw === 'string' && data._raw) ||
    '';
  const endpointPart = context ? ` on ${context.method.toUpperCase()} ${context.path}` : '';
  if (resp.status === 405) {
    return `HTTP 405${endpointPart} — مطمئن شوید آدرس اصلی پنل همراه با پورت را بدون /dashboard وارد کرده‌اید`;
  }
  const suffix = detail ? ` — ${detail.slice(0, 180)}` : '';
  return `HTTP ${resp.status}${endpointPart}${suffix}`;
}

function extractSessionCookie(resp: Response): string | null {
  const setCookie = resp.headers.get('set-cookie');
  if (!setCookie) return null;
  const preferred = /(?:3x-ui|session)=([^;\s,]+)/i.exec(setCookie);
  if (preferred) {
    const key = preferred[0].split('=')[0];
    return `${key}=${preferred[1]}`;
  }
  const generic = /([A-Za-z0-9_.-]+)=([^;\s,]+)/.exec(setCookie);
  return generic ? `${generic[1]}=${generic[2]}` : null;
}

type MarzbanUserBasePath = '/api/user' | '/api/users' | '/api/v1/user';

interface MarzbanLikeAuthCandidate {
  path: string;
  contentType: 'form' | 'json';
  userBasePath: MarzbanUserBasePath;
}

const MARZBAN_LIKE_AUTH_CANDIDATES: readonly MarzbanLikeAuthCandidate[] = [
  { path: '/api/admin/token', contentType: 'form', userBasePath: '/api/user' },
  { path: '/api/admins/token', contentType: 'form', userBasePath: '/api/users' },
  { path: '/api/admin/token', contentType: 'json', userBasePath: '/api/user' },
  { path: '/api/admins/token', contentType: 'json', userBasePath: '/api/users' },
  { path: '/api/v1/admin/token', contentType: 'form', userBasePath: '/api/v1/user' },
];

interface RememberedPanelEndpointPreference {
  authPath: string;
  authContentType: 'form' | 'json';
  userBasePath: MarzbanUserBasePath;
}

const rememberedPanelEndpointMap = new Map<string, RememberedPanelEndpointPreference>();

function panelPreferenceKey(panelType: CorePanelType, cleanBase: string): string {
  return `${panelType}:${cleanBase.toLowerCase()}`;
}

function parseRememberedPreference(raw: string | null): RememberedPanelEndpointPreference | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<RememberedPanelEndpointPreference>;
    if (
      typeof parsed.authPath === 'string' &&
      (parsed.authContentType === 'form' || parsed.authContentType === 'json') &&
      (parsed.userBasePath === '/api/user' ||
        parsed.userBasePath === '/api/users' ||
        parsed.userBasePath === '/api/v1/user')
    ) {
      return {
        authPath: parsed.authPath,
        authContentType: parsed.authContentType,
        userBasePath: parsed.userBasePath,
      };
    }
  } catch {
    // Ignore malformed cache payloads
  }
  return null;
}

async function getRememberedPanelEndpointPreference(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  cleanBase: string
): Promise<RememberedPanelEndpointPreference | null> {
  const key = panelPreferenceKey(panel.panel_type, cleanBase);
  const inMemory = rememberedPanelEndpointMap.get(key);
  if (inMemory) return inMemory;

  if (panel.id > 0) {
    const cached = await upstashGet(env, corePanelMetaCacheKey(panel.id));
    const parsed = parseRememberedPreference(cached);
    if (parsed) {
      rememberedPanelEndpointMap.set(key, parsed);
      return parsed;
    }
  }
  return null;
}

async function rememberPanelEndpointPreference(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  cleanBase: string,
  pref: RememberedPanelEndpointPreference
): Promise<void> {
  rememberedPanelEndpointMap.set(panelPreferenceKey(panel.panel_type, cleanBase), pref);
  if (panel.id > 0) {
    await upstashSet(
      env,
      corePanelMetaCacheKey(panel.id),
      JSON.stringify(pref),
      CORE_PANEL_META_TTL_SEC
    );
  }
}

function buildOrderedMarzbanAuthCandidates(
  preferred: RememberedPanelEndpointPreference | null
): MarzbanLikeAuthCandidate[] {
  if (!preferred) return [...MARZBAN_LIKE_AUTH_CANDIDATES];
  const first: MarzbanLikeAuthCandidate = {
    path: preferred.authPath,
    contentType: preferred.authContentType,
    userBasePath: preferred.userBasePath,
  };
  const rest = MARZBAN_LIKE_AUTH_CANDIDATES.filter(
    (c) => !(c.path === first.path && c.contentType === first.contentType)
  );
  return [first, ...rest];
}

function buildOrderedMarzbanUserPaths(
  preferred: RememberedPanelEndpointPreference | null
): MarzbanUserBasePath[] {
  const all: MarzbanUserBasePath[] = ['/api/user', '/api/users', '/api/v1/user'];
  if (!preferred) return ['/api/user', '/api/users'];
  const ordered: MarzbanUserBasePath[] = [preferred.userBasePath];
  for (const p of all) {
    if (!ordered.includes(p)) {
      if (p === '/api/v1/user' && preferred.userBasePath !== '/api/v1/user') continue;
      ordered.push(p);
    }
  }
  return ordered;
}

export interface CorePanelAuthResult {
  ok: boolean;
  tokenOrCookie?: string;
  latencyMs: number;
  error?: string;
  fromCache?: boolean;
  authEndpoint?: string;
  normalizedBaseUrl?: string;
}

export type CorePanelCredentialsShape = Pick<
  CorePanelRow,
  'id' | 'panel_type' | 'base_url' | 'username' | 'secret' | 'inbound_id'
>;

/**
 * Authenticates against PasarGuard, Marzban, 3x-ui, or Hiddify and optionally
 * caches Bearer tokens / session cookies in Upstash Redis (`3600s`).
 */
export async function authenticateCorePanel(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  options?: { bypassCache?: boolean }
): Promise<CorePanelAuthResult> {
  const cleanBase = safeNormalizeStoredPanelBaseUrl(panel.base_url);
  const startedAt = Date.now();

  if (
    !options?.bypassCache &&
    panel.id > 0 &&
    panel.panel_type !== 'hiddify'
  ) {
    const cached = await upstashGet(env, corePanelTokenCacheKey(panel.id));
    if (cached) {
      return {
        ok: true,
        tokenOrCookie: cached,
        latencyMs: Math.max(1, Date.now() - startedAt),
        fromCache: true,
        normalizedBaseUrl: cleanBase,
      };
    }
  }

  try {
    if (panel.panel_type === 'pasarguard' || panel.panel_type === 'marzban') {
      const remembered = await getRememberedPanelEndpointPreference(env, panel, cleanBase);
      const candidates = buildOrderedMarzbanAuthCandidates(remembered);
      const formBody = new URLSearchParams({
        username: panel.username || '',
        password: panel.secret,
      }).toString();
      const jsonBody = JSON.stringify({
        username: panel.username || '',
        password: panel.secret,
      });

      const failedAttempts: Array<{ status: number; path: string; error: string }> = [];

      for (const candidate of candidates) {
        const resp = await fetchWithTimeout(`${cleanBase}${candidate.path}`, {
          method: 'POST',
          headers: {
            'Content-Type':
              candidate.contentType === 'form'
                ? 'application/x-www-form-urlencoded'
                : 'application/json',
            Accept: 'application/json',
          },
          body: candidate.contentType === 'form' ? formBody : jsonBody,
        });
        const latencyMs = Math.max(1, Date.now() - startedAt);
        const data = await safeParseJson(resp);
        const accessToken =
          typeof data?.access_token === 'string' && data.access_token.trim()
            ? data.access_token.trim()
            : typeof data?.token === 'string' && data.token.trim()
              ? data.token.trim()
              : '';

        if (resp.ok && accessToken) {
          const nextUserBasePath: MarzbanUserBasePath =
            remembered && remembered.authPath === candidate.path
              ? remembered.userBasePath
              : candidate.userBasePath;
          await rememberPanelEndpointPreference(env, panel, cleanBase, {
            authPath: candidate.path,
            authContentType: candidate.contentType,
            userBasePath: nextUserBasePath,
          });
          if (panel.id > 0) {
            await upstashSet(
              env,
              corePanelTokenCacheKey(panel.id),
              accessToken,
              CORE_PANEL_TOKEN_TTL_SEC
            );
          }
          return {
            ok: true,
            tokenOrCookie: accessToken,
            latencyMs,
            authEndpoint: candidate.path,
            normalizedBaseUrl: cleanBase,
          };
        }

        if (!resp.ok) {
          const errMsg = extractResponseError(resp, data, {
            method: 'POST',
            path: candidate.path,
          });
          failedAttempts.push({ status: resp.status, path: candidate.path, error: errMsg });

          const shouldFallback =
            resp.status === 404 ||
            resp.status === 405 ||
            (candidate.contentType === 'form' && (resp.status === 415 || resp.status === 422));
          if (shouldFallback) {
            continue;
          }
          return {
            ok: false,
            latencyMs,
            error: errMsg,
            normalizedBaseUrl: cleanBase,
          };
        }

        // HTTP 200 without access_token (e.g. HTML SPA page caught by reverse proxy)
        failedAttempts.push({
          status: resp.status,
          path: candidate.path,
          error: `توکن دسترسی (access_token) در پاسخ POST ${candidate.path} یافت نشد.`,
        });
        if (typeof data?._raw === 'string') {
          continue;
        }
        return {
          ok: false,
          latencyMs,
          error: `توکن دسترسی (access_token) در پاسخ POST ${candidate.path} یافت نشد.`,
          normalizedBaseUrl: cleanBase,
        };
      }

      const latencyMs = Math.max(1, Date.now() - startedAt);
      const preferredError =
        failedAttempts.find((a) => a.status === 405) ||
        failedAttempts[0];
      return {
        ok: false,
        latencyMs,
        error:
          preferredError?.error ||
          'HTTP 405 on POST /api/admin/token — مطمئن شوید آدرس اصلی پنل همراه با پورت را بدون /dashboard وارد کرده‌اید',
        normalizedBaseUrl: cleanBase,
      };
    }

    if (panel.panel_type === '3xui') {
      const loginPath = '/login';
      const resp = await fetchWithTimeout(`${cleanBase}${loginPath}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          username: panel.username || '',
          password: panel.secret,
        }),
      });
      const latencyMs = Math.max(1, Date.now() - startedAt);
      const data = await safeParseJson(resp);
      if (!resp.ok || data?.success === false) {
        return {
          ok: false,
          latencyMs,
          error: extractResponseError(resp, data, { method: 'POST', path: loginPath }),
          normalizedBaseUrl: cleanBase,
        };
      }
      const cookie = extractSessionCookie(resp);
      if (!cookie) {
        return {
          ok: false,
          latencyMs,
          error: 'کوکی نشست (Set-Cookie) از پنل 3x-ui دریافت نشد.',
          normalizedBaseUrl: cleanBase,
        };
      }
      if (panel.id > 0) {
        await upstashSet(env, corePanelTokenCacheKey(panel.id), cookie, CORE_PANEL_TOKEN_TTL_SEC);
      }
      return {
        ok: true,
        tokenOrCookie: cookie,
        latencyMs,
        authEndpoint: loginPath,
        normalizedBaseUrl: cleanBase,
      };
    }

    // Hiddify uses static Hiddify-API-Key header verified via Admin User API
    const hiddifyPath = '/api/v2/admin/user/';
    const resp = await fetchWithTimeout(`${cleanBase}${hiddifyPath}`, {
      method: 'GET',
      headers: {
        'Hiddify-API-Key': panel.secret,
        Accept: 'application/json',
      },
    });
    const latencyMs = Math.max(1, Date.now() - startedAt);
    const data = await safeParseJson(resp);
    if (!resp.ok) {
      return {
        ok: false,
        latencyMs,
        error: extractResponseError(resp, data, { method: 'GET', path: hiddifyPath }),
        normalizedBaseUrl: cleanBase,
      };
    }
    return {
      ok: true,
      tokenOrCookie: panel.secret,
      latencyMs,
      authEndpoint: hiddifyPath,
      normalizedBaseUrl: cleanBase,
    };
  } catch (err) {
    const latencyMs = Math.max(1, Date.now() - startedAt);
    const message = err instanceof Error ? err.message : String(err || 'Network error');
    return {
      ok: false,
      latencyMs,
      error: `خطای اتصال به سرور پنل: ${message.slice(0, 180)}`,
      normalizedBaseUrl: cleanBase,
    };
  }
}

export async function testCorePanelConnection(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape
): Promise<CorePanelAuthResult> {
  return await authenticateCorePanel(env, panel, { bypassCache: true });
}

async function authorizedPanelFetch(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  path: string,
  init: RequestInit
): Promise<{ ok: true; resp: Response; path: string } | { ok: false; error: string }> {
  const cleanBase = safeNormalizeStoredPanelBaseUrl(panel.base_url);
  const cleanPath = path.startsWith('/') ? path : `/${path}`;

  let auth = await authenticateCorePanel(env, panel);
  if (!auth.ok || !auth.tokenOrCookie) {
    return { ok: false, error: auth.error || 'احراز هویت پنل ناموفق بود.' };
  }

  const buildHeaders = (cred: string): Record<string, string> => {
    const baseHeaders: Record<string, string> = {
      Accept: 'application/json',
      ...((init.headers as Record<string, string> | undefined) || {}),
    };
    if (panel.panel_type === 'hiddify') {
      baseHeaders['Hiddify-API-Key'] = cred;
    } else if (panel.panel_type === '3xui') {
      baseHeaders.Cookie = cred;
    } else {
      baseHeaders.Authorization = `Bearer ${cred}`;
    }
    return baseHeaders;
  };

  try {
    let resp = await fetchWithTimeout(`${cleanBase}${cleanPath}`, {
      ...init,
      headers: buildHeaders(auth.tokenOrCookie),
    });

    // If cached token/cookie expired upstream, purge Redis cache and re-auth once
    if ((resp.status === 401 || resp.status === 403) && panel.panel_type !== 'hiddify') {
      if (panel.id > 0) {
        await upstashDel(env, corePanelTokenCacheKey(panel.id));
      }
      auth = await authenticateCorePanel(env, panel, { bypassCache: true });
      if (!auth.ok || !auth.tokenOrCookie) {
        return { ok: false, error: auth.error || `HTTP ${resp.status}` };
      }
      resp = await fetchWithTimeout(`${cleanBase}${cleanPath}`, {
        ...init,
        headers: buildHeaders(auth.tokenOrCookie),
      });
    }

    return { ok: true, resp, path: cleanPath };
  } catch (err) {
    return {
      ok: false,
      error: `خطای شبکه در ارتباط با پنل: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

/**
 * Executes a PasarGuard / Marzban user endpoint request using the remembered
 * user path (`/api/user` vs `/api/users` vs `/api/v1/user`), with automatic
 * fallback on `405` (and `404` when `fallbackOn404` is true, e.g. `POST` create).
 */
async function authorizedMarzbanUserFetch(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  suffix: string,
  init: RequestInit,
  options?: { fallbackOn404?: boolean }
): Promise<{ ok: true; resp: Response; path: string } | { ok: false; error: string }> {
  const cleanBase = safeNormalizeStoredPanelBaseUrl(panel.base_url);
  // Authenticate first so remembered endpoint preference is populated on cold start
  const auth = await authenticateCorePanel(env, panel);
  if (!auth.ok || !auth.tokenOrCookie) {
    return { ok: false, error: auth.error || 'احراز هویت پنل ناموفق بود.' };
  }

  const remembered = await getRememberedPanelEndpointPreference(env, panel, cleanBase);
  const candidateBasePaths = buildOrderedMarzbanUserPaths(remembered);

  let lastCall: { ok: true; resp: Response; path: string } | null = null;
  for (let i = 0; i < candidateBasePaths.length; i += 1) {
    const basePath = candidateBasePaths[i];
    const fullPath = suffix ? `${basePath}${suffix}` : basePath;
    const call = await authorizedPanelFetch(env, panel, fullPath, init);
    if (!call.ok) return call;
    lastCall = call;

    const shouldTryNext =
      i < candidateBasePaths.length - 1 &&
      (call.resp.status === 405 || (options?.fallbackOn404 === true && call.resp.status === 404));
    if (shouldTryNext) {
      continue;
    }

    if (call.resp.ok && remembered && remembered.userBasePath !== basePath) {
      await rememberPanelEndpointPreference(env, panel, cleanBase, {
        ...remembered,
        userBasePath: basePath,
      });
    }
    return call;
  }

  return lastCall || { ok: false, error: 'احراز هویت پنل ناموفق بود.' };
}

export interface CoreUserMutationParams {
  username: string;
  dataLimitBytes: number;
  expireTimestampSec: number;
}

export interface CoreUserCreateResult {
  ok: boolean;
  username: string;
  subUrl?: string;
  error?: string;
}

export interface CoreUserUsageResult {
  ok: boolean;
  usedBytes: number;
  dataLimitBytes: number;
  expireTimestampSec?: number;
  status?: string;
  error?: string;
}

function parseThreeXuiInboundClients(data: Record<string, unknown> | null): Array<Record<string, unknown>> {
  const obj = data?.obj && typeof data.obj === 'object' ? (data.obj as Record<string, unknown>) : null;
  if (!obj || typeof obj.settings !== 'string') return [];
  try {
    const parsedSettings = JSON.parse(obj.settings) as { clients?: unknown };
    return Array.isArray(parsedSettings.clients)
      ? (parsedSettings.clients.filter((c) => c && typeof c === 'object') as Array<Record<string, unknown>>)
      : [];
  } catch {
    return [];
  }
}

async function findThreeXuiClientByUsername(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  username: string
): Promise<Record<string, unknown> | null> {
  const inboundId = Math.max(1, Number(panel.inbound_id || 1));
  const call = await authorizedPanelFetch(env, panel, `/panel/api/inbounds/get/${inboundId}`, {
    method: 'GET',
  });
  if (!call.ok || !call.resp.ok) return null;
  const data = await safeParseJson(call.resp);
  const clients = parseThreeXuiInboundClients(data);
  const target = username.trim().toLowerCase();
  return (
    clients.find(
      (c) =>
        String(c.email || '').trim().toLowerCase() === target ||
        String(c.subId || '').trim().toLowerCase() === target ||
        String(c.id || '').trim().toLowerCase() === target
    ) || null
  );
}

/**
 * Creates a user on the target upstream panel (PasarGuard, Marzban, 3x-ui, or Hiddify)
 * and normalizes their subscription URL.
 */
export async function createCoreUser(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  params: CoreUserMutationParams
): Promise<CoreUserCreateResult> {
  const cleanBase = safeNormalizeStoredPanelBaseUrl(panel.base_url);
  const safeUsername = params.username.trim();
  const limitBytes = Math.max(0, Math.floor(params.dataLimitBytes));
  const expireSec = Math.max(0, Math.floor(params.expireTimestampSec));

  if (panel.panel_type === 'pasarguard' || panel.panel_type === 'marzban') {
    const bodyPayload: Record<string, unknown> = {
      username: safeUsername,
      data_limit: limitBytes,
      expire: expireSec,
      status: 'active',
    };
    if (panel.panel_type === 'marzban') {
      bodyPayload.proxies = { vless: {} };
    }

    const call = await authorizedMarzbanUserFetch(
      env,
      panel,
      '',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(bodyPayload),
      },
      { fallbackOn404: true }
    );
    if (!call.ok) {
      return { ok: false, username: safeUsername, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (call.resp.status === 409) {
      return await renewCoreUser(env, panel, params);
    }
    if (!call.resp.ok) {
      return {
        ok: false,
        username: safeUsername,
        error: extractResponseError(call.resp, data, { method: 'POST', path: call.path }),
      };
    }
    const subUrl = normalizeCoreSubUrl(
      cleanBase,
      data?.subscription_url ?? data?.sub_url,
      `/sub/${encodeURIComponent(safeUsername)}`
    );
    return {
      ok: true,
      username: typeof data?.username === 'string' && data.username ? data.username : safeUsername,
      subUrl,
    };
  }

  if (panel.panel_type === '3xui') {
    const inboundId = Math.max(1, Number(panel.inbound_id || 1));
    const clientUuid = crypto.randomUUID();
    const expiryTimeMs = expireSec > 0 ? expireSec * 1000 : 0;

    const call = await authorizedPanelFetch(env, panel, '/panel/api/inbounds/addClient', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id: inboundId,
        settings: JSON.stringify({
          clients: [
            {
              id: clientUuid,
              email: safeUsername,
              totalGB: limitBytes,
              expiryTime: expiryTimeMs,
              enable: true,
              subId: safeUsername,
            },
          ],
        }),
      }),
    });
    if (!call.ok) {
      return { ok: false, username: safeUsername, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (!call.resp.ok || data?.success === false) {
      const errText = extractResponseError(call.resp, data, { method: 'POST', path: call.path });
      if (/duplicate|already exist/i.test(errText)) {
        return await renewCoreUser(env, panel, params);
      }
      return { ok: false, username: safeUsername, error: errText };
    }
    const obj = data?.obj && typeof data.obj === 'object' ? (data.obj as Record<string, unknown>) : null;
    const subUrl = normalizeCoreSubUrl(
      cleanBase,
      obj?.subUrl ?? data?.subUrl,
      `/sub/${encodeURIComponent(safeUsername)}`
    );
    return {
      ok: true,
      username: safeUsername,
      subUrl,
    };
  }

  // Hiddify Admin v2
  const usageLimitGb = limitBytes > 0 ? Number((limitBytes / GIB_BYTES).toFixed(2)) : 0;
  const nowSec = Math.floor(Date.now() / 1000);
  const packageDays = expireSec > nowSec ? Math.max(1, Math.ceil((expireSec - nowSec) / 86400)) : 30;

  const call = await authorizedPanelFetch(env, panel, '/api/v2/admin/user/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: safeUsername,
      usage_limit_GB: usageLimitGb,
      package_days: packageDays,
      mode: 'no_reset',
      enable: true,
    }),
  });
  if (!call.ok) {
    return { ok: false, username: safeUsername, error: call.error };
  }
  const data = await safeParseJson(call.resp);
  if (!call.resp.ok) {
    return {
      ok: false,
      username: safeUsername,
      error: extractResponseError(call.resp, data, { method: 'POST', path: call.path }),
    };
  }
  const effectiveIdentifier =
    typeof data?.uuid === 'string' && data.uuid.trim() ? data.uuid.trim() : safeUsername;
  const subUrl = normalizeCoreSubUrl(
    cleanBase,
    data?.sub_url ?? data?.subscription_url ?? data?.link,
    `/${encodeURIComponent(effectiveIdentifier)}/sub/`
  );
  return {
    ok: true,
    username: effectiveIdentifier,
    subUrl,
  };
}

/**
 * Updates / renews an existing user's quota and expiry on the upstream panel.
 */
export async function renewCoreUser(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  params: CoreUserMutationParams
): Promise<CoreUserCreateResult> {
  const cleanBase = safeNormalizeStoredPanelBaseUrl(panel.base_url);
  const safeUsername = params.username.trim();
  const limitBytes = Math.max(0, Math.floor(params.dataLimitBytes));
  const expireSec = Math.max(0, Math.floor(params.expireTimestampSec));

  if (panel.panel_type === 'pasarguard' || panel.panel_type === 'marzban') {
    const call = await authorizedMarzbanUserFetch(
      env,
      panel,
      `/${encodeURIComponent(safeUsername)}`,
      {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          data_limit: limitBytes,
          expire: expireSec,
          status: 'active',
        }),
      }
    );
    if (!call.ok) {
      return { ok: false, username: safeUsername, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (call.resp.status === 404) {
      return await createCoreUser(env, panel, params);
    }
    if (!call.resp.ok) {
      return {
        ok: false,
        username: safeUsername,
        error: extractResponseError(call.resp, data, { method: 'PUT', path: call.path }),
      };
    }
    const subUrl = normalizeCoreSubUrl(
      cleanBase,
      data?.subscription_url ?? data?.sub_url,
      `/sub/${encodeURIComponent(safeUsername)}`
    );
    return { ok: true, username: safeUsername, subUrl };
  }

  if (panel.panel_type === '3xui') {
    const inboundId = Math.max(1, Number(panel.inbound_id || 1));
    const existingClient = await findThreeXuiClientByUsername(env, panel, safeUsername);
    if (!existingClient || typeof existingClient.id !== 'string') {
      return await createCoreUser(env, panel, params);
    }

    const updatedClient = {
      ...existingClient,
      email: String(existingClient.email || safeUsername),
      subId: String(existingClient.subId || safeUsername),
      totalGB: limitBytes,
      expiryTime: expireSec > 0 ? expireSec * 1000 : 0,
      enable: true,
    };

    const call = await authorizedPanelFetch(
      env,
      panel,
      `/panel/api/inbounds/updateClient/${encodeURIComponent(existingClient.id)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          id: inboundId,
          settings: JSON.stringify({ clients: [updatedClient] }),
        }),
      }
    );
    if (!call.ok) {
      return { ok: false, username: safeUsername, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (!call.resp.ok || data?.success === false) {
      return {
        ok: false,
        username: safeUsername,
        error: extractResponseError(call.resp, data, { method: 'POST', path: call.path }),
      };
    }
    return {
      ok: true,
      username: safeUsername,
      subUrl: normalizeCoreSubUrl(
        cleanBase,
        undefined,
        `/sub/${encodeURIComponent(String(updatedClient.subId || safeUsername))}`
      ),
    };
  }

  // Hiddify Admin v2
  const usageLimitGb = limitBytes > 0 ? Number((limitBytes / GIB_BYTES).toFixed(2)) : 0;
  const nowSec = Math.floor(Date.now() / 1000);
  const packageDays = expireSec > nowSec ? Math.max(1, Math.ceil((expireSec - nowSec) / 86400)) : 30;

  const call = await authorizedPanelFetch(
    env,
    panel,
    `/api/v2/admin/user/${encodeURIComponent(safeUsername)}/`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        usage_limit_GB: usageLimitGb,
        package_days: packageDays,
        enable: true,
      }),
    }
  );
  if (!call.ok) {
    return { ok: false, username: safeUsername, error: call.error };
  }
  const data = await safeParseJson(call.resp);
  if (call.resp.status === 404) {
    return await createCoreUser(env, panel, params);
  }
  if (!call.resp.ok) {
    return {
      ok: false,
      username: safeUsername,
      error: extractResponseError(call.resp, data, { method: 'PATCH', path: call.path }),
    };
  }
  const effectiveIdentifier =
    typeof data?.uuid === 'string' && data.uuid.trim() ? data.uuid.trim() : safeUsername;
  const subUrl = normalizeCoreSubUrl(
    cleanBase,
    data?.sub_url ?? data?.subscription_url ?? data?.link,
    `/${encodeURIComponent(effectiveIdentifier)}/sub/`
  );
  return { ok: true, username: effectiveIdentifier, subUrl };
}

/**
 * Queries current traffic usage & limit for a provisioned user on the upstream panel.
 */
export async function getCoreUserUsage(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  username: string
): Promise<CoreUserUsageResult> {
  const safeUsername = username.trim();

  if (panel.panel_type === 'pasarguard' || panel.panel_type === 'marzban') {
    const call = await authorizedMarzbanUserFetch(
      env,
      panel,
      `/${encodeURIComponent(safeUsername)}`,
      { method: 'GET' }
    );
    if (!call.ok) {
      return { ok: false, usedBytes: 0, dataLimitBytes: 0, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (!call.resp.ok) {
      return {
        ok: false,
        usedBytes: 0,
        dataLimitBytes: 0,
        error: extractResponseError(call.resp, data, { method: 'GET', path: call.path }),
      };
    }
    return {
      ok: true,
      usedBytes: Math.max(0, Number(data?.used_traffic || 0)),
      dataLimitBytes: Math.max(0, Number(data?.data_limit || 0)),
      expireTimestampSec: typeof data?.expire === 'number' ? data.expire : undefined,
      status: typeof data?.status === 'string' ? data.status : undefined,
    };
  }

  if (panel.panel_type === '3xui') {
    const call = await authorizedPanelFetch(
      env,
      panel,
      `/panel/api/inbounds/getClientTraffics/${encodeURIComponent(safeUsername)}`,
      { method: 'GET' }
    );
    if (!call.ok) {
      return { ok: false, usedBytes: 0, dataLimitBytes: 0, error: call.error };
    }
    const data = await safeParseJson(call.resp);
    if (!call.resp.ok || data?.success === false) {
      return {
        ok: false,
        usedBytes: 0,
        dataLimitBytes: 0,
        error: extractResponseError(call.resp, data, { method: 'GET', path: call.path }),
      };
    }
    const obj = data?.obj && typeof data.obj === 'object' ? (data.obj as Record<string, unknown>) : {};
    const up = Math.max(0, Number(obj.up || 0));
    const down = Math.max(0, Number(obj.down || 0));
    const total = Math.max(0, Number(obj.total || 0));
    const expiryTimeMs = Number(obj.expiryTime || 0);
    return {
      ok: true,
      usedBytes: up + down,
      dataLimitBytes: total,
      expireTimestampSec: expiryTimeMs > 0 ? Math.floor(expiryTimeMs / 1000) : undefined,
      status: obj.enable === false ? 'disabled' : 'active',
    };
  }

  // Hiddify Admin v2
  const call = await authorizedPanelFetch(
    env,
    panel,
    `/api/v2/admin/user/${encodeURIComponent(safeUsername)}/`,
    { method: 'GET' }
  );
  if (!call.ok) {
    return { ok: false, usedBytes: 0, dataLimitBytes: 0, error: call.error };
  }
  const data = await safeParseJson(call.resp);
  if (!call.resp.ok) {
    return {
      ok: false,
      usedBytes: 0,
      dataLimitBytes: 0,
      error: extractResponseError(call.resp, data, { method: 'GET', path: call.path }),
    };
  }
  const usedBytes = Math.max(0, Math.round(Number(data?.current_usage_GB || 0) * GIB_BYTES));
  const dataLimitBytes = Math.max(0, Math.round(Number(data?.usage_limit_GB || 0) * GIB_BYTES));
  return {
    ok: true,
    usedBytes,
    dataLimitBytes,
    status: data?.enable === false ? 'disabled' : 'active',
  };
}

/**
 * Revokes / deletes a user account from the upstream panel.
 */
export async function revokeCoreUser(
  env: Pick<Env, 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panel: CorePanelCredentialsShape,
  username: string
): Promise<{ ok: boolean; error?: string }> {
  const safeUsername = username.trim();

  if (panel.panel_type === 'pasarguard' || panel.panel_type === 'marzban') {
    const call = await authorizedMarzbanUserFetch(
      env,
      panel,
      `/${encodeURIComponent(safeUsername)}`,
      { method: 'DELETE' }
    );
    if (!call.ok) return { ok: false, error: call.error };
    if (call.resp.status === 404 || call.resp.ok) return { ok: true };
    const data = await safeParseJson(call.resp);
    return {
      ok: false,
      error: extractResponseError(call.resp, data, { method: 'DELETE', path: call.path }),
    };
  }

  if (panel.panel_type === '3xui') {
    const inboundId = Math.max(1, Number(panel.inbound_id || 1));
    const client = await findThreeXuiClientByUsername(env, panel, safeUsername);
    if (!client || typeof client.id !== 'string') {
      return { ok: true };
    }
    const call = await authorizedPanelFetch(
      env,
      panel,
      `/panel/api/inbounds/${inboundId}/delClient/${encodeURIComponent(client.id)}`,
      { method: 'POST' }
    );
    if (!call.ok) return { ok: false, error: call.error };
    const data = await safeParseJson(call.resp);
    if (!call.resp.ok || data?.success === false) {
      return {
        ok: false,
        error: extractResponseError(call.resp, data, { method: 'POST', path: call.path }),
      };
    }
    return { ok: true };
  }

  const call = await authorizedPanelFetch(
    env,
    panel,
    `/api/v2/admin/user/${encodeURIComponent(safeUsername)}/`,
    { method: 'DELETE' }
  );
  if (!call.ok) return { ok: false, error: call.error };
  if (call.resp.status === 404 || call.resp.ok) return { ok: true };
  const data = await safeParseJson(call.resp);
  return {
    ok: false,
    error: extractResponseError(call.resp, data, { method: 'DELETE', path: call.path }),
  };
}

export async function listCorePanels(db: D1Database): Promise<CorePanelRow[]> {
  await ensureCorePanelsSchema(db);
  const res = await db
    .prepare('SELECT * FROM core_panels ORDER BY priority ASC, id ASC')
    .all<CorePanelRow>();
  return res.results || [];
}

export async function getCorePanelById(
  db: D1Database,
  panelId: number
): Promise<CorePanelRow | null> {
  await ensureCorePanelsSchema(db);
  if (!Number.isSafeInteger(panelId) || panelId <= 0) return null;
  return await db
    .prepare('SELECT * FROM core_panels WHERE id = ? LIMIT 1')
    .bind(panelId)
    .first<CorePanelRow>();
}

export async function createCorePanelRecord(
  db: D1Database,
  input: {
    name: string;
    panelType: CorePanelType;
    baseUrl: string;
    username: string | null;
    secret: string;
    inboundId?: number;
    priority?: number;
    lastHealthMs?: number | null;
  }
): Promise<CorePanelRow> {
  await ensureCorePanelsSchema(db);
  const normalizedBaseUrl = safeNormalizeStoredPanelBaseUrl(input.baseUrl);
  const res = await db
    .prepare(
      `INSERT INTO core_panels (
         name, panel_type, base_url, username, secret, inbound_id,
         is_active, priority, last_health_ms, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
    )
    .bind(
      input.name.trim(),
      input.panelType,
      normalizedBaseUrl,
      input.username,
      input.secret,
      Math.max(1, Math.floor(input.inboundId ?? 1)),
      Math.max(1, Math.floor(input.priority ?? 10)),
      input.lastHealthMs ?? null,
      Math.floor(Date.now() / 1000)
    )
    .run();

  const insertedId = Number(res.meta?.last_row_id || 0);
  if (insertedId > 0) {
    const row = await getCorePanelById(db, insertedId);
    if (row) return row;
  }
  const latest = await db
    .prepare('SELECT * FROM core_panels ORDER BY id DESC LIMIT 1')
    .first<CorePanelRow>();
  if (!latest) {
    throw new Error('Failed to insert core_panels record');
  }
  return latest;
}

export async function updateCorePanelHealth(
  db: D1Database,
  panelId: number,
  lastHealthMs: number
): Promise<void> {
  await ensureCorePanelsSchema(db);
  await db
    .prepare('UPDATE core_panels SET last_health_ms = ? WHERE id = ?')
    .bind(Math.max(1, Math.round(lastHealthMs)), panelId)
    .run();
}

export async function toggleCorePanelActive(
  db: D1Database,
  panelId: number
): Promise<CorePanelRow | null> {
  const existing = await getCorePanelById(db, panelId);
  if (!existing) return null;
  const nextActive = existing.is_active === 1 ? 0 : 1;
  await db
    .prepare('UPDATE core_panels SET is_active = ? WHERE id = ?')
    .bind(nextActive, panelId)
    .run();
  return { ...existing, is_active: nextActive };
}

export async function deleteCorePanelRecord(
  env: Pick<Env, 'DB' | 'UPSTASH_REDIS_REST_URL' | 'UPSTASH_REDIS_REST_TOKEN'>,
  panelId: number
): Promise<boolean> {
  await ensureCorePanelsSchema(env.DB);
  const existing = await getCorePanelById(env.DB, panelId);
  const res = await env.DB
    .prepare('DELETE FROM core_panels WHERE id = ?')
    .bind(panelId)
    .run();
  const deleted = Number(res.meta?.changes ?? 0) > 0;
  if (deleted) {
    await env.DB.batch([
      env.DB
        .prepare(
          'UPDATE users SET panel_id = NULL, core_username = NULL, core_sub_url = NULL WHERE panel_id = ?'
        )
        .bind(panelId),
      env.DB
        .prepare(
          'UPDATE subscriptions SET panel_id = NULL, core_username = NULL, core_sub_url = NULL WHERE panel_id = ?'
        )
        .bind(panelId),
    ]);
    await upstashDel(env, corePanelTokenCacheKey(panelId), corePanelMetaCacheKey(panelId));
    if (existing) {
      rememberedPanelEndpointMap.delete(
        panelPreferenceKey(existing.panel_type, safeNormalizeStoredPanelBaseUrl(existing.base_url))
      );
    }
  }
  return deleted;
}

export interface CorePanelLoadCandidate extends CorePanelRow {
  assigned_users_count: number;
}

/**
 * Selects active core panels ordered by fewest assigned users, then priority ASC.
 */
export async function listActiveCorePanelsByLeastLoad(
  db: D1Database
): Promise<CorePanelLoadCandidate[]> {
  await ensureCorePanelsSchema(db);
  const res = await db
    .prepare(
      `SELECT cp.*, COUNT(u.id) AS assigned_users_count
       FROM core_panels cp
       LEFT JOIN users u ON u.panel_id = cp.id
       WHERE cp.is_active = 1
       GROUP BY cp.id
       ORDER BY assigned_users_count ASC, cp.priority ASC, cp.id ASC`
    )
    .all<CorePanelLoadCandidate>();
  return res.results || [];
}

export function buildCoreAccountUsername(userId: number, connectCode?: string | null): string {
  const safeCode = (connectCode || '').replace(/[^a-zA-Z0-9]/g, '');
  if (safeCode.length >= 6) {
    return `sentra_${userId}_${safeCode}`;
  }
  return `sentra_u${userId}`;
}

export interface CoreProvisionResult {
  provisioned: boolean;
  panelId?: number;
  panelName?: string;
  panelType?: CorePanelType;
  coreUsername?: string;
  coreSubUrl?: string;
  reason?: string;
}

/**
 * Load-balanced user provisioning across active upstream panels.
 * Picks the active panel with the fewest assigned users (`ORDER BY assigned_users_count ASC, priority ASC`),
 * creates or renews the user on that panel, and saves `panel_id`, `core_username`, and `core_sub_url` in D1.
 */
export async function provisionCoreUserForAccount(
  env: Env,
  params: {
    userId: number;
    subscriptionId?: number | null;
    connectCode?: string | null;
    dataLimitBytes: number;
    expiresAtIso: string;
  }
): Promise<CoreProvisionResult> {
  await ensureCorePanelsSchema(env.DB);

  const expireMs = Date.parse(params.expiresAtIso);
  const expireTimestampSec = Number.isFinite(expireMs)
    ? Math.max(Math.floor(Date.now() / 1000) + 60, Math.floor(expireMs / 1000))
    : Math.floor(Date.now() / 1000) + 30 * 86400;

  // Check if user already has a bound panel account
  const existingBinding = await env.DB
    .prepare('SELECT panel_id, core_username, core_sub_url FROM users WHERE id = ? LIMIT 1')
    .bind(params.userId)
    .first<{
      panel_id: number | null;
      core_username: string | null;
      core_sub_url: string | null;
    }>();

  if (existingBinding?.panel_id && existingBinding.core_username) {
    const boundPanel = await getCorePanelById(env.DB, existingBinding.panel_id);
    if (boundPanel && boundPanel.is_active === 1) {
      const renewed = await renewCoreUser(env, boundPanel, {
        username: existingBinding.core_username,
        dataLimitBytes: params.dataLimitBytes,
        expireTimestampSec,
      });
      if (renewed.ok) {
        const effectiveSubUrl = renewed.subUrl || existingBinding.core_sub_url || '';
        const statements: D1PreparedStatement[] = [
          env.DB
            .prepare(
              'UPDATE users SET panel_id = ?, core_username = ?, core_sub_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
            )
            .bind(boundPanel.id, renewed.username, effectiveSubUrl || null, params.userId),
        ];
        if (params.subscriptionId) {
          statements.push(
            env.DB
              .prepare(
                'UPDATE subscriptions SET panel_id = ?, core_username = ?, core_sub_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
              )
              .bind(boundPanel.id, renewed.username, effectiveSubUrl || null, params.subscriptionId)
          );
        }
        await env.DB.batch(statements);
        return {
          provisioned: true,
          panelId: boundPanel.id,
          panelName: boundPanel.name,
          panelType: boundPanel.panel_type,
          coreUsername: renewed.username,
          coreSubUrl: effectiveSubUrl,
        };
      }
    }
  }

  const candidates = await listActiveCorePanelsByLeastLoad(env.DB);
  if (candidates.length === 0) {
    return { provisioned: false, reason: 'NO_ACTIVE_PANELS' };
  }

  const targetUsername = buildCoreAccountUsername(params.userId, params.connectCode);
  let lastError = 'UPSTREAM_PANEL_ERROR';

  for (const panel of candidates) {
    const created = await createCoreUser(env, panel, {
      username: targetUsername,
      dataLimitBytes: params.dataLimitBytes,
      expireTimestampSec,
    });
    if (created.ok && created.subUrl) {
      const statements: D1PreparedStatement[] = [
        env.DB
          .prepare(
            'UPDATE users SET panel_id = ?, core_username = ?, core_sub_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
          )
          .bind(panel.id, created.username, created.subUrl, params.userId),
      ];
      if (params.subscriptionId) {
        statements.push(
          env.DB
            .prepare(
              'UPDATE subscriptions SET panel_id = ?, core_username = ?, core_sub_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
            )
            .bind(panel.id, created.username, created.subUrl, params.subscriptionId)
        );
      }
      await env.DB.batch(statements);
      return {
        provisioned: true,
        panelId: panel.id,
        panelName: panel.name,
        panelType: panel.panel_type,
        coreUsername: created.username,
        coreSubUrl: created.subUrl,
      };
    }
    if (created.error) {
      lastError = created.error;
    }
  }

  return { provisioned: false, reason: lastError };
}
