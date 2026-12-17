import { routeRequest } from './routes.ts';
import {
  dispatchErrorAlert,
  pruneStaleRecords,
  runAutomatedDonorRewards,
  runAutomatedSubscriptionWarnings,
  sendDatabaseBackup,
  sendErrorAlert,
} from './telegramTopics.ts';
import type { Env } from './types.ts';

const LOCALHOST_DEV_ORIGIN_RE =
  /^http:\/\/(?:localhost|127\.0\.0\.1)(?::\d{1,5})?$/i;

const DEFAULT_PRODUCTION_ORIGINS = [
  'https://sentra.pages.dev',
  'https://sentravpn.pages.dev',
  'https://pol.cyberservice.sbs',
  'https://illidan904.github.io',
  'tauri://localhost',
  'http://tauri.localhost',
  'https://tauri.localhost',
] as const;

function parseConfiguredOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  const results: string[] = [];
  for (const part of raw.split(',')) {
    const trimmed = part.trim();
    if (!trimmed || trimmed === '*') continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:' || parsed.protocol === 'tauri:') {
        results.push(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries
    }
  }
  return results;
}

export function resolveAllowedOrigin(request: Request, env: Env): string | null {
  const origin = request.headers.get('Origin');
  if (!origin) return null;

  // Allow local development/preview origins (http://localhost:* / http://127.0.0.1:*)
  if (LOCALHOST_DEV_ORIGIN_RE.test(origin)) {
    return origin;
  }

  const configured = [
    ...parseConfiguredOrigins(env.CORS_ORIGIN),
    ...parseConfiguredOrigins(env.ALLOWED_ORIGINS),
    ...parseConfiguredOrigins(env.MINIAPP_URL),
  ];

  // Explicit allowlist: exact production Pages/custom domains, Tauri origins, and configured origins
  const allowedOrigins = new Set([
    ...DEFAULT_PRODUCTION_ORIGINS,
    ...configured,
  ]);

  return allowedOrigins.has(origin) ? origin : null;
}

const ALLOWED_CORS_HEADERS = [
  'Content-Type',
  'Authorization',
  'Cache-Control',
  'Pragma',
  'X-Telegram-Init-Data',
  'X-Subscription-Token',
  'X-Sentra-Client',
  'X-Client-Version',
  'X-App-Version',
  'X-Supported-Protocols',
  'X-Connect-Code',
  'X-Subscription-Code',
  'X-Device-Id',
  'X-Sentra-Device-ID',
  'X-Sub-Token',
  'X-Device-Name',
  'X-Device-Session-Token',
  'X-Quality-Secret',
  'X-Admin-Secret',
  'X-Harvester-Secret',
  'X-QA-Bypass-Secret',
  'X-Sentra-Isp',
  'If-None-Match',
].join(', ');

const EXPOSED_CORS_HEADERS = [
  'ETag',
  'Subscription-Userinfo',
  'Profile-Title',
  'Profile-Update-Interval',
  'Content-Disposition',
  'X-Sentra-Cache',
  'X-Sentra-Config-Hash',
  'X-Sentra-Release-Version',
].join(', ');

function applySecurityAndCorsHeaders(
  response: Response,
  allowedOrigin: string | null
): Response {
  const headers = new Headers(response.headers);
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (allowedOrigin) {
    headers.set('Access-Control-Allow-Origin', allowedOrigin);
    const existingVary = headers.get('Vary');
    if (!existingVary) {
      headers.set('Vary', 'Origin');
    } else if (
      !existingVary
        .split(',')
        .some((token) => token.trim().toLowerCase() === 'origin')
    ) {
      headers.set('Vary', `${existingVary}, Origin`);
    }
    headers.set('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
    headers.set('Access-Control-Allow-Headers', ALLOWED_CORS_HEADERS);
    headers.set('Access-Control-Expose-Headers', EXPOSED_CORS_HEADERS);
    headers.set('Access-Control-Max-Age', '86400');
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const allowedOrigin = resolveAllowedOrigin(request, env);

    if (request.method.toUpperCase() === 'OPTIONS') {
      return applySecurityAndCorsHeaders(new Response(null, { status: 204 }), allowedOrigin);
    }

    try {
      const response = await routeRequest(request, env, ctx);
      return applySecurityAndCorsHeaders(response, allowedOrigin);
    } catch (err) {
      console.error('[Sentra Worker Unhandled Error]', err);
      const pathname = (() => {
        try {
          return new URL(request.url).pathname;
        } catch {
          return 'unknown';
        }
      })();
      await dispatchErrorAlert(env, ctx, `index.ts (${request.method} ${pathname})`, err);
      const errResp = new Response(
        JSON.stringify({
          success: false,
          error: 'خطای داخلی سرور رخ داد.',
          message: 'Internal Worker Error',
        }),
        {
          status: 500,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        }
      );
      return applySecurityAndCorsHeaders(errResp, allowedOrigin);
    }
  },

  async scheduled(
    _controller: ScheduledController,
    env: Env,
    ctx: ExecutionContext
  ): Promise<void> {
    const runScheduledMaintenance = async (): Promise<void> => {
      try {
        try {
          await pruneStaleRecords(env.DB);
        } catch (pruneErr) {
          console.error('[Sentra Scheduled Prune Error]', pruneErr);
          await sendErrorAlert(env, 'index.ts (scheduled prune)', pruneErr);
        }

        try {
          await runAutomatedSubscriptionWarnings(env);
        } catch (warnErr) {
          console.error('[Sentra Scheduled Warnings Error]', warnErr);
          await sendErrorAlert(env, 'index.ts (scheduled warnings)', warnErr);
        }

        try {
          await runAutomatedDonorRewards(env);
        } catch (rewardErr) {
          console.error('[Sentra Scheduled Donor Rewards Error]', rewardErr);
          await sendErrorAlert(env, 'index.ts (scheduled donor rewards)', rewardErr);
        }

        const res = await sendDatabaseBackup(env);
        if (!res.ok) {
          console.error('[Sentra Scheduled Backup Failed]', res.error);
        }
      } catch (err) {
        console.error('[Sentra Scheduled Handler Crash]', err);
        await sendErrorAlert(env, 'index.ts (scheduled cron)', err);
      }
    };

    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(runScheduledMaintenance());
    } else {
      await runScheduledMaintenance();
    }
  },
} satisfies ExportedHandler<Env>;

