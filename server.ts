import path from 'node:path';
import express from 'express';
import type { Request, Response } from 'express';
import { SentraStore, StoreError } from './server/store.ts';
import {
  IRAN_ISP_PROFILES,
  getIranIspById,
  resolveIranIspOrAdaptive,
  resolveCanonicalGamingDnsId,
} from './shared/iranIsps.js';

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

function resolveSafeUpstreamBaseUrl(raw: string | undefined): string {
  const trimmed = (raw || '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return '';
    if (parsed.username || parsed.password) return '';
    const host = parsed.hostname.toLowerCase();
    if (
      !host ||
      !host.includes('.') ||
      host === 'localhost' ||
      host === '0.0.0.0' ||
      host === '127.0.0.1' ||
      host === '169.254.169.254' ||
      host.startsWith('10.') ||
      host.startsWith('192.168.') ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      return '';
    }
    return parsed.origin;
  } catch {
    return '';
  }
}

const UPSTREAM_BASE_URL = resolveSafeUpstreamBaseUrl(process.env.SENTRA_API_BASE_URL);

interface RateWindow {
  failures: number;
  windowStartMs: number;
  blockedUntilMs: number;
}

class AuthRateLimiter {
  private windows = new Map<string, RateWindow>();
  private readonly maxFailures = 20;
  private readonly windowMs = 10 * 60 * 1000;
  private readonly blockMs = 5 * 60 * 1000;

  check(ip: string): void {
    const now = Date.now();
    const record = this.windows.get(ip);
    if (!record) return;
    if (record.blockedUntilMs > now) {
      const waitSecs = Math.max(1, Math.ceil((record.blockedUntilMs - now) / 1000));
      throw new StoreError(
        429,
        `تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً ${waitSecs} ثانیه دیگر دوباره تلاش کنید.`
      );
    }
    if (now - record.windowStartMs > this.windowMs) {
      this.windows.delete(ip);
    }
  }

  recordFailure(ip: string): void {
    const now = Date.now();
    const existing = this.windows.get(ip);
    if (!existing || now - existing.windowStartMs > this.windowMs) {
      this.windows.set(ip, { failures: 1, windowStartMs: now, blockedUntilMs: 0 });
      return;
    }
    existing.failures += 1;
    if (existing.failures >= this.maxFailures) {
      existing.blockedUntilMs = now + this.blockMs;
    }
  }

  recordSuccess(ip: string): void {
    this.windows.delete(ip);
  }
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function extractRequestToken(req: Request): string | undefined {
  const headerToken = req.header('X-Subscription-Token');
  if (headerToken && headerToken.trim()) return headerToken.trim();
  const authHeader = req.header('Authorization');
  if (authHeader && authHeader.trim()) return authHeader.trim();
  const queryToken = req.query.token;
  if (typeof queryToken === 'string' && queryToken.trim()) return queryToken.trim();
  const body = req.body as Record<string, unknown> | undefined;
  if (body && typeof body.token === 'string' && body.token.trim()) return body.token.trim();
  return undefined;
}

async function forwardToUpstream(
  req: Request,
  res: Response,
  upstreamBaseUrl: string
): Promise<boolean> {
  if (!upstreamBaseUrl) return false;

  const targetUrl = `${upstreamBaseUrl}${req.originalUrl}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);

  try {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    const subToken = req.header('X-Subscription-Token');
    if (subToken) headers['X-Subscription-Token'] = subToken;
    const authHeader = req.header('Authorization');
    if (authHeader) headers['Authorization'] = authHeader;
    const deviceId = req.header('X-Device-Id');
    if (deviceId) headers['X-Device-Id'] = deviceId;

    const method = req.method.toUpperCase();
    const hasBody = method !== 'GET' && method !== 'HEAD';
    const upstreamResp = await fetch(targetUrl, {
      method,
      headers,
      body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (upstreamResp.status >= 500) {
      return false;
    }

    const bodyText = await upstreamResp.text();
    res
      .status(upstreamResp.status)
      .type(upstreamResp.headers.get('content-type') || 'application/json')
      .send(bodyText);
    return true;
  } catch {
    clearTimeout(timer);
    return false;
  }
}

function handleError(res: Response, err: unknown): void {
  if (err instanceof StoreError) {
    res.status(err.status).json({
      success: false,
      error: err.message,
      message: err.message,
      ...(err.code ? { code: err.code } : {}),
    });
    return;
  }
  console.error('[Sentra Server Error]', err);
  res.status(500).json({
    success: false,
    error: 'خطای داخلی سرور رخ داد. لطفاً دوباره تلاش کنید.',
    message: 'خطای داخلی سرور رخ داد. لطفاً دوباره تلاش کنید.',
  });
}

export interface CreateApiAppOptions {
  upstreamBaseUrl?: string | null;
}

export function createApiApp(
  store: SentraStore,
  options?: CreateApiAppOptions
): express.Express {
  const app = express();
  const rateLimiter = new AuthRateLimiter();
  const upstreamBaseUrl =
    options?.upstreamBaseUrl === undefined
      ? UPSTREAM_BASE_URL
      : options.upstreamBaseUrl
        ? resolveSafeUpstreamBaseUrl(options.upstreamBaseUrl)
        : '';
  const tryProxyToUpstream = (req: Request, res: Response): Promise<boolean> =>
    forwardToUpstream(req, res, upstreamBaseUrl);

  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });
  app.use(express.json({ limit: '512kb' }));

  app.get('/health', (_req, res) => {
    res.json({ status: 'ok', service: 'sentra-web-backend' });
  });

  app.get('/api/v1/health', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json({ status: 'ok' });
  });

  const handleNetworkIsp = async (req: Request, res: Response) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      const rawIspId =
        typeof req.query.isp_id === 'string'
          ? req.query.isp_id
          : typeof req.query.isp === 'string'
            ? req.query.isp
            : '';
      const rawAsn =
        typeof req.query.asn === 'string' ? Number.parseInt(req.query.asn, 10) : null;
      const rawOrg = typeof req.query.org === 'string' ? req.query.org : null;
      const gameId =
        typeof req.query.game_id === 'string' && req.query.game_id.trim()
          ? req.query.game_id.trim().toLowerCase()
          : 'all';

      const overrideProfile = rawIspId ? getIranIspById(rawIspId) : null;
      const resolved = overrideProfile
        ? {
            profile: overrideProfile,
            matchedBy: 'override' as const,
            asn: overrideProfile.asns[0] ?? (Number.isFinite(rawAsn) ? rawAsn : null),
            isAdaptiveFallback: Boolean(overrideProfile.isAdaptiveFallback),
          }
        : resolveIranIspOrAdaptive({
            asn: Number.isFinite(rawAsn) ? rawAsn : null,
            asOrganization: rawOrg,
          });

      const profile = resolved.profile;
      const defaultDnsIds = profile.recommendedDns || ['radar-game', 'electro', 'shecan', 'cloudflare'];
      const recommendations = defaultDnsIds.map((presetId) => ({
        dns_id: resolveCanonicalGamingDnsId(presetId),
        avg_ping_ms: null,
        success_count: 0,
        source: 'curated_preset' as const,
      }));

      res.status(200).json({
        success: true,
        id: profile.id,
        nameEn: profile.nameEn,
        nameFa: profile.nameFa,
        type: profile.type,
        network_type: profile.networkType,
        mtu: profile.mtu,
        is_adaptive_fallback: resolved.isAdaptiveFallback,
        isp_name: profile.nameEn,
        dpi_profile: profile.dpiProfile,
        asn: resolved.asn,
        country: 'IR',
        raw_org: rawOrg,
        matched_by: resolved.matchedBy,
        game_id: gameId,
        tuning: profile.tuning,
        recommendedDns: defaultDnsIds,
        recommended_dns: defaultDnsIds,
        recommended_dns_ids: defaultDnsIds,
        recommendations,
        available_isps: IRAN_ISP_PROFILES.map((item) => ({
          id: item.id,
          nameEn: item.nameEn,
          nameFa: item.nameFa,
          type: item.type,
          networkType: item.networkType,
          mtu: item.mtu,
          asns: item.asns,
        })),
      });
    } catch (err) {
      handleError(res, err);
    }
  };

  app.get('/api/network/isp', handleNetworkIsp);
  app.get('/api/v1/network/isp', handleNetworkIsp);
  app.get('/api/network/isps', handleNetworkIsp);
  app.get('/api/v1/network/isps', handleNetworkIsp);

  app.post('/api/v1/auth/register', async (req, res) => {
    const ip = getClientIp(req);
    try {
      rateLimiter.check(ip);
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.registerUser({
        username: String(body.username ?? ''),
        password: String(body.password ?? ''),
        device_identifier:
          typeof body.device_identifier === 'string' ? body.device_identifier : undefined,
        device_name: typeof body.device_name === 'string' ? body.device_name : undefined,
        os: typeof body.os === 'string' ? body.os : 'web',
      });
      rateLimiter.recordSuccess(ip);
      res.status(201).json(result);
    } catch (err) {
      if (err instanceof StoreError && err.status !== 429) {
        rateLimiter.recordFailure(ip);
      }
      handleError(res, err);
    }
  });

  app.post('/api/v1/auth/login', async (req, res) => {
    const ip = getClientIp(req);
    try {
      rateLimiter.check(ip);
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.loginUser({
        username: String(body.username ?? ''),
        password: String(body.password ?? ''),
        device_identifier:
          typeof body.device_identifier === 'string' ? body.device_identifier : undefined,
        device_name: typeof body.device_name === 'string' ? body.device_name : undefined,
        os: typeof body.os === 'string' ? body.os : 'web',
      });
      rateLimiter.recordSuccess(ip);
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof StoreError && err.status !== 429) {
        rateLimiter.recordFailure(ip);
      }
      handleError(res, err);
    }
  });

  const handleCodeLogin = async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    try {
      rateLimiter.check(ip);
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.loginWithCode({
        code: String(body.code ?? ''),
        device_identifier:
          typeof body.device_identifier === 'string' ? body.device_identifier : undefined,
        device_name: typeof body.device_name === 'string' ? body.device_name : undefined,
        os: typeof body.os === 'string' ? body.os : 'web',
      });
      rateLimiter.recordSuccess(ip);
      res.status(200).json(result);
    } catch (err) {
      if (err instanceof StoreError && err.status !== 429) {
        rateLimiter.recordFailure(ip);
      }
      handleError(res, err);
    }
  };

  app.post('/api/v1/auth/code-login', handleCodeLogin);
  app.post('/api/v1/auth/exchange-code', handleCodeLogin);

  app.post('/api/v1/auth/link-token', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.generateLinkCode(extractRequestToken(req));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/bootstrap', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      const result = store.getBootstrap(extractRequestToken(req), req.header('X-Device-Id'));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/modes', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.getClientModes(extractRequestToken(req));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/devices', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.getClientDevices(extractRequestToken(req));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.post('/api/v1/client/devices/remove', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.removeDevice(extractRequestToken(req), String(body.device_id ?? ''));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.delete('/api/v1/client/devices/:deviceId', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.removeDevice(extractRequestToken(req), req.params.deviceId || '');
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.post('/api/v1/client/heartbeat', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.processHeartbeat(extractRequestToken(req), {
        device_id: String(body.device_id ?? req.header('X-Device-Id') ?? ''),
        mode: typeof body.mode === 'string' ? body.mode : 'web_browsing',
        delta_upload_bytes: Number(body.delta_upload_bytes ?? 0),
        delta_download_bytes: Number(body.delta_download_bytes ?? 0),
      });
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.post('/api/v1/client/telemetry', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.recordTelemetry(extractRequestToken(req), {
        bytes_delta: Number(body.bytes_delta ?? 0),
        device_id: typeof body.device_id === 'string' ? body.device_id : undefined,
      });
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/sync-state', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      const result = store.getClientSyncState(extractRequestToken(req));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.put('/api/v1/client/sync-state', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.updateClientSyncState(extractRequestToken(req), {
        personal_configs: body.personal_configs,
        preferences: body.preferences,
      });
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/locations', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.getClientLocations();
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  const handleClientConfig = async (req: Request, res: Response) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.compileClientConfig(extractRequestToken(req), {
        mode: typeof body.mode === 'string' ? body.mode : 'web_browsing',
        protocol: typeof body.protocol === 'string' ? body.protocol : undefined,
        location_code: typeof body.location_code === 'string' ? body.location_code : undefined,
        use_warp: typeof body.use_warp === 'boolean' ? body.use_warp : false,
        selected_outbound_id:
          typeof body.selected_outbound_id === 'string' ? body.selected_outbound_id : null,
        personal_uri: typeof body.personal_uri === 'string' ? body.personal_uri : null,
      });
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  };

  app.post('/api/v1/client/config', handleClientConfig);
  app.post('/api/v1/client/connect', handleClientConfig);

  app.post('/api/v1/client/outbounds/donate', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.donateOutbound(extractRequestToken(req), {
        uri: String(body.uri ?? ''),
        name: typeof body.name === 'string' ? body.name : undefined,
        note: typeof body.note === 'string' ? body.note : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.post('/api/v1/client/outbounds/add', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const body = (req.body || {}) as Record<string, unknown>;
      const result = store.addEcosystemOutbound(extractRequestToken(req), {
        uri: String(body.uri ?? ''),
        name: typeof body.name === 'string' ? body.name : undefined,
        note: typeof body.note === 'string' ? body.note : undefined,
      });
      res.status(201).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/client/outbounds/my-donations', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const result = store.getMyDonations(extractRequestToken(req));
      res.status(200).json(result);
    } catch (err) {
      handleError(res, err);
    }
  });

  app.get('/api/v1/wireguard/:token', async (req, res) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const hostHeader = (req.header('host') || '127.0.0.1').split(':')[0];
      const result = store.generateWireguardGamingProfile(req.params.token || '', hostHeader);
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
      res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.status(200).send(result.config);
    } catch (err) {
      handleError(res, err);
    }
  });

  const handleSubscription = async (req: Request, res: Response) => {
    try {
      if (await tryProxyToUpstream(req, res)) return;
      const format = typeof req.query.format === 'string' ? req.query.format : undefined;
      const userAgent = req.header('User-Agent') || '';
      const result = store.getSubscriptionPayload(req.params.token || '', format, userAgent);
      res.setHeader('Content-Type', result.contentType);
      res.setHeader('Subscription-Userinfo', result.subUserInfo);
      if (!result.isSingbox) {
        res.setHeader('Content-Disposition', 'attachment; filename="sentra-sub.txt"');
      }
      res.status(200).send(result.body);
    } catch (err) {
      handleError(res, err);
    }
  };

  app.get('/api/v1/sub/:token', handleSubscription);
  app.get('/sub/:token', handleSubscription);

  return app;
}

async function startServer(): Promise<void> {
  const store = new SentraStore();
  const app = createApiApp(store);
  const clientRoot = path.resolve(process.cwd(), 'sentra-client');

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      root: clientRoot,
      configFile: path.join(clientRoot, 'vite.config.ts'),
      server: {
        middlewareMode: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(clientRoot, 'dist');
    app.use(
      express.static(distDir, {
        setHeaders: (res, filePath) => {
          if (filePath.endsWith('sw.js') || filePath.endsWith('registerSW.js')) {
            res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
            res.setHeader('Service-Worker-Allowed', '/');
          } else if (filePath.endsWith('.webmanifest')) {
            res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
            res.setHeader('Cache-Control', 'no-cache');
          }
        },
      })
    );
    app.use('/api', (_req, res) => {
      res.status(404).json({
        success: false,
        error: 'مسیر درخواستی یافت نشد.',
        message: 'Route not found',
      });
    });
    app.use((req, res, next) => {
      if (req.method !== 'GET' || req.path.startsWith('/api/') || req.path.startsWith('/sub/')) {
        next();
        return;
      }
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `Sentra server listening on http://0.0.0.0:${PORT} (${IS_PROD ? 'production' : 'development'}) [DB: ${store.dbPath}]`
    );
  });
}

const isDirectRun =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isDirectRun) {
  startServer().catch((err) => {
    console.error('Failed to start Sentra server:', err);
    process.exit(1);
  });
}
