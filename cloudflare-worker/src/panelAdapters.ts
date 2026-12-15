import {
  GIB_BYTES,
  type DonatedPanelType,
  type UsageTierSlug,
} from './donatedPanelStore.ts';
import { redactPanelSecrets, type DonatedPanelCredentials } from './panelVault.ts';
import { validateExternalHttpsUrl } from './security.ts';

export interface PanelInboundSummary {
  id: string;
  tag: string;
  protocol: string;
  port?: number;
  network?: string;
  security?: string;
  enabled: boolean;
}

export interface PanelAuthSession {
  panelType: DonatedPanelType;
  token?: string;
  cookie?: string;
  apiKey?: string;
}

export interface ProvisionUserInput {
  sentraUserId: string;
  tierSlug: UsageTierSlug;
  tierQuotaGB: number;
  durationDays: number;
  maxDevices?: number;
}

export interface ProvisionedRemoteUser {
  remoteId: string;
  remoteSubUrl: string;
  expireAt: string;
  quotaBytes: number;
  maxDevices: number;
  detectedProtocols: string[];
  rawLinks?: string[];
}

export interface PanelUserUsage {
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireAt: string | null;
  active: boolean;
}

export interface PanelAdapter {
  readonly panelType: DonatedPanelType;
  readonly baseUrl: string;
  authenticate(): Promise<PanelAuthSession>;
  listExistingInbounds(): Promise<PanelInboundSummary[]>;
  provisionUser(input: ProvisionUserInput): Promise<ProvisionedRemoteUser>;
  getUserUsage(remoteId: string): Promise<PanelUserUsage>;
  revokeUser(remoteId: string): Promise<boolean>;
}

const REQUEST_TIMEOUT_MS = 10_000;

/**
 * HARD NON-DESTRUCTIVE GUARD:
 * Rejects any outbound panel request attempting to add/update/delete inbounds,
 * mutate Xray/sing-box server configuration, or trigger apply/restart endpoints.
 */
const FORBIDDEN_DESTRUCTIVE_PATH_PATTERNS: readonly RegExp[] = [
  /\/apply(?:\/|$)/i,
  /\/restart(?:\/|$)/i,
  /\/core\/restart/i,
  /\/server\/restart/i,
  /\/xray\/config/i,
  /\/api\/core\/config/i,
  /\/panel\/api\/inbounds\/add(?:\/|$)/i,
  /\/panel\/api\/inbounds\/update(?:\/|$)/i,
  /\/panel\/api\/inbounds\/del\/\d+/i,
  /\/panel\/api\/inbounds\/resetAll/i,
  /\/panel\/setting\/update/i,
  /\/api\/v2\/admin\/config/i,
  /\/api\/v2\/admin\/all-configs/i,
];

function assertNonDestructivePanelRequest(method: string, targetUrl: URL): void {
  const path = targetUrl.pathname;
  for (const pattern of FORBIDDEN_DESTRUCTIVE_PATH_PATTERNS) {
    if (pattern.test(path)) {
      throw new Error(`Blocked forbidden destructive panel endpoint: ${method} ${path}`);
    }
  }
  const upperMethod = method.toUpperCase();
  if (
    (upperMethod === 'POST' || upperMethod === 'PUT' || upperMethod === 'PATCH' || upperMethod === 'DELETE') &&
    /^\/api\/inbounds(?:\/|$)/i.test(path)
  ) {
    throw new Error(`Blocked mutating inbound request: ${upperMethod} ${path}`);
  }
}

export function normalizeDonatedPanelBaseUrl(rawUrl: string): string {
  const cleaned = String(rawUrl || '').trim().replace(/^`+|`+$/g, '').trim();
  const parsed = validateExternalHttpsUrl(cleaned);
  if (parsed.username || parsed.password) {
    throw new Error('Credentials must not be embedded in the panel URL.');
  }
  const cleanPath = parsed.pathname
    .replace(/\/{2,}/g, '/')
    .replace(/\/(?:login|dashboard|api\/docs|docs|redoc)\/?$/i, '')
    .replace(/\/+$/, '');
  return `${parsed.origin}${cleanPath}`.replace(/\/+$/, '');
}

/**
 * Parses a full Hiddify Admin URL (`https://domain/{ADMIN_PATH}/{ADMIN_UUID}/...`)
 * into its base URL, admin path, and admin UUID/API key.
 */
export function parseHiddifyAdminUrl(rawUrl: string): {
  baseUrl: string;
  adminPath: string;
  adminUuid: string;
} | null {
  try {
    const parsed = validateExternalHttpsUrl(rawUrl);
    const segments = parsed.pathname.split('/').filter(Boolean);
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    for (let i = 0; i < segments.length; i += 1) {
      if (uuidRe.test(segments[i])) {
        const adminPath = i > 0 ? segments.slice(0, i).join('/') : '';
        const prefix = adminPath ? `/${adminPath}` : '';
        return {
          baseUrl: `${parsed.origin}${prefix}`.replace(/\/+$/, ''),
          adminPath,
          adminUuid: segments[i],
        };
      }
    }
    return null;
  } catch {
    return null;
  }
}

async function safePanelFetch(
  url: string,
  init: RequestInit = {}
): Promise<Response> {
  const parsed = validateExternalHttpsUrl(url);
  assertNonDestructivePanelRequest(init.method || 'GET', parsed);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(parsed.toString(), {
      ...init,
      redirect: 'manual',
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

function generateRemoteUsername(sentraUserId: string, tierSlug: UsageTierSlug): string {
  const safeUid = String(sentraUserId || 'u')
    .replace(/[^a-zA-Z0-9]/g, '')
    .slice(0, 10)
    .toLowerCase();
  const suffixBytes = new Uint8Array(4);
  crypto.getRandomValues(suffixBytes);
  const rand = Array.from(suffixBytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `st_${tierSlug.slice(0, 3)}_${safeUid || 'usr'}_${rand}`;
}

function generateUuidV4(): string {
  if (typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function generateShortToken(len = 12): string {
  const bytes = new Uint8Array(Math.ceil(len / 2));
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, len);
}

function resolveAbsoluteSubUrl(baseUrl: string, rawSubUrl: unknown, fallbackPath: string): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const candidate = typeof rawSubUrl === 'string' ? rawSubUrl.trim() : '';
  if (!candidate) {
    return `${cleanBase}${fallbackPath.startsWith('/') ? fallbackPath : `/${fallbackPath}`}`;
  }
  if (/^https?:\/\//i.test(candidate)) return candidate;
  if (candidate.startsWith('/')) return `${cleanBase}${candidate}`;
  return `${cleanBase}/${candidate}`;
}

function extractSetCookieHeader(resp: Response): string {
  const headers = resp.headers as Headers & { getSetCookie?: () => string[] };
  if (typeof headers.getSetCookie === 'function') {
    const list = headers.getSetCookie();
    if (list.length > 0) {
      return list.map((c) => c.split(';')[0].trim()).filter(Boolean).join('; ');
    }
  }
  const raw = resp.headers.get('set-cookie') || '';
  if (!raw) return '';
  return raw
    .split(/,(?=[^;]+=[^;]+)/)
    .map((part) => part.split(';')[0].trim())
    .filter(Boolean)
    .join('; ');
}

function parseMarzbanLikeInbounds(payload: unknown): {
  summaries: PanelInboundSummary[];
  inboundsMap: Record<string, string[]>;
  proxiesMap: Record<string, Record<string, unknown>>;
} {
  const summaries: PanelInboundSummary[] = [];
  const inboundsMap: Record<string, string[]> = {};
  const proxiesMap: Record<string, Record<string, unknown>> = {};

  if (!payload || typeof payload !== 'object') {
    return { summaries, inboundsMap, proxiesMap };
  }

  // Handle both `{ vless: [{ tag, port, network, tls }], ... }` and `{ inbounds: [...] }`
  const obj = payload as Record<string, unknown>;
  if (Array.isArray(obj.inbounds)) {
    for (const item of obj.inbounds) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const proto = String(rec.protocol || rec.type || 'vless').toLowerCase();
      const tag = String(rec.tag || rec.name || `${proto}_in`).trim();
      if (!tag) continue;
      summaries.push({
        id: String(rec.id ?? tag),
        tag,
        protocol: proto,
        port: Number(rec.port) || undefined,
        network: rec.network ? String(rec.network) : undefined,
        security: rec.tls ? String(rec.tls) : undefined,
        enabled: rec.enabled !== false,
      });
      if (!inboundsMap[proto]) inboundsMap[proto] = [];
      inboundsMap[proto].push(tag);
      proxiesMap[proto] = proto === 'vless' ? { flow: '' } : {};
    }
    return { summaries, inboundsMap, proxiesMap };
  }

  for (const [protoKey, list] of Object.entries(obj)) {
    if (!Array.isArray(list)) continue;
    const proto = protoKey.toLowerCase();
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const tag = String(rec.tag || rec.name || '').trim();
      if (!tag) continue;
      summaries.push({
        id: String(rec.id ?? tag),
        tag,
        protocol: proto,
        port: Number(rec.port) || undefined,
        network: rec.network ? String(rec.network) : undefined,
        security: rec.tls ? String(rec.tls) : undefined,
        enabled: true,
      });
      if (!inboundsMap[proto]) inboundsMap[proto] = [];
      inboundsMap[proto].push(tag);
      if (!proxiesMap[proto]) {
        proxiesMap[proto] = proto === 'vless' ? { flow: '' } : {};
      }
    }
  }

  return { summaries, inboundsMap, proxiesMap };
}

// ============================================================================
// 1. PASARGUARD ADAPTER (Strictly Non-Destructive)
// ============================================================================
export class PasarGuardAdapter implements PanelAdapter {
  readonly panelType: DonatedPanelType = 'pasarguard';
  readonly baseUrl: string;
  private readonly creds: DonatedPanelCredentials;
  private session: PanelAuthSession | null = null;

  constructor(baseUrl: string, creds: DonatedPanelCredentials) {
    this.baseUrl = normalizeDonatedPanelBaseUrl(baseUrl);
    this.creds = creds;
  }

  async authenticate(): Promise<PanelAuthSession> {
    if (this.session) return this.session;

    if (this.creds.api_key && !this.creds.username) {
      this.session = { panelType: 'pasarguard', apiKey: this.creds.api_key };
      return this.session;
    }

    const body = new URLSearchParams();
    body.set('username', String(this.creds.username || ''));
    body.set('password', String(this.creds.password || ''));
    body.set('grant_type', 'password');

    const resp = await safePanelFetch(`${this.baseUrl}/api/admin/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });
    if (!resp.ok) {
      throw new Error(`PasarGuard auth failed (HTTP ${resp.status})`);
    }
    const data = (await resp.json()) as { access_token?: string };
    if (!data.access_token) {
      throw new Error('PasarGuard auth response missing access_token');
    }
    this.session = { panelType: 'pasarguard', token: data.access_token };
    return this.session;
  }

  private async authHeaders(): Promise<Record<string, string>> {
    const sess = await this.authenticate();
    if (sess.apiKey) {
      return { 'X-Api-Key': sess.apiKey, Accept: 'application/json' };
    }
    return { Authorization: `Bearer ${sess.token || ''}`, Accept: 'application/json' };
  }

  async listExistingInbounds(): Promise<PanelInboundSummary[]> {
    const resp = await safePanelFetch(`${this.baseUrl}/api/inbounds`, {
      method: 'GET',
      headers: await this.authHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`PasarGuard listExistingInbounds failed (HTTP ${resp.status})`);
    }
    const parsed = parseMarzbanLikeInbounds(await resp.json());
    return parsed.summaries;
  }

  async provisionUser(input: ProvisionUserInput): Promise<ProvisionedRemoteUser> {
    const headers = await this.authHeaders();
    const inbResp = await safePanelFetch(`${this.baseUrl}/api/inbounds`, {
      method: 'GET',
      headers,
    });
    if (!inbResp.ok) {
      throw new Error(`PasarGuard inbound discovery failed (HTTP ${inbResp.status})`);
    }
    const discovered = parseMarzbanLikeInbounds(await inbResp.json());
    if (discovered.summaries.length === 0) {
      throw new Error('PasarGuard panel has no existing enabled inbounds.');
    }

    const maxDevices = Math.min(3, Math.max(1, Number(input.maxDevices) || 3));
    const quotaBytes = Math.round(input.tierQuotaGB * GIB_BYTES);
    const expireUnixSec = Math.floor(Date.now() / 1000) + Math.max(1, input.durationDays) * 86400;
    const username = generateRemoteUsername(input.sentraUserId, input.tierSlug);

    const payload = {
      username,
      status: 'active',
      data_limit: quotaBytes,
      data_limit_reset_strategy: 'no_reset',
      expire: expireUnixSec,
      hwid_device_limit: maxDevices,
      device_limit: maxDevices,
      proxies: discovered.proxiesMap,
      inbounds: discovered.inboundsMap,
      note: `SentraVPN tier=${input.tierSlug} max_devices=${maxDevices}`,
    };

    const createResp = await safePanelFetch(`${this.baseUrl}/api/user`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!createResp.ok) {
      throw new Error(`PasarGuard provisionUser failed (HTTP ${createResp.status})`);
    }

    const created = (await createResp.json()) as {
      username?: string;
      subscription_url?: string;
      links?: string[];
    };
    const finalUsername = created.username || username;
    return {
      remoteId: finalUsername,
      remoteSubUrl: resolveAbsoluteSubUrl(
        this.baseUrl,
        created.subscription_url,
        `/sub/${encodeURIComponent(finalUsername)}`
      ),
      expireAt: new Date(expireUnixSec * 1000).toISOString(),
      quotaBytes,
      maxDevices,
      detectedProtocols: Object.keys(discovered.inboundsMap),
      rawLinks: Array.isArray(created.links) ? created.links : undefined,
    };
  }

  async getUserUsage(remoteId: string): Promise<PanelUserUsage> {
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/user/${encodeURIComponent(remoteId)}`,
      {
        method: 'GET',
        headers: await this.authHeaders(),
      }
    );
    if (!resp.ok) {
      throw new Error(`PasarGuard getUserUsage failed (HTTP ${resp.status})`);
    }
    const data = (await resp.json()) as {
      used_traffic?: number;
      upload_traffic?: number;
      download_traffic?: number;
      data_limit?: number;
      expire?: number | null;
      status?: string;
    };
    const total = Math.max(0, Number(data.used_traffic) || 0);
    const up = Math.max(0, Number(data.upload_traffic) || 0);
    const down =
      Number(data.download_traffic) > 0
        ? Math.max(0, Number(data.download_traffic))
        : Math.max(0, total - up);
    const expireAt =
      typeof data.expire === 'number' && data.expire > 0
        ? new Date(data.expire * 1000).toISOString()
        : null;
    const status = String(data.status || 'active').toLowerCase();
    return {
      uploadBytes: up,
      downloadBytes: down,
      totalBytes: up + down,
      expireAt,
      active: status === 'active',
    };
  }

  async revokeUser(remoteId: string): Promise<boolean> {
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/user/${encodeURIComponent(remoteId)}`,
      {
        method: 'DELETE',
        headers: await this.authHeaders(),
      }
    );
    return resp.ok || resp.status === 404;
  }
}

// ============================================================================
// 2. 3X-UI / MHSANAEI ADAPTER (Strictly Non-Destructive)
// ============================================================================
interface ThreeXUIInboundRaw {
  id: number;
  remark?: string;
  enable?: boolean;
  protocol?: string;
  port?: number;
  settings?: string;
  streamSettings?: string;
}

export class ThreeXUIAdapter implements PanelAdapter {
  readonly panelType: DonatedPanelType = '3x-ui';
  readonly baseUrl: string;
  private readonly creds: DonatedPanelCredentials;
  private session: PanelAuthSession | null = null;

  constructor(baseUrl: string, creds: DonatedPanelCredentials) {
    this.baseUrl = normalizeDonatedPanelBaseUrl(baseUrl);
    this.creds = creds;
  }

  async authenticate(): Promise<PanelAuthSession> {
    if (this.session) return this.session;

    const body = new URLSearchParams();
    body.set('username', String(this.creds.username || ''));
    body.set('password', String(this.creds.password || ''));

    const resp = await safePanelFetch(`${this.baseUrl}/login`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });
    if (!resp.ok) {
      throw new Error(`3x-ui login failed (HTTP ${resp.status})`);
    }
    const json = (await resp.json().catch(() => null)) as { success?: boolean; msg?: string } | null;
    if (json && json.success === false) {
      throw new Error(`3x-ui login rejected: ${redactPanelSecrets(String(json.msg || 'invalid credentials'))}`);
    }
    const cookie = extractSetCookieHeader(resp);
    if (!cookie) {
      throw new Error('3x-ui login did not return a session cookie.');
    }
    this.session = { panelType: '3x-ui', cookie };
    return this.session;
  }

  private async cookieHeaders(): Promise<Record<string, string>> {
    const sess = await this.authenticate();
    return {
      Cookie: sess.cookie || '',
      Accept: 'application/json',
    };
  }

  private async fetchEnabledInboundsRaw(): Promise<ThreeXUIInboundRaw[]> {
    const resp = await safePanelFetch(`${this.baseUrl}/panel/api/inbounds/list`, {
      method: 'GET',
      headers: await this.cookieHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`3x-ui list inbounds failed (HTTP ${resp.status})`);
    }
    const parsed = (await resp.json()) as { success?: boolean; obj?: ThreeXUIInboundRaw[] };
    if (parsed.success === false || !Array.isArray(parsed.obj)) {
      throw new Error('3x-ui returned invalid inbounds list.');
    }
    return parsed.obj.filter((inb) => inb && inb.enable === true);
  }

  async listExistingInbounds(): Promise<PanelInboundSummary[]> {
    const enabled = await this.fetchEnabledInboundsRaw();
    return enabled.map((inb) => {
      let network = 'tcp';
      let security = 'none';
      if (inb.streamSettings) {
        try {
          const ss = JSON.parse(inb.streamSettings) as { network?: string; security?: string };
          if (ss.network) network = ss.network;
          if (ss.security) security = ss.security;
        } catch {
          // ignore malformed streamSettings
        }
      }
      return {
        id: String(inb.id),
        tag: String(inb.remark || `inbound_${inb.id}`),
        protocol: String(inb.protocol || 'vless').toLowerCase(),
        port: Number(inb.port) || undefined,
        network,
        security,
        enabled: true,
      };
    });
  }

  private build3xuiClientPayload(
    protocol: string,
    email: string,
    clientUuid: string,
    subId: string,
    quotaBytes: number,
    expiryMs: number,
    maxDevices: number
  ): Record<string, unknown> {
    const proto = protocol.toLowerCase();
    const base = {
      email,
      limitIp: maxDevices,
      totalGB: quotaBytes,
      expiryTime: expiryMs,
      enable: true,
      tgId: '',
      subId,
      reset: 0,
    };

    if (proto === 'trojan') {
      return { ...base, password: generateShortToken(20) };
    }
    if (proto === 'shadowsocks') {
      return { ...base, password: generateShortToken(24), method: '' };
    }
    if (proto === 'vmess') {
      return { ...base, id: clientUuid, alterId: 0 };
    }
    // Default: vless
    return { ...base, id: clientUuid, flow: '' };
  }

  async provisionUser(input: ProvisionUserInput): Promise<ProvisionedRemoteUser> {
    const enabledInbounds = await this.fetchEnabledInboundsRaw();
    const supported = enabledInbounds.filter((inb) =>
      ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(
        String(inb.protocol || '').toLowerCase()
      )
    );
    if (supported.length === 0) {
      throw new Error('3x-ui panel has no enabled vless/vmess/trojan/shadowsocks inbounds.');
    }

    const maxDevices = Math.min(3, Math.max(1, Number(input.maxDevices) || 3));
    const quotaBytes = Math.round(input.tierQuotaGB * GIB_BYTES);
    const expiryMs = Date.now() + Math.max(1, input.durationDays) * 86400 * 1000;
    const baseEmail = generateRemoteUsername(input.sentraUserId, input.tierSlug);
    const subId = generateShortToken(16);
    const headers = await this.cookieHeaders();

    let primaryRemoteId = '';
    const protocols: string[] = [];

    // Add client to existing enabled inbound(s) without ever modifying inbound definitions
    for (let i = 0; i < supported.length; i += 1) {
      const inb = supported[i];
      const proto = String(inb.protocol || 'vless').toLowerCase();
      const email = i === 0 ? baseEmail : `${baseEmail}_${inb.id}`;
      const clientUuid = generateUuidV4();
      const clientObj = this.build3xuiClientPayload(
        proto,
        email,
        clientUuid,
        subId,
        quotaBytes,
        expiryMs,
        maxDevices
      );

      const addResp = await safePanelFetch(`${this.baseUrl}/panel/api/inbounds/addClient`, {
        method: 'POST',
        headers: {
          ...headers,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          id: inb.id,
          settings: JSON.stringify({ clients: [clientObj] }),
        }),
      });
      if (!addResp.ok) {
        throw new Error(`3x-ui addClient failed on inbound ${inb.id} (HTTP ${addResp.status})`);
      }
      const addData = (await addResp.json().catch(() => null)) as { success?: boolean; msg?: string } | null;
      if (addData && addData.success === false) {
        throw new Error(`3x-ui addClient rejected: ${redactPanelSecrets(String(addData.msg || 'error'))}`);
      }

      if (!primaryRemoteId) {
        // Encode inboundId + clientId + email so both getUserUsage(email) and revokeUser work cleanly
        primaryRemoteId = `${email}|${inb.id}|${clientObj.password || clientUuid}`;
      }
      if (!protocols.includes(proto)) protocols.push(proto);
    }

    const origin = new URL(this.baseUrl).origin;
    return {
      remoteId: primaryRemoteId,
      remoteSubUrl: `${origin}/sub/${encodeURIComponent(subId)}`,
      expireAt: new Date(expiryMs).toISOString(),
      quotaBytes,
      maxDevices,
      detectedProtocols: protocols,
    };
  }

  async getUserUsage(remoteId: string): Promise<PanelUserUsage> {
    const email = remoteId.split('|')[0];
    const resp = await safePanelFetch(
      `${this.baseUrl}/panel/api/inbounds/getClientTraffics/${encodeURIComponent(email)}`,
      {
        method: 'GET',
        headers: await this.cookieHeaders(),
      }
    );
    if (!resp.ok) {
      throw new Error(`3x-ui getClientTraffics failed (HTTP ${resp.status})`);
    }
    const parsed = (await resp.json()) as {
      success?: boolean;
      obj?: {
        up?: number;
        down?: number;
        total?: number;
        expiryTime?: number;
        enable?: boolean;
      } | null;
    };
    const obj = parsed.obj;
    if (!obj) {
      throw new Error('3x-ui getClientTraffics returned empty obj');
    }
    const up = Math.max(0, Number(obj.up) || 0);
    const down = Math.max(0, Number(obj.down) || 0);
    const expiryMs = Number(obj.expiryTime) || 0;
    return {
      uploadBytes: up,
      downloadBytes: down,
      totalBytes: up + down,
      expireAt: expiryMs > 0 ? new Date(expiryMs).toISOString() : null,
      active: obj.enable !== false,
    };
  }

  async revokeUser(remoteId: string): Promise<boolean> {
    const parts = remoteId.split('|');
    if (parts.length < 3) return false;
    const [, inboundId, clientId] = parts;
    const resp = await safePanelFetch(
      `${this.baseUrl}/panel/api/inbounds/${encodeURIComponent(inboundId)}/delClient/${encodeURIComponent(clientId)}`,
      {
        method: 'POST',
        headers: await this.cookieHeaders(),
      }
    );
    return resp.ok;
  }
}

// ============================================================================
// 3. MARZBAN / GOZARGAH ADAPTER (Strictly Non-Destructive)
// ============================================================================
export class MarzbanAdapter implements PanelAdapter {
  readonly panelType: DonatedPanelType = 'marzban';
  readonly baseUrl: string;
  private readonly creds: DonatedPanelCredentials;
  private session: PanelAuthSession | null = null;

  constructor(baseUrl: string, creds: DonatedPanelCredentials) {
    this.baseUrl = normalizeDonatedPanelBaseUrl(baseUrl);
    this.creds = creds;
  }

  async authenticate(): Promise<PanelAuthSession> {
    if (this.session) return this.session;

    const body = new URLSearchParams();
    body.set('username', String(this.creds.username || ''));
    body.set('password', String(this.creds.password || ''));
    body.set('grant_type', 'password');

    const resp = await safePanelFetch(`${this.baseUrl}/api/admin/token`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: body.toString(),
    });
    if (!resp.ok) {
      throw new Error(`Marzban auth failed (HTTP ${resp.status})`);
    }
    const data = (await resp.json()) as { access_token?: string };
    if (!data.access_token) {
      throw new Error('Marzban auth response missing access_token');
    }
    this.session = { panelType: 'marzban', token: data.access_token };
    return this.session;
  }

  private async bearerHeaders(): Promise<Record<string, string>> {
    const sess = await this.authenticate();
    return { Authorization: `Bearer ${sess.token || ''}`, Accept: 'application/json' };
  }

  async listExistingInbounds(): Promise<PanelInboundSummary[]> {
    const resp = await safePanelFetch(`${this.baseUrl}/api/inbounds`, {
      method: 'GET',
      headers: await this.bearerHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`Marzban listExistingInbounds failed (HTTP ${resp.status})`);
    }
    return parseMarzbanLikeInbounds(await resp.json()).summaries;
  }

  async provisionUser(input: ProvisionUserInput): Promise<ProvisionedRemoteUser> {
    const headers = await this.bearerHeaders();
    const inbResp = await safePanelFetch(`${this.baseUrl}/api/inbounds`, {
      method: 'GET',
      headers,
    });
    if (!inbResp.ok) {
      throw new Error(`Marzban inbound discovery failed (HTTP ${inbResp.status})`);
    }
    const discovered = parseMarzbanLikeInbounds(await inbResp.json());
    if (discovered.summaries.length === 0) {
      throw new Error('Marzban panel has no existing inbounds.');
    }

    const maxDevices = Math.min(3, Math.max(1, Number(input.maxDevices) || 3));
    const quotaBytes = Math.round(input.tierQuotaGB * GIB_BYTES);
    const expireUnixSec = Math.floor(Date.now() / 1000) + Math.max(1, input.durationDays) * 86400;
    const username = generateRemoteUsername(input.sentraUserId, input.tierSlug);

    const payload = {
      username,
      status: 'active',
      data_limit: quotaBytes,
      data_limit_reset_strategy: 'no_reset',
      expire: expireUnixSec,
      proxies: discovered.proxiesMap,
      inbounds: discovered.inboundsMap,
      note: `SentraVPN tier=${input.tierSlug} max_devices=${maxDevices}`,
    };

    const createResp = await safePanelFetch(`${this.baseUrl}/api/user`, {
      method: 'POST',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!createResp.ok) {
      throw new Error(`Marzban provisionUser failed (HTTP ${createResp.status})`);
    }

    const created = (await createResp.json()) as {
      username?: string;
      subscription_url?: string;
      links?: string[];
    };
    const finalUsername = created.username || username;
    return {
      remoteId: finalUsername,
      remoteSubUrl: resolveAbsoluteSubUrl(
        this.baseUrl,
        created.subscription_url,
        `/sub/${encodeURIComponent(finalUsername)}`
      ),
      expireAt: new Date(expireUnixSec * 1000).toISOString(),
      quotaBytes,
      maxDevices,
      detectedProtocols: Object.keys(discovered.inboundsMap),
      rawLinks: Array.isArray(created.links) ? created.links : undefined,
    };
  }

  async getUserUsage(remoteId: string): Promise<PanelUserUsage> {
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/user/${encodeURIComponent(remoteId)}`,
      {
        method: 'GET',
        headers: await this.bearerHeaders(),
      }
    );
    if (!resp.ok) {
      throw new Error(`Marzban getUserUsage failed (HTTP ${resp.status})`);
    }
    const data = (await resp.json()) as {
      used_traffic?: number;
      expire?: number | null;
      status?: string;
    };
    const total = Math.max(0, Number(data.used_traffic) || 0);
    return {
      uploadBytes: 0,
      downloadBytes: total,
      totalBytes: total,
      expireAt:
        typeof data.expire === 'number' && data.expire > 0
          ? new Date(data.expire * 1000).toISOString()
          : null,
      active: String(data.status || 'active').toLowerCase() === 'active',
    };
  }

  async revokeUser(remoteId: string): Promise<boolean> {
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/user/${encodeURIComponent(remoteId)}`,
      {
        method: 'DELETE',
        headers: await this.bearerHeaders(),
      }
    );
    return resp.ok || resp.status === 404;
  }
}

// ============================================================================
// 4. HIDDIFY MANAGER ADAPTER (Strictly Non-Destructive)
// ============================================================================
export class HiddifyAdapter implements PanelAdapter {
  readonly panelType: DonatedPanelType = 'hiddify';
  readonly baseUrl: string;
  private readonly apiKey: string;
  private session: PanelAuthSession | null = null;

  constructor(baseUrl: string, creds: DonatedPanelCredentials) {
    const parsedAdmin = parseHiddifyAdminUrl(baseUrl);
    this.baseUrl = parsedAdmin ? parsedAdmin.baseUrl : normalizeDonatedPanelBaseUrl(baseUrl);
    this.apiKey = String(
      creds.api_key || creds.admin_uuid || parsedAdmin?.adminUuid || creds.password || ''
    ).trim();
  }

  private apiHeaders(): Record<string, string> {
    return {
      'Hiddify-API-Key': this.apiKey,
      Accept: 'application/json',
    };
  }

  async authenticate(): Promise<PanelAuthSession> {
    if (this.session) return this.session;
    if (!this.apiKey) {
      throw new Error('Hiddify API key / Admin UUID is required.');
    }

    const resp = await safePanelFetch(`${this.baseUrl}/api/v2/panel/info/`, {
      method: 'GET',
      headers: this.apiHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`Hiddify panel info verification failed (HTTP ${resp.status})`);
    }
    this.session = { panelType: 'hiddify', apiKey: this.apiKey };
    return this.session;
  }

  async listExistingInbounds(): Promise<PanelInboundSummary[]> {
    await this.authenticate();
    // Hiddify exposes panel info & protocol capabilities read-only via /api/v2/panel/info/
    const resp = await safePanelFetch(`${this.baseUrl}/api/v2/panel/info/`, {
      method: 'GET',
      headers: this.apiHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`Hiddify listExistingInbounds failed (HTTP ${resp.status})`);
    }
    const info = (await resp.json().catch(() => ({}))) as {
      version?: string;
      protocols?: string[];
    };
    const protos =
      Array.isArray(info.protocols) && info.protocols.length > 0
        ? info.protocols
        : ['vless', 'trojan', 'hysteria2'];
    return protos.map((p, idx) => ({
      id: `hiddify_${idx + 1}`,
      tag: `hiddify-${String(p).toLowerCase()}`,
      protocol: String(p).toLowerCase(),
      enabled: true,
    }));
  }

  async provisionUser(input: ProvisionUserInput): Promise<ProvisionedRemoteUser> {
    await this.authenticate();
    const maxDevices = Math.min(3, Math.max(1, Number(input.maxDevices) || 3));
    const quotaBytes = Math.round(input.tierQuotaGB * GIB_BYTES);
    const expireIso = new Date(
      Date.now() + Math.max(1, input.durationDays) * 86400 * 1000
    ).toISOString();
    const name = generateRemoteUsername(input.sentraUserId, input.tierSlug);

    const payload = {
      name,
      usage_limit_GB: input.tierQuotaGB,
      package_days: Math.max(1, input.durationDays),
      mode: 'no_reset',
      enable: true,
      comment: `SentraVPN tier=${input.tierSlug} max_devices=${maxDevices}`,
    };

    const resp = await safePanelFetch(`${this.baseUrl}/api/v2/admin/user/`, {
      method: 'POST',
      headers: { ...this.apiHeaders(), 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      throw new Error(`Hiddify provisionUser failed (HTTP ${resp.status})`);
    }

    const created = (await resp.json()) as {
      uuid?: string;
      sub_link?: string;
      subscription_url?: string;
    };
    const uuid = String(created.uuid || '').trim();
    if (!uuid) {
      throw new Error('Hiddify provisionUser response missing uuid');
    }

    const origin = new URL(this.baseUrl).origin;
    const remoteSubUrl = resolveAbsoluteSubUrl(
      origin,
      created.sub_link || created.subscription_url,
      `/${encodeURIComponent(uuid)}/all.txt`
    );

    return {
      remoteId: uuid,
      remoteSubUrl,
      expireAt: expireIso,
      quotaBytes,
      maxDevices,
      detectedProtocols: ['vless', 'trojan', 'hysteria2'],
    };
  }

  async getUserUsage(remoteId: string): Promise<PanelUserUsage> {
    await this.authenticate();
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/v2/admin/user/${encodeURIComponent(remoteId)}/`,
      {
        method: 'GET',
        headers: this.apiHeaders(),
      }
    );
    if (!resp.ok) {
      throw new Error(`Hiddify getUserUsage failed (HTTP ${resp.status})`);
    }
    const data = (await resp.json()) as {
      current_usage_GB?: number;
      usage_limit_GB?: number;
      package_days?: number;
      start_date?: string | null;
      enable?: boolean;
    };
    const usedBytes = Math.max(0, Math.round((Number(data.current_usage_GB) || 0) * GIB_BYTES));
    let expireAt: string | null = null;
    if (data.start_date && Number(data.package_days) > 0) {
      const startMs = Date.parse(data.start_date);
      if (Number.isFinite(startMs)) {
        expireAt = new Date(startMs + Number(data.package_days) * 86400 * 1000).toISOString();
      }
    }
    return {
      uploadBytes: 0,
      downloadBytes: usedBytes,
      totalBytes: usedBytes,
      expireAt,
      active: data.enable !== false,
    };
  }

  async revokeUser(remoteId: string): Promise<boolean> {
    await this.authenticate();
    const resp = await safePanelFetch(
      `${this.baseUrl}/api/v2/admin/user/${encodeURIComponent(remoteId)}/`,
      {
        method: 'DELETE',
        headers: this.apiHeaders(),
      }
    );
    return resp.ok || resp.status === 404;
  }
}

export function createPanelAdapter(
  panelType: DonatedPanelType,
  baseUrl: string,
  creds: DonatedPanelCredentials
): PanelAdapter {
  switch (panelType) {
    case 'pasarguard':
      return new PasarGuardAdapter(baseUrl, creds);
    case '3x-ui':
      return new ThreeXUIAdapter(baseUrl, creds);
    case 'marzban':
      return new MarzbanAdapter(baseUrl, creds);
    case 'hiddify':
      return new HiddifyAdapter(baseUrl, creds);
  }
}

/**
 * Auto-detects the donated panel type (`hiddify`, `pasarguard`, `marzban`, `3x-ui`)
 * using strictly read-only authentication & discovery calls (never mutates server config).
 */
export async function detectPanelType(
  rawUrl: string,
  creds: DonatedPanelCredentials
): Promise<{
  panelType: DonatedPanelType;
  normalizedBaseUrl: string;
  normalizedCreds: DonatedPanelCredentials;
  inbounds: PanelInboundSummary[];
}> {
  // 1. Check Hiddify Admin URL or explicit Hiddify API key first
  const parsedHiddify = parseHiddifyAdminUrl(rawUrl);
  if (parsedHiddify || (creds.api_key && !creds.username)) {
    const hiddifyCreds: DonatedPanelCredentials = {
      ...creds,
      api_key: creds.api_key || parsedHiddify?.adminUuid || creds.password,
      admin_path: parsedHiddify?.adminPath,
      admin_uuid: parsedHiddify?.adminUuid,
    };
    const hAdapter = new HiddifyAdapter(rawUrl, hiddifyCreds);
    try {
      await hAdapter.authenticate();
      const inbounds = await hAdapter.listExistingInbounds();
      return {
        panelType: 'hiddify',
        normalizedBaseUrl: hAdapter.baseUrl,
        normalizedCreds: hiddifyCreds,
        inbounds,
      };
    } catch {
      // Fall through to PasarGuard / Marzban / 3x-ui if API key belongs to PasarGuard
    }
  }

  const baseUrl = normalizeDonatedPanelBaseUrl(rawUrl);

  // 2. Try /api/admin/token (PasarGuard vs Marzban)
  if (creds.username && creds.password) {
    try {
      const body = new URLSearchParams();
      body.set('username', creds.username);
      body.set('password', creds.password);
      body.set('grant_type', 'password');
      const tokenResp = await safePanelFetch(`${baseUrl}/api/admin/token`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Accept: 'application/json',
        },
        body: body.toString(),
      });
      if (tokenResp.ok) {
        const tokenData = (await tokenResp.json()) as {
          access_token?: string;
          panel?: string;
          server?: string;
        };
        if (tokenData.access_token) {
          const headers = {
            Authorization: `Bearer ${tokenData.access_token}`,
            Accept: 'application/json',
          };
          const inbResp = await safePanelFetch(`${baseUrl}/api/inbounds`, {
            method: 'GET',
            headers,
          });
          if (inbResp.ok) {
            const inbPayload = await inbResp.json();
            const parsedInb = parseMarzbanLikeInbounds(inbPayload);
            // Distinguish PasarGuard vs Marzban via response headers / system info (read-only)
            const serverHeader = (
              tokenResp.headers.get('x-panel-type') ||
              inbResp.headers.get('x-panel-type') ||
              tokenResp.headers.get('server') ||
              ''
            ).toLowerCase();
            let isPasarGuard =
              serverHeader.includes('pasarguard') ||
              String(tokenData.panel || '').toLowerCase().includes('pasarguard') ||
              Array.isArray((inbPayload as Record<string, unknown>)?.inbounds);

            if (!isPasarGuard) {
              const sysResp = await safePanelFetch(`${baseUrl}/api/system`, {
                method: 'GET',
                headers,
              }).catch(() => null);
              if (sysResp?.ok) {
                const sysText = (await sysResp.text()).toLowerCase();
                if (sysText.includes('pasarguard') || sysText.includes('hwid')) {
                  isPasarGuard = true;
                }
              }
            }

            return {
              panelType: isPasarGuard ? 'pasarguard' : 'marzban',
              normalizedBaseUrl: baseUrl,
              normalizedCreds: { username: creds.username, password: creds.password },
              inbounds: parsedInb.summaries,
            };
          }
        }
      }
    } catch {
      // Fall through to 3x-ui
    }

    // 3. Try 3x-ui (/login + /panel/api/inbounds/list)
    try {
      const xui = new ThreeXUIAdapter(baseUrl, creds);
      await xui.authenticate();
      const inbounds = await xui.listExistingInbounds();
      return {
        panelType: '3x-ui',
        normalizedBaseUrl: baseUrl,
        normalizedCreds: { username: creds.username, password: creds.password },
        inbounds,
      };
    } catch {
      // Fall through
    }
  }

  // 4. Try PasarGuard X-Api-Key
  if (creds.api_key) {
    const pg = new PasarGuardAdapter(baseUrl, creds);
    await pg.authenticate();
    const inbounds = await pg.listExistingInbounds();
    return {
      panelType: 'pasarguard',
      normalizedBaseUrl: baseUrl,
      normalizedCreds: { api_key: creds.api_key },
      inbounds,
    };
  }

  throw new Error(
    'Unable to detect panel type or authenticate. Supported panels: PasarGuard, 3x-ui, Marzban, Hiddify.'
  );
}
