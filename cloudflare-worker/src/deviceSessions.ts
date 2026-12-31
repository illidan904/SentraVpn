import { ensureSchemaColumns } from './supportSessions.ts';
import {
  STALE_DEVICE_SESSION_MS,
  STRICT_MAX_DEVICES,
  resolveStrictMaxDevices,
} from './unifiedPlan.ts';
import type { SubscriptionRow } from './types.ts';

export const DEVICE_RESET_COOLDOWN_HOURS = 24;
export const DEVICE_RESET_COOLDOWN_SECONDS = DEVICE_RESET_COOLDOWN_HOURS * 3600;
export const LEGACY_APP_VERSION_MAX = '1.0.15';
export const MAX_ACTIVE_DEVICES_CAP = STRICT_MAX_DEVICES;

const PERSISTENT_HARDWARE_ID_RE = /^(win|and|mac|lin)-[a-f0-9]{16,64}$/i;
const LEGACY_DEVICE_PREFIX_RE = /^(sentra-pc-|sentra-win-|sentra-android-|sentra-web-|dev-)/i;

export interface IncomingDeviceMetadata {
  deviceId: string;
  deviceName: string;
  os: string;
  appVersion: string;
  ipAddress: string;
  platform?: string;
  userAgent?: string;
  subscriptionCode?: string;
}

export interface DeviceSessionSummary {
  id: number;
  device_id: string;
  device_identifier: string;
  device_name: string;
  os: string;
  platform: string;
  app_version: string;
  is_trusted?: boolean;
  last_seen_at: string;
  last_active_at: string;
  created_at: string;
}

export interface RegisterDeviceResult {
  allowed: boolean;
  action: 'updated' | 'inserted' | 'skipped' | 'rejected';
  code?: 'MAX_DEVICES_REACHED' | 'DEVICE_REVOKED';
  activeCount: number;
  maxDevices: number;
  prunedLegacyCount: number;
  sessionRowId?: number;
  sessionToken?: string | null;
  activeDevices?: DeviceSessionSummary[];
}

export interface DeviceResetCooldownStatus {
  canReset: boolean;
  cooldownRemainingSeconds: number;
  nextAllowedAt: string | null;
  lastResetAt: string | null;
}

export interface ResetDevicesResult extends DeviceResetCooldownStatus {
  ok: boolean;
  code?: 'RESET_COOLDOWN_ACTIVE';
  removedCount: number;
}

export interface LegacyCleanupResult {
  removedCount: number;
  affectedSubscriptions: number;
}

interface RawDeviceSessionRow {
  id: number;
  subscription_id: number;
  device_identifier: string;
  device_name: string;
  os: string;
  client_version?: string | null;
  app_version?: string | null;
  is_active: number;
  is_trusted?: number | null;
  subscription_code?: string | null;
  platform?: string | null;
  user_agent?: string | null;
  session_token?: string | null;
  revoked_at?: string | null;
  last_seen_at: string;
  created_at: string;
}

export function generateDeviceSessionToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `dev_${hex}`;
}

export function isPersistentHardwareDeviceId(deviceId: string | null | undefined): boolean {
  return PERSISTENT_HARDWARE_ID_RE.test((deviceId || '').trim());
}

export function parseSemverTuple(raw: string | null | undefined): [number, number, number] | null {
  const cleaned = (raw || '').trim().replace(/^v/i, '');
  const match = cleaned.match(/^(\d+)\.(\d+)(?:\.(\d+))?/);
  if (!match) return null;
  return [
    Number.parseInt(match[1] ?? '0', 10) || 0,
    Number.parseInt(match[2] ?? '0', 10) || 0,
    Number.parseInt(match[3] ?? '0', 10) || 0,
  ];
}

export function compareSemver(a: string | null | undefined, b: string | null | undefined): number | null {
  const ta = parseSemverTuple(a);
  const tb = parseSemverTuple(b);
  if (!ta || !tb) return null;
  for (let i = 0; i < 3; i += 1) {
    if (ta[i]! > tb[i]!) return 1;
    if (ta[i]! < tb[i]!) return -1;
  }
  return 0;
}

export function isLegacyAppVersion(appVersion: string | null | undefined): boolean {
  const tuple = parseSemverTuple(appVersion);
  if (!tuple) return false;
  const [major, minor, patch] = tuple;
  // Only explicitly old 1.0.0..1.0.15 clients are legacy; pre-1.0 reset versions (0.0.40+) are current.
  return major === 1 && minor === 0 && patch <= 15;
}

export function isLegacyVersionOrDeviceId(
  appVersion: string | null | undefined,
  deviceIdentifier: string | null | undefined
): boolean {
  const id = (deviceIdentifier || '').trim();
  if (LEGACY_DEVICE_PREFIX_RE.test(id)) {
    return true;
  }
  if (isPersistentHardwareDeviceId(id)) {
    return false;
  }
  if (isLegacyAppVersion(appVersion)) {
    return true;
  }
  const tuple = parseSemverTuple(appVersion);
  if (tuple) {
    const [major, minor, patch] = tuple;
    const isModernPre1Reset = major === 0 && (minor > 0 || patch >= 40);
    const isModernV1Plus = major > 1 || (major === 1 && (minor > 0 || patch > 15));
    if (isModernPre1Reset || isModernV1Plus) {
      return false;
    }
  }
  // Any non-hardware random UUID/token ID from unknown/pre-reset legacy clients
  return id.length > 0 && !isPersistentHardwareDeviceId(id);
}

export function sanitizeDeviceId(raw: string | null | undefined): string {
  return (raw || '')
    .replace(/[\r\n\t\x00-\x1F\x7F]+/g, '')
    .trim()
    .slice(0, 128);
}

export function normalizeDeviceOs(
  rawOs: string | null | undefined,
  deviceId?: string | null,
  userAgent?: string | null
): string {
  const clean = (rawOs || '').trim().toLowerCase();
  if (clean.includes('android')) return 'android';
  if (clean.includes('win')) return 'windows';
  if (clean.includes('mac') || clean.includes('darwin')) return 'macos';
  if (clean.includes('ios') || clean.includes('iphone') || clean.includes('ipad')) return 'ios';
  if (clean.includes('linux')) return 'linux';
  if (clean === 'web' || clean === 'browser') return 'web';

  const id = (deviceId || '').trim().toLowerCase();
  if (id.startsWith('and-')) return 'android';
  if (id.startsWith('win-')) return 'windows';
  if (id.startsWith('mac-')) return 'macos';
  if (id.startsWith('lin-')) return 'linux';
  if (id.startsWith('web-')) return 'web';

  const ua = (userAgent || '').toLowerCase();
  if (ua.includes('android')) return 'android';
  if (ua.includes('windows') || ua.includes('win64') || ua.includes('win32')) return 'windows';
  if (ua.includes('macintosh') || ua.includes('mac os')) return 'macos';
  if (ua.includes('iphone') || ua.includes('ipad')) return 'ios';
  if (ua.includes('linux')) return 'linux';
  return 'desktop';
}

export function sanitizeDeviceName(raw: string | null | undefined, os: string): string {
  const cleaned = (raw || '')
    .replace(/[\r\n\t\x00-\x1F\x7F<>]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64);

  if (cleaned && !/^mozilla\/5\.0/i.test(cleaned)) {
    return cleaned;
  }

  switch (os) {
    case 'windows':
      return 'Windows PC';
    case 'android':
      return 'Android Device';
    case 'macos':
      return 'macOS Device';
    case 'ios':
      return 'iOS Device';
    case 'linux':
      return 'Linux Device';
    case 'web':
      return 'Web Browser';
    default:
      return 'Sentra Client';
  }
}

export function sanitizeAppVersion(
  raw: string | null | undefined,
  sentraClientHeader?: string | null
): string {
  const direct = (raw || '')
    .replace(/[\r\n\t\x00-\x1F\x7F]+/g, '')
    .trim()
    .replace(/^v/i, '')
    .slice(0, 32);
  if (direct && /^\d+\.\d+/.test(direct)) {
    return direct;
  }
  const fromClientHeader = (sentraClientHeader || '').match(/SentraVPN\/([0-9]+\.[0-9]+(?:\.[0-9A-Za-z._-]+)?)/i);
  if (fromClientHeader?.[1]) {
    return fromClientHeader[1].slice(0, 32);
  }
  return '1.0.0';
}

export function extractDeviceMetadataFromRequest(
  request: Request,
  body?: Record<string, unknown> | null
): IncomingDeviceMetadata {
  const rawBodyId =
    (typeof body?.device_id === 'string' && body.device_id) ||
    (typeof body?.device_identifier === 'string' && body.device_identifier) ||
    '';
  const deviceId = sanitizeDeviceId(rawBodyId || request.headers.get('X-Device-Id'));

  const rawOs =
    (typeof body?.os === 'string' && body.os) ||
    (typeof body?.platform === 'string' && body.platform) ||
    '';
  const os = normalizeDeviceOs(rawOs, deviceId, request.headers.get('User-Agent'));

  const rawName =
    (typeof body?.device_name === 'string' && body.device_name) ||
    request.headers.get('X-Device-Name') ||
    '';
  const deviceName = sanitizeDeviceName(rawName, os);

  const rawVersion =
    (typeof body?.app_version === 'string' && body.app_version) ||
    (typeof body?.client_version === 'string' && body.client_version) ||
    request.headers.get('X-App-Version') ||
    '';
  const appVersion = sanitizeAppVersion(rawVersion, request.headers.get('X-Sentra-Client'));

  const ipAddress = (
    request.headers.get('CF-Connecting-IP') ||
    request.headers.get('X-Forwarded-For')?.split(',')[0] ||
    '0.0.0.0'
  )
    .trim()
    .slice(0, 64);

  const rawPlatform =
    (typeof body?.platform === 'string' && body.platform) ||
    (typeof body?.os === 'string' && body.os) ||
    os;
  const platform =
    rawPlatform
      .replace(/[\r\n\t\x00-\x1F\x7F]+/g, ' ')
      .trim()
      .toLowerCase()
      .slice(0, 32) || os;

  const rawUa =
    (typeof body?.user_agent === 'string' && body.user_agent) ||
    request.headers.get('User-Agent') ||
    '';
  const userAgent = rawUa
    .replace(/[\r\n\t\x00-\x1F\x7F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 256);

  const rawSubCode =
    (typeof body?.subscription_code === 'string' && body.subscription_code) ||
    (typeof body?.connect_code === 'string' && body.connect_code) ||
    (typeof body?.code === 'string' && body.code) ||
    request.headers.get('X-Connect-Code') ||
    '';
  const subscriptionCode = rawSubCode
    .replace(/[\r\n\t\x00-\x1F\x7F\s-]+/g, '')
    .trim()
    .slice(0, 32);

  return {
    deviceId,
    deviceName,
    os,
    appVersion,
    ipAddress: ipAddress || '0.0.0.0',
    platform,
    userAgent: userAgent || undefined,
    subscriptionCode: subscriptionCode || undefined,
  };
}

function parseSqliteTimestampMs(value: string | null | undefined): number {
  const trimmed = (value || '').trim();
  if (!trimmed) return Number.NaN;
  const iso = trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`;
  return Date.parse(iso);
}

function mapDeviceRowToSummary(row: RawDeviceSessionRow): DeviceSessionSummary {
  const effectiveVersion =
    (row.app_version && row.app_version.trim() && row.app_version !== '1.0.0'
      ? row.app_version.trim()
      : row.client_version && row.client_version.trim()
      ? row.client_version.trim()
      : row.app_version?.trim() || '1.0.0');
  return {
    id: Number(row.id),
    device_id: row.device_identifier,
    device_identifier: row.device_identifier,
    device_name: row.device_name || 'Sentra Client',
    os: row.os || 'desktop',
    platform: row.platform || row.os || 'desktop',
    app_version: effectiveVersion,
    is_trusted: Number(row.is_trusted || 0) === 1,
    last_seen_at: row.last_seen_at,
    last_active_at: row.last_seen_at,
    created_at: row.created_at,
  };
}

export async function isDeviceTrustedForSubscription(
  db: D1Database,
  subscriptionId: number,
  deviceIdentifier: string | null | undefined
): Promise<boolean> {
  const cleanId = sanitizeDeviceId(deviceIdentifier);
  if (!cleanId || cleanId.length < 4 || cleanId === 'unknown') {
    return false;
  }
  await ensureSchemaColumns(db);
  const row = await db
    .prepare(
      `SELECT is_trusted, is_active, revoked_at
       FROM device_sessions
       WHERE subscription_id = ? AND device_identifier = ?
       LIMIT 1`
    )
    .bind(subscriptionId, cleanId)
    .first<{ is_trusted?: number | null; is_active?: number | null; revoked_at?: string | null }>();
  if (!row) return false;
  return Number(row.is_trusted || 0) === 1 && Number(row.is_active || 0) === 1 && !row.revoked_at;
}

function isDeviceRowRevoked(row: Pick<RawDeviceSessionRow, 'revoked_at'>): boolean {
  return Boolean(row.revoked_at && String(row.revoked_at).trim().length > 0);
}

function isDeviceSessionStale(
  row: { last_seen_at?: string | null; created_at?: string | null },
  nowMs = Date.now()
): boolean {
  const seenMs = parseSqliteTimestampMs(row.last_seen_at);
  const referenceMs = Number.isFinite(seenMs) ? seenMs : parseSqliteTimestampMs(row.created_at);
  if (!Number.isFinite(referenceMs)) return false;
  return nowMs - referenceMs > STALE_DEVICE_SESSION_MS;
}

/**
 * Marks device sessions inactive when they have been revoked or unseen for > 30 days.
 * Keeps active device lists clean and prevents ghost/stale rows from locking out valid logins.
 */
export async function pruneStaleDeviceSessions(
  db: D1Database,
  subscriptionId: number,
  nowMs = Date.now()
): Promise<number> {
  await ensureSchemaColumns(db);
  const res = await db
    .prepare(
      `SELECT id, last_seen_at, created_at, revoked_at
       FROM device_sessions
       WHERE subscription_id = ? AND is_active = 1`
    )
    .bind(subscriptionId)
    .all<{ id: number; last_seen_at: string | null; created_at: string | null; revoked_at: string | null }>();

  const staleIds = (res.results || [])
    .filter((row) => isDeviceRowRevoked(row) || isDeviceSessionStale(row, nowMs))
    .map((row) => Number(row.id));

  for (const id of staleIds) {
    await db
      .prepare(
        `UPDATE device_sessions
         SET is_active = 0
         WHERE id = ? AND subscription_id = ?`
      )
      .bind(id, subscriptionId)
      .run();
  }
  return staleIds.length;
}

async function freeDeviceSlotsIfNeeded(
  db: D1Database,
  subscriptionId: number,
  activeRows: RawDeviceSessionRow[],
  maxDevices: number,
  metaOs: string,
  evictOldestWhenFull: boolean
): Promise<{ remainingRows: RawDeviceSessionRow[]; prunedLegacyCount: number }> {
  let rows = activeRows;
  let prunedLegacyCount = 0;

  if (rows.length >= maxDevices) {
    // 1. Identify stale legacy rows (excluding explicitly trusted web/app devices), preferring same-OS oldest rows first
    const legacyCandidates = rows
      .filter(
        (row) =>
          Number(row.is_trusted || 0) !== 1 &&
          isLegacyVersionOrDeviceId(row.app_version || row.client_version, row.device_identifier)
      )
      .sort((a, b) => {
        const aSameOs = a.os === metaOs ? 0 : 1;
        const bSameOs = b.os === metaOs ? 0 : 1;
        if (aSameOs !== bSameOs) return aSameOs - bSameOs;
        return parseSqliteTimestampMs(a.last_seen_at) - parseSqliteTimestampMs(b.last_seen_at);
      });

    const slotsToFree = rows.length - maxDevices + 1;
    const toDelete = legacyCandidates.slice(0, slotsToFree);

    for (const stale of toDelete) {
      await db
        .prepare(`DELETE FROM device_sessions WHERE id = ? AND subscription_id = ?`)
        .bind(stale.id, subscriptionId)
        .run();
      prunedLegacyCount += 1;
    }

    if (prunedLegacyCount > 0) {
      const deletedIds = new Set(toDelete.map((r) => r.id));
      rows = rows.filter((r) => !deletedIds.has(r.id));
    }
  }

  // 2. Authorized synthetic QA bypass: evict oldest slot(s) so the deterministic QA device stays <= maxDevices
  if (evictOldestWhenFull && rows.length >= maxDevices) {
    const slotsToEvict = rows.length - maxDevices + 1;
    const toEvict = [...rows]
      .sort((a, b) => parseSqliteTimestampMs(a.last_seen_at) - parseSqliteTimestampMs(b.last_seen_at))
      .slice(0, slotsToEvict);
    for (const oldRow of toEvict) {
      await db
        .prepare(
          `UPDATE device_sessions
           SET is_active = 0
           WHERE id = ? AND subscription_id = ?`
        )
        .bind(oldRow.id, subscriptionId)
        .run();
    }
    const evictedIds = new Set(toEvict.map((r) => r.id));
    rows = rows.filter((r) => !evictedIds.has(r.id));
  }

  return { remainingRows: rows, prunedLegacyCount };
}

export async function listSubscriptionDevices(
  db: D1Database,
  subscriptionId: number,
  maxLimit = STRICT_MAX_DEVICES
): Promise<DeviceSessionSummary[]> {
  await ensureSchemaColumns(db);
  await pruneStaleDeviceSessions(db, subscriptionId);
  const res = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version,
              is_active, is_trusted, subscription_code, platform, user_agent, session_token, revoked_at, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND is_active = 1 AND (revoked_at IS NULL OR TRIM(revoked_at) = '')
       ORDER BY last_seen_at DESC, id DESC`
    )
    .bind(subscriptionId)
    .all<RawDeviceSessionRow>();

  const rows = (res.results || []).filter((r) => !isDeviceRowRevoked(r) && !isDeviceSessionStale(r));
  const cap = resolveStrictMaxDevices(maxLimit);

  // Self-heal historical over-cap active rows (e.g. legacy "20 of 3" overflow) by deactivating oldest excess rows
  if (rows.length > cap) {
    const excess = rows.slice(cap);
    for (const extra of excess) {
      await db
        .prepare(
          `UPDATE device_sessions
           SET is_active = 0
           WHERE id = ? AND subscription_id = ?`
        )
        .bind(extra.id, subscriptionId)
        .run();
    }
    return rows.slice(0, cap).map(mapDeviceRowToSummary);
  }

  return rows.map(mapDeviceRowToSummary);
}

export async function registerOrUpdateDeviceSession(
  db: D1Database,
  sub: Pick<SubscriptionRow, 'id' | 'max_concurrent_devices' | 'connect_code'>,
  meta: IncomingDeviceMetadata,
  options?: {
    enforceLimit?: boolean;
    minTouchIntervalMs?: number;
    issueSessionToken?: boolean;
    clearRevoked?: boolean;
    isTrusted?: boolean;
    subscriptionCode?: string | null;
    evictOldestWhenFull?: boolean;
  }
): Promise<RegisterDeviceResult> {
  const maxDevices = resolveStrictMaxDevices(sub.max_concurrent_devices);
  const deviceId = sanitizeDeviceId(meta.deviceId);
  if (!deviceId || deviceId.length < 4) {
    return {
      allowed: true,
      action: 'skipped',
      activeCount: 0,
      maxDevices,
      prunedLegacyCount: 0,
      sessionToken: null,
    };
  }

  await ensureSchemaColumns(db);
  await pruneStaleDeviceSessions(db, sub.id);

  const effectiveSubCode =
    (options?.subscriptionCode ?? meta.subscriptionCode ?? sub.connect_code ?? null) || null;
  const effectivePlatform = (meta.platform || meta.os || 'desktop').slice(0, 32);
  const effectiveUa = meta.userAgent ? meta.userAgent.slice(0, 256) : null;
  const enforceLimit = options?.enforceLimit !== false;
  const evictOldestWhenFull = options?.evictOldestWhenFull === true;

  const existing = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version,
              is_active, is_trusted, subscription_code, platform, user_agent, session_token, revoked_at, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND device_identifier = ?
       LIMIT 1`
    )
    .bind(sub.id, deviceId)
    .first<RawDeviceSessionRow>();

  if (existing) {
    const existingRevoked = isDeviceRowRevoked(existing);
    if (existingRevoked && !options?.clearRevoked) {
      return {
        allowed: false,
        action: 'rejected',
        code: 'DEVICE_REVOKED',
        activeCount: 0,
        maxDevices,
        prunedLegacyCount: 0,
      };
    }

    const isExistingAlreadyActive = Number(existing.is_active || 0) === 1 && !existingRevoked;
    let prunedLegacyCount = 0;

    // If this row was previously logged out, revoked, or pruned as stale, reactivating it consumes a slot:
    // enforce the 3-device limit against OTHER active devices so inactive rows cannot bypass the cap.
    if (!isExistingAlreadyActive && enforceLimit) {
      const otherActiveRes = await db
        .prepare(
          `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version,
                  is_active, is_trusted, session_token, revoked_at, last_seen_at, created_at
           FROM device_sessions
           WHERE subscription_id = ? AND is_active = 1 AND (revoked_at IS NULL OR TRIM(revoked_at) = '') AND id != ?
           ORDER BY last_seen_at ASC, id ASC`
        )
        .bind(sub.id, existing.id)
        .all<RawDeviceSessionRow>();
      const rawOtherActive = (otherActiveRes.results || []).filter(
        (r) => !isDeviceRowRevoked(r) && !isDeviceSessionStale(r)
      );
      const freed = await freeDeviceSlotsIfNeeded(
        db,
        sub.id,
        rawOtherActive,
        maxDevices,
        meta.os,
        evictOldestWhenFull
      );
      prunedLegacyCount = freed.prunedLegacyCount;
      if (freed.remainingRows.length >= maxDevices) {
        return {
          allowed: false,
          action: 'rejected',
          code: 'MAX_DEVICES_REACHED',
          activeCount: freed.remainingRows.length,
          maxDevices,
          prunedLegacyCount,
          activeDevices: [...freed.remainingRows].reverse().map(mapDeviceRowToSummary),
        };
      }
    }

    const nextSessionToken = options?.issueSessionToken
      ? generateDeviceSessionToken()
      : existing.session_token ?? null;
    const prevTrusted = Number(existing.is_trusted || 0) === 1;
    const nextTrustedInt =
      options?.isTrusted === true
        ? 1
        : options?.isTrusted === false
        ? 0
        : options?.clearRevoked && existingRevoked
        ? 0
        : prevTrusted
        ? 1
        : 0;
    const prevVersion = existing.app_version || existing.client_version || '1.0.0';
    const metadataChanged =
      Boolean(options?.issueSessionToken) ||
      Boolean(options?.clearRevoked && existingRevoked) ||
      (options?.isTrusted !== undefined && nextTrustedInt !== Number(existing.is_trusted || 0)) ||
      existing.is_active !== 1 ||
      existing.device_name !== meta.deviceName ||
      existing.os !== meta.os ||
      prevVersion !== meta.appVersion;

    const minInterval = options?.minTouchIntervalMs ?? 0;
    const lastSeenMs = parseSqliteTimestampMs(existing.last_seen_at);
    const shouldWrite =
      metadataChanged ||
      minInterval <= 0 ||
      !Number.isFinite(lastSeenMs) ||
      Date.now() - lastSeenMs >= minInterval;

    if (shouldWrite) {
      await db
        .prepare(
          `UPDATE device_sessions
           SET device_name = ?,
               os = ?,
               client_version = ?,
               app_version = ?,
               ip_address = ?,
               is_active = 1,
               is_trusted = ?,
               subscription_code = COALESCE(?, subscription_code),
               platform = COALESCE(?, platform),
               user_agent = COALESCE(?, user_agent),
               session_token = ?,
               revoked_at = NULL,
               last_seen_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
        .bind(
          meta.deviceName,
          meta.os,
          meta.appVersion,
          meta.appVersion,
          meta.ipAddress,
          nextTrustedInt,
          effectiveSubCode,
          effectivePlatform,
          effectiveUa,
          nextSessionToken,
          existing.id
        )
        .run();
    }

    const activeRow = await db
      .prepare(
        `SELECT COUNT(*) AS cnt
         FROM device_sessions
         WHERE subscription_id = ? AND is_active = 1 AND (revoked_at IS NULL OR TRIM(revoked_at) = '')`
      )
      .bind(sub.id)
      .first<{ cnt: number }>();

    return {
      allowed: true,
      action: 'updated',
      activeCount: Number(activeRow?.cnt ?? 1),
      maxDevices,
      prunedLegacyCount,
      sessionRowId: Number(existing.id),
      sessionToken: nextSessionToken,
    };
  }

  // New device_id for this subscription: check active non-revoked, non-stale slots and prune legacy slots if needed
  const activeRes = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, is_trusted, session_token, revoked_at, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND is_active = 1 AND (revoked_at IS NULL OR TRIM(revoked_at) = '')
       ORDER BY last_seen_at ASC, id ASC`
    )
    .bind(sub.id)
    .all<RawDeviceSessionRow>();
  const rawActiveRows = (activeRes.results || []).filter(
    (r) => !isDeviceRowRevoked(r) && !isDeviceSessionStale(r)
  );
  const { remainingRows: activeRows, prunedLegacyCount } = await freeDeviceSlotsIfNeeded(
    db,
    sub.id,
    rawActiveRows,
    maxDevices,
    meta.os,
    evictOldestWhenFull
  );

  if (enforceLimit && activeRows.length >= maxDevices) {
    return {
      allowed: false,
      action: 'rejected',
      code: 'MAX_DEVICES_REACHED',
      activeCount: activeRows.length,
      maxDevices,
      prunedLegacyCount,
      activeDevices: [...activeRows]
        .reverse()
        .map(mapDeviceRowToSummary),
    };
  }

  const issuedToken = options?.issueSessionToken ? generateDeviceSessionToken() : null;
  const insertTrustedInt = options?.isTrusted ? 1 : 0;
  await db
    .prepare(
      `INSERT INTO device_sessions
         (subscription_id, device_identifier, device_name, os, client_version, app_version, ip_address,
          is_active, is_trusted, subscription_code, platform, user_agent, session_token, revoked_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, NULL, CURRENT_TIMESTAMP)
       ON CONFLICT(subscription_id, device_identifier) DO UPDATE SET
         device_name = excluded.device_name,
         os = excluded.os,
         client_version = excluded.client_version,
         app_version = excluded.app_version,
         ip_address = excluded.ip_address,
         is_active = 1,
         is_trusted = CASE WHEN excluded.is_trusted = 1 THEN 1 ELSE device_sessions.is_trusted END,
         subscription_code = COALESCE(excluded.subscription_code, device_sessions.subscription_code),
         platform = COALESCE(excluded.platform, device_sessions.platform),
         user_agent = COALESCE(excluded.user_agent, device_sessions.user_agent),
         session_token = COALESCE(excluded.session_token, device_sessions.session_token),
         revoked_at = NULL,
         last_seen_at = CURRENT_TIMESTAMP`
    )
    .bind(
      sub.id,
      deviceId,
      meta.deviceName,
      meta.os,
      meta.appVersion,
      meta.appVersion,
      meta.ipAddress,
      insertTrustedInt,
      effectiveSubCode,
      effectivePlatform,
      effectiveUa,
      issuedToken
    )
    .run();

  const insertedRow = await db
    .prepare(
      `SELECT id, session_token FROM device_sessions WHERE subscription_id = ? AND device_identifier = ? LIMIT 1`
    )
    .bind(sub.id, deviceId)
    .first<{ id: number; session_token: string | null }>();

  return {
    allowed: true,
    action: 'inserted',
    activeCount: activeRows.length + 1,
    maxDevices,
    prunedLegacyCount,
    sessionRowId: insertedRow ? Number(insertedRow.id) : undefined,
    sessionToken: insertedRow?.session_token ?? issuedToken,
  };
}

export async function assertDeviceSessionNotRevoked(
  db: D1Database,
  subscriptionId: number,
  request: Request,
  body?: Record<string, unknown> | null
): Promise<{ ok: true } | { ok: false; status: number; code: string; error: string }> {
  const rawDeviceId =
    (typeof body?.device_id === 'string' && body.device_id) ||
    (typeof body?.device_identifier === 'string' && body.device_identifier) ||
    request.headers.get('X-Device-Id') ||
    '';
  const deviceId = sanitizeDeviceId(rawDeviceId);
  const deviceSessionToken = (
    (typeof body?.device_session_token === 'string' && body.device_session_token) ||
    request.headers.get('X-Device-Session-Token') ||
    ''
  ).trim();

  if (!deviceId && !deviceSessionToken) {
    return { ok: true };
  }

  await ensureSchemaColumns(db);

  if (deviceSessionToken) {
    const byToken = await db
      .prepare(
        `SELECT id, subscription_id, device_identifier, is_active, session_token, revoked_at
         FROM device_sessions
         WHERE subscription_id = ? AND session_token = ?
         LIMIT 1`
      )
      .bind(subscriptionId, deviceSessionToken)
      .first<{
        id: number;
        subscription_id: number;
        device_identifier: string;
        is_active: number;
        session_token: string | null;
        revoked_at: string | null;
      }>();

    if (!byToken || byToken.is_active !== 1 || Boolean(byToken.revoked_at)) {
      return {
        ok: false,
        status: 401,
        code: 'DEVICE_REVOKED',
        error: 'این دستگاه توسط مالک حساب مسدود و خارج شده است. لطفاً دوباره وارد شوید.',
      };
    }
    if (deviceId && deviceId.length >= 4 && byToken.device_identifier !== deviceId) {
      return {
        ok: false,
        status: 401,
        code: 'DEVICE_REVOKED',
        error: 'نشست دستگاه معتبر نیست. لطفاً دوباره وارد شوید.',
      };
    }
    return { ok: true };
  }

  if (deviceId.length >= 4) {
    const byDevice = await db
      .prepare(
        `SELECT id, is_active, revoked_at
         FROM device_sessions
         WHERE subscription_id = ? AND device_identifier = ?
         LIMIT 1`
      )
      .bind(subscriptionId, deviceId)
      .first<{ id: number; is_active: number; revoked_at: string | null }>();

    if (byDevice && (Boolean(byDevice.revoked_at) || byDevice.is_active !== 1)) {
      return {
        ok: false,
        status: 401,
        code: 'DEVICE_REVOKED',
        error: 'این دستگاه توسط مالک حساب مسدود و خارج شده است. لطفاً دوباره وارد شوید.',
      };
    }
  }

  return { ok: true };
}

export async function revokeDeviceSessionById(
  db: D1Database,
  options: { userId: number; sessionRowId: number }
): Promise<{
  ok: boolean;
  reason?: 'NOT_FOUND' | 'FORBIDDEN' | 'ALREADY_REVOKED';
  subscriptionId?: number;
  deviceName?: string;
  deviceOs?: string;
}> {
  await ensureSchemaColumns(db);
  const row = await db
    .prepare(
      `SELECT ds.id, ds.subscription_id, ds.device_name, ds.os, ds.revoked_at, ds.is_active, s.user_id
       FROM device_sessions ds
       JOIN subscriptions s ON s.id = ds.subscription_id
       WHERE ds.id = ?
       LIMIT 1`
    )
    .bind(options.sessionRowId)
    .first<{
      id: number;
      subscription_id: number;
      device_name: string;
      os: string;
      revoked_at: string | null;
      is_active: number;
      user_id: number;
    }>();

  if (!row) {
    return { ok: false, reason: 'NOT_FOUND' };
  }
  if (Number(row.user_id) !== Number(options.userId)) {
    return { ok: false, reason: 'FORBIDDEN' };
  }
  if (row.revoked_at || row.is_active === 0) {
    return {
      ok: false,
      reason: 'ALREADY_REVOKED',
      subscriptionId: Number(row.subscription_id),
      deviceName: row.device_name,
      deviceOs: row.os,
    };
  }

  await db
    .prepare(
      `UPDATE device_sessions
       SET is_active = 0,
           is_trusted = 0,
           revoked_at = CURRENT_TIMESTAMP,
           session_token = NULL
       WHERE id = ? AND subscription_id = ?`
    )
    .bind(row.id, row.subscription_id)
    .run();

  await db
    .prepare(
      `UPDATE subscriptions
       SET account_rev = COALESCE(account_rev, 1) + 1,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
    .bind(row.subscription_id)
    .run()
    .catch(() => undefined);

  return {
    ok: true,
    subscriptionId: Number(row.subscription_id),
    deviceName: row.device_name,
    deviceOs: row.os,
  };
}

/**
 * Cleans up stale legacy duplicate device_sessions entries created by older clients
 * (version <= 1.0.15 or legacy random device IDs).
 * - If a subscription already has a persistent hardware device for the same OS (or any hardware device
 *   when near/at capacity), stale legacy rows are pruned.
 * - If a subscription has multiple legacy rows on the same OS, only the most recently seen legacy row is kept.
 */
export async function cleanupStaleLegacyDevices(
  db: D1Database,
  subscriptionId?: number
): Promise<LegacyCleanupResult> {
  await ensureSchemaColumns(db);

  const query = subscriptionId
    ? db
        .prepare(
          `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, is_trusted, last_seen_at, created_at
           FROM device_sessions
           WHERE subscription_id = ?
           ORDER BY subscription_id ASC, last_seen_at DESC, id DESC`
        )
        .bind(subscriptionId)
    : db.prepare(
        `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, is_trusted, last_seen_at, created_at
         FROM device_sessions
         ORDER BY subscription_id ASC, last_seen_at DESC, id DESC`
      );

  const allRes = await query.all<RawDeviceSessionRow>();
  const rows = allRes.results || [];
  if (rows.length === 0) {
    return { removedCount: 0, affectedSubscriptions: 0 };
  }

  const bySub = new Map<number, RawDeviceSessionRow[]>();
  for (const row of rows) {
    const list = bySub.get(row.subscription_id) || [];
    list.push(row);
    bySub.set(row.subscription_id, list);
  }

  const idsToDelete: Array<{ id: number; subId: number }> = [];
  const affectedSubs = new Set<number>();

  for (const [subId, subRows] of bySub.entries()) {
    const hardwareOsSet = new Set<string>();
    let hasAnyHardware = false;

    for (const row of subRows) {
      if (isPersistentHardwareDeviceId(row.device_identifier)) {
        hasAnyHardware = true;
        hardwareOsSet.add(row.os || 'desktop');
      }
    }

    const keptLegacyByOs = new Set<string>();
    for (const row of subRows) {
      if (Number(row.is_trusted || 0) === 1) continue;
      const isLegacy = isLegacyVersionOrDeviceId(
        row.app_version || row.client_version,
        row.device_identifier
      );
      if (!isLegacy) continue;

      const rowOs = row.os || 'desktop';
      // Remove legacy entry if:
      // 1. A persistent hardware ID already exists for the same OS, OR
      // 2. It's a duplicate legacy entry on the same OS (keep only newest), OR
      // 3. The subscription already migrated to hardware IDs and has > 1 total rows.
      const shouldDelete =
        hardwareOsSet.has(rowOs) ||
        keptLegacyByOs.has(rowOs) ||
        (hasAnyHardware && subRows.length > 1);

      if (shouldDelete) {
        idsToDelete.push({ id: row.id, subId });
        affectedSubs.add(subId);
      } else {
        keptLegacyByOs.add(rowOs);
      }
    }
  }

  for (const item of idsToDelete) {
    await db
      .prepare(`DELETE FROM device_sessions WHERE id = ? AND subscription_id = ?`)
      .bind(item.id, item.subId)
      .run();
  }

  return {
    removedCount: idsToDelete.length,
    affectedSubscriptions: affectedSubs.size,
  };
}

export function getDeviceResetCooldownStatus(
  lastResetAt: string | null | undefined,
  isAdmin: boolean,
  nowMs: number = Date.now()
): DeviceResetCooldownStatus {
  const normalizedLast = lastResetAt && lastResetAt.trim() ? lastResetAt.trim() : null;
  if (isAdmin) {
    return {
      canReset: true,
      cooldownRemainingSeconds: 0,
      nextAllowedAt: null,
      lastResetAt: normalizedLast,
    };
  }

  if (!normalizedLast) {
    return {
      canReset: true,
      cooldownRemainingSeconds: 0,
      nextAllowedAt: null,
      lastResetAt: null,
    };
  }

  const lastMs = parseSqliteTimestampMs(normalizedLast);
  if (!Number.isFinite(lastMs)) {
    return {
      canReset: true,
      cooldownRemainingSeconds: 0,
      nextAllowedAt: null,
      lastResetAt: normalizedLast,
    };
  }

  const nextMs = lastMs + DEVICE_RESET_COOLDOWN_SECONDS * 1000;
  if (nowMs >= nextMs) {
    return {
      canReset: true,
      cooldownRemainingSeconds: 0,
      nextAllowedAt: null,
      lastResetAt: normalizedLast,
    };
  }

  return {
    canReset: false,
    cooldownRemainingSeconds: Math.max(1, Math.ceil((nextMs - nowMs) / 1000)),
    nextAllowedAt: new Date(nextMs).toISOString(),
    lastResetAt: normalizedLast,
  };
}

export function formatCooldownRemainingPersian(seconds: number): string {
  const safe = Math.max(1, Math.floor(seconds));
  const hours = Math.floor(safe / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  if (hours > 0 && minutes > 0) {
    return `${hours} ساعت و ${minutes} دقیقه`;
  }
  if (hours > 0) {
    return `${hours} ساعت`;
  }
  return `${Math.max(1, minutes)} دقیقه`;
}

export async function resetSubscriptionDevices(
  db: D1Database,
  sub: Pick<SubscriptionRow, 'id' | 'last_devices_reset_at'>,
  options: { isAdmin: boolean; nowMs?: number }
): Promise<ResetDevicesResult> {
  await ensureSchemaColumns(db);

  // Re-read fresh last_devices_reset_at from D1 to prevent stale-read bypasses
  const freshSub = await db
    .prepare(`SELECT last_devices_reset_at FROM subscriptions WHERE id = ? LIMIT 1`)
    .bind(sub.id)
    .first<{ last_devices_reset_at?: string | null }>();

  const effectiveLastReset =
    freshSub?.last_devices_reset_at ?? sub.last_devices_reset_at ?? null;
  const nowMs = options.nowMs ?? Date.now();
  const status = getDeviceResetCooldownStatus(effectiveLastReset, options.isAdmin, nowMs);

  if (!status.canReset) {
    return {
      ok: false,
      code: 'RESET_COOLDOWN_ACTIVE',
      removedCount: 0,
      ...status,
    };
  }

  const countRow = await db
    .prepare(`SELECT COUNT(*) AS cnt FROM device_sessions WHERE subscription_id = ?`)
    .bind(sub.id)
    .first<{ cnt: number }>();
  const removedCount = Number(countRow?.cnt ?? 0);

  await db
    .prepare(`DELETE FROM device_sessions WHERE subscription_id = ?`)
    .bind(sub.id)
    .run();

  if (options.isAdmin) {
    await db
      .prepare(
        `UPDATE subscriptions
         SET account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
      .bind(sub.id)
      .run();

    return {
      ok: true,
      removedCount,
      canReset: true,
      cooldownRemainingSeconds: 0,
      nextAllowedAt: null,
      lastResetAt: effectiveLastReset,
    };
  }

  const nowIso = new Date(nowMs).toISOString();
  await db
    .prepare(
      `UPDATE subscriptions
       SET last_devices_reset_at = ?,
           account_rev = COALESCE(account_rev, 1) + 1,
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
    .bind(nowIso, sub.id)
    .run();

  return {
    ok: true,
    removedCount,
    canReset: false,
    cooldownRemainingSeconds: DEVICE_RESET_COOLDOWN_SECONDS,
    nextAllowedAt: new Date(nowMs + DEVICE_RESET_COOLDOWN_SECONDS * 1000).toISOString(),
    lastResetAt: nowIso,
  };
}
