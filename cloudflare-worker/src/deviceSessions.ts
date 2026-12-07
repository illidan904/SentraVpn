import { ensureSchemaColumns } from './supportSessions.ts';
import type { SubscriptionRow } from './types.ts';

export const DEVICE_RESET_COOLDOWN_HOURS = 24;
export const DEVICE_RESET_COOLDOWN_SECONDS = DEVICE_RESET_COOLDOWN_HOURS * 3600;
export const LEGACY_APP_VERSION_MAX = '1.0.15';

const PERSISTENT_HARDWARE_ID_RE = /^(win|and|mac|lin)-[a-f0-9]{16,64}$/i;
const LEGACY_DEVICE_PREFIX_RE = /^(sentra-pc-|sentra-win-|sentra-android-|sentra-web-|web-|dev-)/i;

export interface IncomingDeviceMetadata {
  deviceId: string;
  deviceName: string;
  os: string;
  appVersion: string;
  ipAddress: string;
}

export interface DeviceSessionSummary {
  id: number;
  device_id: string;
  device_identifier: string;
  device_name: string;
  os: string;
  platform: string;
  app_version: string;
  last_seen_at: string;
  last_active_at: string;
  created_at: string;
}

export interface RegisterDeviceResult {
  allowed: boolean;
  action: 'updated' | 'inserted' | 'skipped' | 'rejected';
  code?: 'MAX_DEVICES_REACHED';
  activeCount: number;
  maxDevices: number;
  prunedLegacyCount: number;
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
  last_seen_at: string;
  created_at: string;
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
  const cmp = compareSemver(appVersion, LEGACY_APP_VERSION_MAX);
  if (cmp !== null && cmp <= 0) {
    return true;
  }
  // Any non-hardware random UUID/token ID from pre-hardware-ID clients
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

  return {
    deviceId,
    deviceName,
    os,
    appVersion,
    ipAddress: ipAddress || '0.0.0.0',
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
    platform: row.os || 'desktop',
    app_version: effectiveVersion,
    last_seen_at: row.last_seen_at,
    last_active_at: row.last_seen_at,
    created_at: row.created_at,
  };
}

export async function listSubscriptionDevices(
  db: D1Database,
  subscriptionId: number
): Promise<DeviceSessionSummary[]> {
  await ensureSchemaColumns(db);
  const res = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND is_active = 1
       ORDER BY last_seen_at DESC, id DESC`
    )
    .bind(subscriptionId)
    .all<RawDeviceSessionRow>();
  return (res.results || []).map(mapDeviceRowToSummary);
}

export async function registerOrUpdateDeviceSession(
  db: D1Database,
  sub: Pick<SubscriptionRow, 'id' | 'max_concurrent_devices'>,
  meta: IncomingDeviceMetadata,
  options?: {
    enforceLimit?: boolean;
    minTouchIntervalMs?: number;
  }
): Promise<RegisterDeviceResult> {
  const maxDevices = Math.max(1, Number(sub.max_concurrent_devices || 3));
  const deviceId = sanitizeDeviceId(meta.deviceId);
  if (!deviceId || deviceId.length < 4) {
    return {
      allowed: true,
      action: 'skipped',
      activeCount: 0,
      maxDevices,
      prunedLegacyCount: 0,
    };
  }

  await ensureSchemaColumns(db);

  const existing = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND device_identifier = ?
       LIMIT 1`
    )
    .bind(sub.id, deviceId)
    .first<RawDeviceSessionRow>();

  if (existing) {
    const prevVersion = existing.app_version || existing.client_version || '1.0.0';
    const metadataChanged =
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
               last_seen_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
        .bind(
          meta.deviceName,
          meta.os,
          meta.appVersion,
          meta.appVersion,
          meta.ipAddress,
          existing.id
        )
        .run();
    }

    const activeRow = await db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM device_sessions WHERE subscription_id = ? AND is_active = 1`
      )
      .bind(sub.id)
      .first<{ cnt: number }>();

    return {
      allowed: true,
      action: 'updated',
      activeCount: Number(activeRow?.cnt ?? 1),
      maxDevices,
      prunedLegacyCount: 0,
    };
  }

  // New device_id for this subscription: check slot limit and auto-prune stale legacy slots if needed
  const activeRes = await db
    .prepare(
      `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at, created_at
       FROM device_sessions
       WHERE subscription_id = ? AND is_active = 1
       ORDER BY last_seen_at ASC, id ASC`
    )
    .bind(sub.id)
    .all<RawDeviceSessionRow>();
  let activeRows = activeRes.results || [];
  let prunedLegacyCount = 0;

  if (activeRows.length >= maxDevices) {
    // Identify stale legacy rows (old <= 1.0.15 clients or legacy random IDs), preferring same-OS oldest rows first
    const legacyCandidates = activeRows
      .filter((row) =>
        isLegacyVersionOrDeviceId(row.app_version || row.client_version, row.device_identifier)
      )
      .sort((a, b) => {
        const aSameOs = a.os === meta.os ? 0 : 1;
        const bSameOs = b.os === meta.os ? 0 : 1;
        if (aSameOs !== bSameOs) return aSameOs - bSameOs;
        return parseSqliteTimestampMs(a.last_seen_at) - parseSqliteTimestampMs(b.last_seen_at);
      });

    const slotsToFree = activeRows.length - maxDevices + 1;
    const toDelete = legacyCandidates.slice(0, slotsToFree);

    for (const stale of toDelete) {
      await db
        .prepare(`DELETE FROM device_sessions WHERE id = ? AND subscription_id = ?`)
        .bind(stale.id, sub.id)
        .run();
      prunedLegacyCount += 1;
    }

    if (prunedLegacyCount > 0) {
      const deletedIds = new Set(toDelete.map((r) => r.id));
      activeRows = activeRows.filter((r) => !deletedIds.has(r.id));
    }
  }

  const enforceLimit = options?.enforceLimit !== false;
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

  await db
    .prepare(
      `INSERT INTO device_sessions
         (subscription_id, device_identifier, device_name, os, client_version, app_version, ip_address, is_active, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)
       ON CONFLICT(subscription_id, device_identifier) DO UPDATE SET
         device_name = excluded.device_name,
         os = excluded.os,
         client_version = excluded.client_version,
         app_version = excluded.app_version,
         ip_address = excluded.ip_address,
         is_active = 1,
         last_seen_at = CURRENT_TIMESTAMP`
    )
    .bind(
      sub.id,
      deviceId,
      meta.deviceName,
      meta.os,
      meta.appVersion,
      meta.appVersion,
      meta.ipAddress
    )
    .run();

  return {
    allowed: true,
    action: 'inserted',
    activeCount: activeRows.length + 1,
    maxDevices,
    prunedLegacyCount,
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
          `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at, created_at
           FROM device_sessions
           WHERE subscription_id = ?
           ORDER BY subscription_id ASC, last_seen_at DESC, id DESC`
        )
        .bind(subscriptionId)
    : db.prepare(
        `SELECT id, subscription_id, device_identifier, device_name, os, client_version, app_version, is_active, last_seen_at, created_at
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
