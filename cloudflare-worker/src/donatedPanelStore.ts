import { ensureTursoClientReady, type TursoClientLike } from './turso.ts';
import type { Env } from './types.ts';

export type DonatedPanelType = 'pasarguard' | '3x-ui' | 'marzban' | 'hiddify';
export type DonatedPanelStatus = 'active' | 'auth_failed' | 'offline' | 'paused';
export type UsageTierSlug = 'browsing' | 'gaming' | 'download' | 'general';
export type RoutingProfileSlug = 'direct_ir' | 'low_jitter_game' | 'high_throughput';
export type ProvisionedAccountStatus = 'active' | 'quota_exceeded' | 'revoked' | 'expired';

export interface DonatedPanelRow {
  id: number;
  panel_type: DonatedPanelType;
  base_url: string;
  encrypted_credentials: string;
  donor_tg_id: number;
  status: DonatedPanelStatus;
  detected_inbounds_json: string;
  active_users_count: number;
  last_checked_at: string | null;
  created_at: string;
}

export interface UsageTierRow {
  id: number;
  slug: UsageTierSlug;
  display_name: string;
  quota_gb: number;
  duration_days: number;
  max_devices: number;
  routing_profile: RoutingProfileSlug;
}

export interface ProvisionedAccountRow {
  id: number;
  panel_id: number;
  sentra_user_id: string;
  tier_slug: UsageTierSlug;
  sub_token: string;
  remote_username_or_uuid: string;
  remote_sub_url: string;
  max_devices: number;
  bound_device_ids_json: string;
  quota_bytes: number;
  used_upload_bytes: number;
  used_download_bytes: number;
  expire_at: string;
  status: ProvisionedAccountStatus;
  last_synced_at: string | null;
  created_at: string;
}

export interface UsageSummaryReport {
  generated_at: string;
  total_upload_bytes: number;
  total_download_bytes: number;
  total_used_bytes: number;
  total_quota_bytes: number;
  active_panels_count: number;
  active_accounts_count: number;
  quota_exceeded_count: number;
  by_panel: Array<{
    panel_id: number;
    panel_type: DonatedPanelType;
    base_url: string;
    donor_tg_id: number;
    status: DonatedPanelStatus;
    accounts_count: number;
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
  }>;
  by_tier: Array<{
    tier_slug: UsageTierSlug;
    accounts_count: number;
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
    quota_bytes: number;
  }>;
  by_user: Array<{
    sentra_user_id: string;
    tier_slug: UsageTierSlug;
    panel_id: number;
    status: ProvisionedAccountStatus;
    upload_bytes: number;
    download_bytes: number;
    total_bytes: number;
    quota_bytes: number;
    active_devices_count: number;
    max_devices: number;
    last_synced_at: string | null;
  }>;
}

export const GIB_BYTES = 1073741824;

const DEFAULT_USAGE_TIERS: readonly Omit<UsageTierRow, 'id'>[] = [
  {
    slug: 'browsing',
    display_name: 'وب‌گردی / Browsing',
    quota_gb: 15,
    duration_days: 30,
    max_devices: 3,
    routing_profile: 'direct_ir',
  },
  {
    slug: 'gaming',
    display_name: 'گیمینگ / Gaming',
    quota_gb: 20,
    duration_days: 30,
    max_devices: 3,
    routing_profile: 'low_jitter_game',
  },
  {
    slug: 'download',
    display_name: 'دانلود / Download',
    quota_gb: 60,
    duration_days: 30,
    max_devices: 3,
    routing_profile: 'high_throughput',
  },
  {
    slug: 'general',
    display_name: 'عمومی / General',
    quota_gb: 30,
    duration_days: 30,
    max_devices: 3,
    routing_profile: 'direct_ir',
  },
];

interface SqlExecutor {
  all<T>(sql: string, args?: unknown[]): Promise<T[]>;
  first<T>(sql: string, args?: unknown[]): Promise<T | null>;
  run(sql: string, args?: unknown[]): Promise<{ lastRowId: number; changes: number }>;
}

async function resolveStoreExecutor(
  env: Pick<Env, 'DB' | 'TURSO_DATABASE_URL' | 'TURSO_AUTH_TOKEN'>
): Promise<SqlExecutor> {
  const turso: TursoClientLike | null = await ensureTursoClientReady(env);
  if (turso) {
    return {
      async all<T>(sql: string, args: unknown[] = []): Promise<T[]> {
        const res = await turso.execute({ sql, args: args as never });
        return (res.rows || []).map((row) => ({ ...(row as Record<string, unknown>) }) as T);
      },
      async first<T>(sql: string, args: unknown[] = []): Promise<T | null> {
        const res = await turso.execute({ sql, args: args as never });
        if (!res.rows || res.rows.length === 0) return null;
        return { ...(res.rows[0] as Record<string, unknown>) } as T;
      },
      async run(sql: string, args: unknown[] = []): Promise<{ lastRowId: number; changes: number }> {
        const res = await turso.execute({ sql, args: args as never });
        return {
          lastRowId: Number(res.lastInsertRowid ?? 0),
          changes: Number(res.rowsAffected ?? 0),
        };
      },
    };
  }

  return {
    async all<T>(sql: string, args: unknown[] = []): Promise<T[]> {
      const res = await env.DB.prepare(sql).bind(...args).all<T>();
      return res.results || [];
    },
    async first<T>(sql: string, args: unknown[] = []): Promise<T | null> {
      return await env.DB.prepare(sql).bind(...args).first<T>();
    },
    async run(sql: string, args: unknown[] = []): Promise<{ lastRowId: number; changes: number }> {
      const res = await env.DB.prepare(sql).bind(...args).run();
      return {
        lastRowId: Number(res.meta?.last_row_id ?? 0),
        changes: Number(res.meta?.changes ?? 0),
      };
    },
  };
}

function applyEnvTierQuotaOverride(tier: UsageTierRow, env: Env): UsageTierRow {
  const overrideMap: Record<UsageTierSlug, string | undefined> = {
    browsing: env.TIER_QUOTA_BROWSING_GB,
    gaming: env.TIER_QUOTA_GAMING_GB,
    download: env.TIER_QUOTA_DOWNLOAD_GB,
    general: env.TIER_QUOTA_GENERAL_GB,
  };
  const raw = overrideMap[tier.slug];
  const parsed = raw ? Number(raw) : NaN;
  const quotaGb = Number.isFinite(parsed) && parsed > 0 ? parsed : Number(tier.quota_gb);
  return {
    ...tier,
    quota_gb: quotaGb,
    max_devices: Math.min(3, Math.max(1, Number(tier.max_devices) || 3)),
    duration_days: Math.max(1, Number(tier.duration_days) || 30),
  };
}

export function isValidUsageTierSlug(value: string): value is UsageTierSlug {
  return value === 'browsing' || value === 'gaming' || value === 'download' || value === 'general';
}

export async function listUsageTiers(env: Env): Promise<UsageTierRow[]> {
  const exec = await resolveStoreExecutor(env);
  const rows = await exec.all<UsageTierRow>(
    `SELECT id, slug, display_name, quota_gb, duration_days, max_devices, routing_profile
     FROM usage_tiers
     ORDER BY id ASC`
  );
  if (rows.length === 0) {
    return DEFAULT_USAGE_TIERS.map((t, idx) =>
      applyEnvTierQuotaOverride({ id: idx + 1, ...t }, env)
    );
  }
  return rows.map((row) => applyEnvTierQuotaOverride(row, env));
}

export async function getUsageTierBySlug(
  env: Env,
  slug: UsageTierSlug
): Promise<UsageTierRow | null> {
  const tiers = await listUsageTiers(env);
  return tiers.find((t) => t.slug === slug) ?? null;
}

export async function createDonatedPanel(
  env: Env,
  input: {
    panel_type: DonatedPanelType;
    base_url: string;
    encrypted_credentials: string;
    donor_tg_id: number;
    status?: DonatedPanelStatus;
    detected_inbounds_json: string;
  }
): Promise<DonatedPanelRow> {
  const exec = await resolveStoreExecutor(env);
  const nowIso = new Date().toISOString();
  const status = input.status || 'active';
  const res = await exec.run(
    `INSERT INTO donated_panels (
      panel_type, base_url, encrypted_credentials, donor_tg_id, status,
      detected_inbounds_json, active_users_count, last_checked_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
    [
      input.panel_type,
      input.base_url,
      input.encrypted_credentials,
      input.donor_tg_id,
      status,
      input.detected_inbounds_json,
      nowIso,
      nowIso,
    ]
  );

  const inserted =
    res.lastRowId > 0
      ? await exec.first<DonatedPanelRow>(`SELECT * FROM donated_panels WHERE id = ? LIMIT 1`, [
          res.lastRowId,
        ])
      : await exec.first<DonatedPanelRow>(
          `SELECT * FROM donated_panels WHERE donor_tg_id = ? AND base_url = ? ORDER BY id DESC LIMIT 1`,
          [input.donor_tg_id, input.base_url]
        );

  if (!inserted) {
    throw new Error('Failed to read back inserted donated_panel row.');
  }
  return inserted;
}

export async function getDonatedPanelById(
  env: Env,
  panelId: number
): Promise<DonatedPanelRow | null> {
  const exec = await resolveStoreExecutor(env);
  return await exec.first<DonatedPanelRow>(`SELECT * FROM donated_panels WHERE id = ? LIMIT 1`, [
    panelId,
  ]);
}

export async function deleteDonatedPanel(env: Env, panelId: number): Promise<boolean> {
  if (!Number.isSafeInteger(panelId) || panelId <= 0) return false;
  const exec = await resolveStoreExecutor(env);
  const existing = await exec.first<{ id: number }>(
    `SELECT id FROM donated_panels WHERE id = ? LIMIT 1`,
    [panelId]
  );
  if (!existing) return false;
  await exec.run(`DELETE FROM provisioned_accounts WHERE panel_id = ?`, [panelId]);
  const res = await exec.run(`DELETE FROM donated_panels WHERE id = ?`, [panelId]);
  return res.changes > 0;
}

export async function listDonatedPanels(
  env: Pick<Env, 'DB' | 'TURSO_DATABASE_URL' | 'TURSO_AUTH_TOKEN'>,
  opts?: { donorTgId?: number; onlyActive?: boolean }
): Promise<DonatedPanelRow[]> {
  const exec = await resolveStoreExecutor(env);
  const clauses: string[] = [];
  const args: unknown[] = [];

  if (typeof opts?.donorTgId === 'number' && Number.isFinite(opts.donorTgId)) {
    clauses.push('donor_tg_id = ?');
    args.push(opts.donorTgId);
  }
  if (opts?.onlyActive) {
    clauses.push(`status = 'active'`);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  return await exec.all<DonatedPanelRow>(
    `SELECT * FROM donated_panels ${where} ORDER BY active_users_count ASC, id ASC`,
    args
  );
}

export async function selectHealthiestActiveDonatedPanel(
  env: Env
): Promise<DonatedPanelRow | null> {
  const active = await listDonatedPanels(env, { onlyActive: true });
  return active[0] ?? null;
}

export async function updateDonatedPanelHealth(
  env: Env,
  panelId: number,
  updates: {
    status?: DonatedPanelStatus;
    detected_inbounds_json?: string;
    active_users_delta?: number;
  }
): Promise<void> {
  const exec = await resolveStoreExecutor(env);
  const nowIso = new Date().toISOString();
  if (typeof updates.active_users_delta === 'number' && updates.active_users_delta !== 0) {
    await exec.run(
      `UPDATE donated_panels
       SET active_users_count = MAX(0, active_users_count + ?),
           last_checked_at = ?
       WHERE id = ?`,
      [updates.active_users_delta, nowIso, panelId]
    );
  }
  if (updates.status && updates.detected_inbounds_json !== undefined) {
    await exec.run(
      `UPDATE donated_panels
       SET status = ?, detected_inbounds_json = ?, last_checked_at = ?
       WHERE id = ?`,
      [updates.status, updates.detected_inbounds_json, nowIso, panelId]
    );
  } else if (updates.status) {
    await exec.run(
      `UPDATE donated_panels SET status = ?, last_checked_at = ? WHERE id = ?`,
      [updates.status, nowIso, panelId]
    );
  } else if (updates.detected_inbounds_json !== undefined) {
    await exec.run(
      `UPDATE donated_panels SET detected_inbounds_json = ?, last_checked_at = ? WHERE id = ?`,
      [updates.detected_inbounds_json, nowIso, panelId]
    );
  }
}

export async function createProvisionedAccount(
  env: Env,
  input: {
    panel_id: number;
    sentra_user_id: string;
    tier_slug: UsageTierSlug;
    sub_token: string;
    remote_username_or_uuid: string;
    remote_sub_url: string;
    max_devices?: number;
    quota_bytes: number;
    expire_at: string;
  }
): Promise<ProvisionedAccountRow> {
  const exec = await resolveStoreExecutor(env);
  const nowIso = new Date().toISOString();
  const maxDevices = Math.min(3, Math.max(1, Number(input.max_devices) || 3));
  await exec.run(
    `INSERT INTO provisioned_accounts (
      panel_id, sentra_user_id, tier_slug, sub_token, remote_username_or_uuid,
      remote_sub_url, max_devices, bound_device_ids_json, quota_bytes,
      used_upload_bytes, used_download_bytes, expire_at, status, last_synced_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?, 0, 0, ?, 'active', ?, ?)`,
    [
      input.panel_id,
      input.sentra_user_id,
      input.tier_slug,
      input.sub_token,
      input.remote_username_or_uuid,
      input.remote_sub_url,
      maxDevices,
      Math.max(0, Math.floor(input.quota_bytes)),
      input.expire_at,
      nowIso,
      nowIso,
    ]
  );

  await updateDonatedPanelHealth(env, input.panel_id, { active_users_delta: 1 });

  const row = await exec.first<ProvisionedAccountRow>(
    `SELECT * FROM provisioned_accounts WHERE sub_token = ? LIMIT 1`,
    [input.sub_token]
  );
  if (!row) {
    throw new Error('Failed to load newly created provisioned_account.');
  }
  return row;
}

export async function getProvisionedAccountBySubToken(
  env: Env,
  subToken: string
): Promise<ProvisionedAccountRow | null> {
  const clean = String(subToken || '').trim();
  if (!clean) return null;
  const exec = await resolveStoreExecutor(env);
  return await exec.first<ProvisionedAccountRow>(
    `SELECT * FROM provisioned_accounts WHERE sub_token = ? LIMIT 1`,
    [clean]
  );
}

export async function getActiveProvisionedAccountForUser(
  env: Env,
  sentraUserId: string,
  tierSlug?: UsageTierSlug
): Promise<ProvisionedAccountRow | null> {
  const exec = await resolveStoreExecutor(env);
  if (tierSlug) {
    return await exec.first<ProvisionedAccountRow>(
      `SELECT * FROM provisioned_accounts
       WHERE sentra_user_id = ? AND tier_slug = ? AND status = 'active'
       ORDER BY id DESC LIMIT 1`,
      [sentraUserId, tierSlug]
    );
  }
  return await exec.first<ProvisionedAccountRow>(
    `SELECT * FROM provisioned_accounts
     WHERE sentra_user_id = ? AND status IN ('active', 'quota_exceeded')
     ORDER BY id DESC LIMIT 1`,
    [sentraUserId]
  );
}

export async function listProvisionedAccountsByStatus(
  env: Env,
  status: ProvisionedAccountStatus = 'active'
): Promise<ProvisionedAccountRow[]> {
  const exec = await resolveStoreExecutor(env);
  return await exec.all<ProvisionedAccountRow>(
    `SELECT * FROM provisioned_accounts WHERE status = ? ORDER BY id ASC`,
    [status]
  );
}

export async function updateProvisionedAccountUsage(
  env: Env,
  accountId: number,
  updates: {
    used_upload_bytes: number;
    used_download_bytes: number;
    status: ProvisionedAccountStatus;
    expire_at?: string;
    last_synced_at?: string;
  }
): Promise<void> {
  const exec = await resolveStoreExecutor(env);
  const syncedAt = updates.last_synced_at || new Date().toISOString();
  if (updates.expire_at) {
    await exec.run(
      `UPDATE provisioned_accounts
       SET used_upload_bytes = ?, used_download_bytes = ?, status = ?, expire_at = ?, last_synced_at = ?
       WHERE id = ?`,
      [
        Math.max(0, Math.floor(updates.used_upload_bytes)),
        Math.max(0, Math.floor(updates.used_download_bytes)),
        updates.status,
        updates.expire_at,
        syncedAt,
        accountId,
      ]
    );
  } else {
    await exec.run(
      `UPDATE provisioned_accounts
       SET used_upload_bytes = ?, used_download_bytes = ?, status = ?, last_synced_at = ?
       WHERE id = ?`,
      [
        Math.max(0, Math.floor(updates.used_upload_bytes)),
        Math.max(0, Math.floor(updates.used_download_bytes)),
        updates.status,
        syncedAt,
        accountId,
      ]
    );
  }
}

export async function updateProvisionedAccountBoundDevices(
  env: Env,
  accountId: number,
  deviceIds: string[]
): Promise<void> {
  const exec = await resolveStoreExecutor(env);
  await exec.run(
    `UPDATE provisioned_accounts SET bound_device_ids_json = ? WHERE id = ?`,
    [JSON.stringify(deviceIds), accountId]
  );
}

export function parseBoundDeviceIds(jsonText: string | null | undefined): string[] {
  if (!jsonText) return [];
  try {
    const parsed = JSON.parse(jsonText) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => String(item || '').trim())
      .filter((item) => item.length > 0);
  } catch {
    return [];
  }
}

export async function computeAdminUsageSummary(env: Env): Promise<UsageSummaryReport> {
  const exec = await resolveStoreExecutor(env);
  const [panels, accounts] = await Promise.all([
    exec.all<DonatedPanelRow>(`SELECT * FROM donated_panels ORDER BY id ASC`),
    exec.all<ProvisionedAccountRow>(`SELECT * FROM provisioned_accounts ORDER BY id DESC`),
  ]);

  const panelMap = new Map<
    number,
    UsageSummaryReport['by_panel'][number]
  >();
  for (const p of panels) {
    panelMap.set(p.id, {
      panel_id: p.id,
      panel_type: p.panel_type,
      base_url: p.base_url,
      donor_tg_id: Number(p.donor_tg_id),
      status: p.status,
      accounts_count: 0,
      upload_bytes: 0,
      download_bytes: 0,
      total_bytes: 0,
    });
  }

  const tierMap = new Map<UsageTierSlug, UsageSummaryReport['by_tier'][number]>();
  for (const slug of ['browsing', 'gaming', 'download', 'general'] as const) {
    tierMap.set(slug, {
      tier_slug: slug,
      accounts_count: 0,
      upload_bytes: 0,
      download_bytes: 0,
      total_bytes: 0,
      quota_bytes: 0,
    });
  }

  let totalUp = 0;
  let totalDown = 0;
  let totalQuota = 0;
  let activeAccounts = 0;
  let quotaExceededCount = 0;

  const byUser: UsageSummaryReport['by_user'] = [];

  for (const acc of accounts) {
    const up = Math.max(0, Number(acc.used_upload_bytes) || 0);
    const down = Math.max(0, Number(acc.used_download_bytes) || 0);
    const used = up + down;
    const quota = Math.max(0, Number(acc.quota_bytes) || 0);

    totalUp += up;
    totalDown += down;
    totalQuota += quota;
    if (acc.status === 'active') activeAccounts += 1;
    if (acc.status === 'quota_exceeded') quotaExceededCount += 1;

    const pEntry = panelMap.get(acc.panel_id);
    if (pEntry) {
      pEntry.accounts_count += 1;
      pEntry.upload_bytes += up;
      pEntry.download_bytes += down;
      pEntry.total_bytes += used;
    }

    const tEntry = tierMap.get(acc.tier_slug);
    if (tEntry) {
      tEntry.accounts_count += 1;
      tEntry.upload_bytes += up;
      tEntry.download_bytes += down;
      tEntry.total_bytes += used;
      tEntry.quota_bytes += quota;
    }

    byUser.push({
      sentra_user_id: acc.sentra_user_id,
      tier_slug: acc.tier_slug,
      panel_id: acc.panel_id,
      status: acc.status,
      upload_bytes: up,
      download_bytes: down,
      total_bytes: used,
      quota_bytes: quota,
      active_devices_count: parseBoundDeviceIds(acc.bound_device_ids_json).length,
      max_devices: Math.min(3, Math.max(1, Number(acc.max_devices) || 3)),
      last_synced_at: acc.last_synced_at,
    });
  }

  return {
    generated_at: new Date().toISOString(),
    total_upload_bytes: totalUp,
    total_download_bytes: totalDown,
    total_used_bytes: totalUp + totalDown,
    total_quota_bytes: totalQuota,
    active_panels_count: panels.filter((p) => p.status === 'active').length,
    active_accounts_count: activeAccounts,
    quota_exceeded_count: quotaExceededCount,
    by_panel: Array.from(panelMap.values()),
    by_tier: Array.from(tierMap.values()),
    by_user: byUser,
  };
}

export async function listActiveProvisionedAccountsWithActivePanels(
  env: Env,
  limit: number = 6
): Promise<ProvisionedAccountRow[]> {
  try {
    const exec = await resolveStoreExecutor(env);
    return await exec.all<ProvisionedAccountRow>(
      `SELECT pa.*
       FROM provisioned_accounts pa
       INNER JOIN donated_panels dp ON dp.id = pa.panel_id
       WHERE dp.status = 'active'
         AND pa.status = 'active'
         AND pa.remote_sub_url != ''
       ORDER BY pa.id DESC
       LIMIT ?`,
      [Math.max(1, Math.min(20, Math.floor(limit)))]
    );
  } catch {
    return [];
  }
}
