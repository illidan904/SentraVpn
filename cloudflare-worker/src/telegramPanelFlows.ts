import { getSuperAdminTelegramIds } from './adminFeatures.ts';
import {
  computeAdminUsageSummary,
  createDonatedPanel,
  deleteDonatedPanel,
  GIB_BYTES,
  isValidUsageTierSlug,
  listDonatedPanels,
  listUsageTiers,
  type UsageTierSlug,
} from './donatedPanelStore.ts';
import {
  buildTierUsageSnapshot,
  provisionUserOnBestDonatedPanel,
} from './donatedSubService.ts';
import {
  detectPanelType,
  normalizeDonatedPanelBaseUrl,
  parseHiddifyAdminUrl,
} from './panelAdapters.ts';
import {
  encryptPanelCredentials,
  redactPanelSecrets,
  resolvePanelVaultKey,
  type DonatedPanelCredentials,
} from './panelVault.ts';
import {
  buildAndSignBridgeBlob,
  renderQrPngBytes,
  type BridgeOutboundEntry,
} from './bridgeBlob.ts';
import { collectNodeRepositoryDiagnostics } from './edgeNodeProbe.ts';
import { auditOutboundSecurity, parseOutboundInput } from './outboundAnalyzer.ts';
import { compileIosTierExportConfig } from './singboxCompiler.ts';
import { rebuildNodesSnapshot } from './snapshot.ts';
import {
  listActiveDomesticRelaysFromTurso,
  upsertDomesticRelayInTurso,
} from './turso.ts';
import type { Env } from './types.ts';
import {
  collectActivePanelExtraNodes,
  computeNodePipelineFunnel,
  mergePanelOutboundsIntoSingboxConfig,
} from './unifiedNodes.ts';
import {
  flushNodeAndSubCachesUpstash,
  getSubCacheEpochRedis,
  getUpstashCredentials,
  upstashDel,
  upstashGetJson,
  upstashSetJson,
} from './upstash.ts';
import {
  getCachedActiveNodesPool,
  invalidateNodesCache,
  UPSTASH_CACHE_KEY_ACTIVE_NODES,
} from './workerCache.ts';

const PANEL_DONATE_TTL_SEC = 600; // 10 minutes
export const ADMIN_ONLY_ERROR_TEXT = '⛔ دسترسی فقط برای مدیر سیستم مجاز است.';

interface PanelDonateWizardState {
  step: 'await_url' | 'await_username' | 'await_secret' | 'await_relay_uri';
  baseUrl?: string;
  username?: string;
  updatedAt: number;
}

const memoryWizardFallback = new Map<number, { state: PanelDonateWizardState; expiresAt: number }>();

export function resetTelegramPanelFlowStateForTests(): void {
  memoryWizardFallback.clear();
}

export function hasActivePanelDonateWizardInMemoryForTests(telegramId: number): boolean {
  const mem = memoryWizardFallback.get(telegramId);
  return Boolean(mem && mem.expiresAt > Date.now());
}

/**
 * Parses `ADMIN_TG_IDS` (comma-separated numeric Telegram user IDs).
 * When `ADMIN_TG_IDS` is explicitly configured on `env`, it is authoritative (fail-closed if empty).
 * If `ADMIN_TG_IDS` is undefined, falls back to existing super-admin env secrets.
 */
export function parseAdminTgIds(env: Env): number[] {
  if (typeof env.ADMIN_TG_IDS === 'string') {
    const ids = env.ADMIN_TG_IDS.split(',')
      .map((part) => part.trim())
      .filter((part) => /^\d+$/.test(part))
      .map((part) => Number(part))
      .filter((n) => Number.isSafeInteger(n) && n > 0);
    return Array.from(new Set(ids));
  }
  return getSuperAdminTelegramIds(env);
}

/**
 * Strict fail-closed admin check against `ADMIN_TG_IDS` (or legacy super-admin env secrets).
 */
export function isAdmin(env: Env, userId: number): boolean {
  if (!Number.isSafeInteger(userId) || userId <= 0) return false;
  return parseAdminTgIds(env).includes(userId);
}

function wizardRedisKey(telegramId: number): string {
  return `tg:panel_donate:${telegramId}`;
}

async function getWizardState(env: Env, telegramId: number): Promise<PanelDonateWizardState | null> {
  const fromRedis = await upstashGetJson<PanelDonateWizardState>(env, wizardRedisKey(telegramId));
  if (fromRedis) return fromRedis;
  const mem = memoryWizardFallback.get(telegramId);
  if (!mem) return null;
  if (mem.expiresAt <= Date.now()) {
    memoryWizardFallback.delete(telegramId);
    return null;
  }
  return mem.state;
}

async function setWizardState(
  env: Env,
  telegramId: number,
  state: PanelDonateWizardState
): Promise<void> {
  memoryWizardFallback.set(telegramId, {
    state,
    expiresAt: Date.now() + PANEL_DONATE_TTL_SEC * 1000,
  });
  await upstashSetJson(env, wizardRedisKey(telegramId), state, PANEL_DONATE_TTL_SEC);
}

async function clearWizardState(env: Env, telegramId: number): Promise<void> {
  memoryWizardFallback.delete(telegramId);
  await upstashDel(env, wizardRedisKey(telegramId));
}

function escapeTelegramHtml(input: string): string {
  return String(input || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function formatGigabytes(bytes: number): string {
  const gb = Math.max(0, Number(bytes) || 0) / GIB_BYTES;
  return `${gb.toFixed(2)} GB`;
}

export interface TelegramPanelFlowDeps {
  sendMessage: (
    chatId: number,
    text: string,
    replyMarkup?: Record<string, unknown>
  ) => Promise<void>;
  deleteMessage: (chatId: number, messageId: number) => Promise<boolean>;
  sendPhoto?: (
    chatId: number,
    pngBytes: Uint8Array,
    caption?: string
  ) => Promise<boolean>;
}

async function startPanelDonateWizard(
  env: Env,
  chatId: number,
  telegramId: number,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  await setWizardState(env, telegramId, {
    step: 'await_url',
    updatedAt: Date.now(),
  });
  await deps.sendMessage(
    chatId,
    `🖥 <b>اهدای پنل مدیریت VPN (PasarGuard / 3x-ui / Marzban / Hiddify)</b>\n\n` +
      `🔒 <b>تضمین عدم تغییر کانفیگ:</b> SentraVPN هرگز پروتکل‌ها، اینباندها یا تنظیمات Xray/sing-box سرور شما را تغییر، حذف یا ریستارت نمی‌کند.\n\n` +
      `1️⃣ لطفاً <b>آدرس کامل پنل (Panel URL)</b> یا <b>لینک ادمین Hiddify</b> را ارسال کنید:\n` +
      `مثال: <code>https://panel.example.com:2053/subpath</code>\n` +
      `برای لغو: /cancel`
  );
}

async function sendAdminPanelsList(
  env: Env,
  chatId: number,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  const panels = await listDonatedPanels(env);
  if (panels.length === 0) {
    await deps.sendMessage(
      chatId,
      `📭 هنوز هیچ پنل اهدایی ثبت نشده است.\nبرای اتصال پنل جدید دستور /donate_panel را ارسال کنید.`,
      {
        inline_keyboard: [[{ text: '➕ اهدای پنل جدید', callback_data: 'panel_mgr:donate' }]],
      }
    );
    return;
  }

  const lines = panels.map((p, idx) => {
    let protoLabel = '—';
    try {
      const parsed = JSON.parse(p.detected_inbounds_json || '[]') as Array<{ protocol?: string }>;
      const unique = Array.from(
        new Set(parsed.map((i) => String(i.protocol || '').toUpperCase()).filter(Boolean))
      );
      if (unique.length > 0) protoLabel = unique.join(', ');
    } catch {
      // ignore
    }
    const badge = p.status === 'active' ? '🟢 فعال' : p.status === 'paused' ? '🟡 متوقف' : '🔴 خطا';
    return (
      `${idx + 1}. <b>#${p.id} ${escapeTelegramHtml(p.panel_type.toUpperCase())}</b> — ${badge}\n` +
      `   🌐 <code>${escapeTelegramHtml(p.base_url)}</code>\n` +
      `   🔌 پروتکل‌ها: ${escapeTelegramHtml(protoLabel)} | 👥 کاربران فعال: <b>${p.active_users_count}</b>`
    );
  });

  const keyboard: Array<Array<{ text: string; callback_data: string }>> = panels
    .slice(0, 10)
    .map((p) => [
      {
        text: `🗑 حذف پنل #${p.id} (${p.panel_type.toUpperCase()})`,
        callback_data: `panel_mgr:delete:${p.id}`,
      },
    ]);
  keyboard.push([
    { text: '➕ اهدای پنل جدید', callback_data: 'panel_mgr:donate' },
    { text: '📊 آمار مصرف', callback_data: 'panel_mgr:usage' },
  ]);

  await deps.sendMessage(
    chatId,
    `🖥 <b>پنل‌های اهدایی (${panels.length})</b>\n\n${lines.join('\n\n')}`,
    { inline_keyboard: keyboard }
  );
}

async function sendAdminUsageStats(
  env: Env,
  chatId: number,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  const summary = await computeAdminUsageSummary(env);
  const tierLines = summary.by_tier.map(
    (t) =>
      `• <b>${escapeTelegramHtml(t.tier_slug)}</b>: ${formatGigabytes(t.total_bytes)} / ${formatGigabytes(t.quota_bytes)} (${t.accounts_count} کاربر)`
  );
  const panelLines = summary.by_panel.map(
    (p) =>
      `• #${p.panel_id} (${escapeTelegramHtml(p.panel_type)}): ${formatGigabytes(p.total_bytes)} • ${p.accounts_count} حساب`
  );

  await deps.sendMessage(
    chatId,
    `📊 <b>آمار مصرف لحظه‌ای ترافیک (همه کلاینت‌ها)</b>\n\n` +
      `📦 <b>کل مصرف:</b> ${formatGigabytes(summary.total_used_bytes)} (⬆️ ${formatGigabytes(summary.total_upload_bytes)} | ⬇️ ${formatGigabytes(summary.total_download_bytes)})\n` +
      `🖥 <b>پنل‌های فعال:</b> ${summary.active_panels_count} | 👥 <b>حساب‌های فعال:</b> ${summary.active_accounts_count} | 🚫 <b>اتمام حجم:</b> ${summary.quota_exceeded_count}\n\n` +
      `🏷 <b>بر اساس بخش مصرف:</b>\n${tierLines.join('\n')}\n\n` +
      `🌐 <b>بر اساس پنل:</b>\n${panelLines.length > 0 ? panelLines.join('\n') : '• پنلی ثبت نشده است.'}`
  );
}

const SELF_CHECK_META_TYPES = new Set(['selector', 'urltest', 'direct', 'block', 'dns']);

function maskConnectCode(code: string): string {
  const clean = code.trim();
  if (clean.length <= 4) return '****';
  return `${clean.slice(0, 2)}****${clean.slice(-2)}`;
}

async function parseSelfCheckNodeCount(resp: Response): Promise<number> {
  try {
    const text = await resp.clone().text();
    const trimmed = text.trim();
    if (!trimmed) return 0;
    const ct = (resp.headers.get('Content-Type') || '').toLowerCase();
    if (ct.includes('json') || trimmed.startsWith('{') || trimmed.startsWith('[')) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (Array.isArray(parsed)) return parsed.length;
      if (parsed && typeof parsed === 'object') {
        const obj = parsed as Record<string, unknown>;
        if (Array.isArray(obj.nodes)) return obj.nodes.length;
        if (Array.isArray(obj.outbounds)) {
          return obj.outbounds.filter((ob) => {
            if (!ob || typeof ob !== 'object') return false;
            const t = String((ob as Record<string, unknown>).type || '').trim().toLowerCase();
            return Boolean(t) && !SELF_CHECK_META_TYPES.has(t);
          }).length;
        }
      }
      return 0;
    }
    const headerCnt = resp.headers.get('X-Sentra-Nodes-Count');
    if (headerCnt && /^\d+$/.test(headerCnt.trim())) return Number(headerCnt.trim());
    return trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
  } catch {
    return 0;
  }
}

interface LiveRouteCheckLine {
  label: string;
  status: number;
  xCache: string;
  etag: string;
  subV: string;
  nodesCount: number;
}

async function runLiveHttpSelfCheck(
  env: Env,
  fallbackSubV: string
): Promise<LiveRouteCheckLine[]> {
  const origin = (() => {
    const raw = (env.PUBLIC_BASE_URL || '').trim();
    try {
      if (raw) return new URL(raw).origin;
    } catch {
      // ignore invalid PUBLIC_BASE_URL
    }
    return 'https://pol.cyberservice.sbs';
  })();

  let sampleCode: string | null = null;
  try {
    const row = await env.DB.prepare(
      `SELECT s.connect_code
       FROM subscriptions s
       JOIN users u ON u.id = s.user_id
       WHERE s.status = 'active'
         AND u.status = 'active'
         AND s.connect_code IS NOT NULL
         AND LENGTH(TRIM(s.connect_code)) = 8
       ORDER BY s.id DESC
       LIMIT 1`
    ).first<{ connect_code: string }>();
    if (row?.connect_code && /^\d{8}$/.test(row.connect_code.trim())) {
      sampleCode = row.connect_code.trim();
    }
  } catch {
    sampleCode = null;
  }

  let routeRequestFn: (request: Request, env: Env, ctx?: ExecutionContext) => Promise<Response>;
  try {
    const mod = await import('./routes.ts');
    routeRequestFn = mod.routeRequest;
  } catch {
    return [];
  }

  const probes: Array<{ label: string; request: Request }> = [
    {
      label: 'GET /nodes (App)',
      request: new Request(`${origin}/nodes`, {
        method: 'GET',
        headers: {
          'User-Agent': 'SentraVPN/1.0 (Windows)',
          'X-Sentra-Client': 'windows',
          'CF-Connecting-IP': '127.0.0.10',
        },
      }),
    },
    ...(sampleCode
      ? [
          {
            label: `GET /v1/nodes (${maskConnectCode(sampleCode)})`,
            request: new Request(`${origin}/v1/nodes`, {
              method: 'GET',
              headers: {
                Authorization: `Bearer ${sampleCode}`,
                'User-Agent': 'SentraVPN/1.0 (Android)',
                'X-Sentra-Client': 'android',
                'CF-Connecting-IP': '127.0.0.11',
              },
            }),
          },
        ]
      : []),
    {
      label: 'GET /sub (Hiddify, no code)',
      request: new Request(`${origin}/sub`, {
        method: 'GET',
        headers: {
          'User-Agent': 'HiddifyNext/2.5.7',
          'CF-Connecting-IP': '127.0.0.12',
        },
      }),
    },
    ...(sampleCode
      ? [
          {
            label: `GET /sub/${maskConnectCode(sampleCode)} (Hiddify)`,
            request: new Request(`${origin}/sub/${sampleCode}`, {
              method: 'GET',
              headers: {
                'User-Agent': 'HiddifyNext/2.5.7',
                'CF-Connecting-IP': '127.0.0.13',
              },
            }),
          },
        ]
      : []),
  ];

  const results: LiveRouteCheckLine[] = [];
  for (const probe of probes) {
    try {
      const resp = await routeRequestFn(probe.request, env);
      const nodesCount = resp.status === 200 ? await parseSelfCheckNodeCount(resp) : 0;
      results.push({
        label: probe.label,
        status: resp.status,
        xCache:
          resp.headers.get('X-Sentra-Cache') ||
          resp.headers.get('X-Cache') ||
          resp.headers.get('X-Sentra-Sub-Cache') ||
          'none',
        etag: resp.headers.get('ETag') || 'none',
        subV: resp.headers.get('X-Sentra-Sub-Version') || fallbackSubV || 'v1',
        nodesCount,
      });
    } catch {
      results.push({
        label: probe.label,
        status: 500,
        xCache: 'ERROR',
        etag: 'none',
        subV: fallbackSubV || 'v1',
        nodesCount: 0,
      });
    }
  }
  return results;
}

async function sendAdminDebugNodes(
  env: Env,
  chatId: number,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  const [diag, panelExtra, funnel] = await Promise.all([
    collectNodeRepositoryDiagnostics(env),
    collectActivePanelExtraNodes(env).catch(() => ({ uris: [], outbounds: [] })),
    computeNodePipelineFunnel(env).catch(() => null),
  ]);

  let redisStatus = 'غیرفعال';
  let redisNodesCount = 0;
  let subEpoch = '0';
  let pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, Date.now(), env).catch(() => null);

  if (getUpstashCredentials(env)) {
    try {
      const [cachedPool, epoch] = await Promise.all([
        upstashGetJson<{ donated?: unknown[]; core?: unknown[] }>(
          env,
          UPSTASH_CACHE_KEY_ACTIVE_NODES
        ),
        getSubCacheEpochRedis(env),
      ]);
      subEpoch = epoch || '0';
      if (cachedPool) {
        redisNodesCount =
          (Array.isArray(cachedPool.donated) ? cachedPool.donated.length : 0) +
          (Array.isArray(cachedPool.core) ? cachedPool.core.length : 0);
      }

      // Self-heal stale under-populated Redis cache when fresh DB pool has different count
      if (funnel && cachedPool && redisNodesCount !== funnel.written_to_upstash && funnel.written_to_upstash > 0) {
        pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, Date.now(), env, {
          forceRefresh: true,
        }).catch(() => pool);
        const refreshedEpoch = await getSubCacheEpochRedis(env).catch(() => subEpoch);
        subEpoch = refreshedEpoch || subEpoch;
        const freshCount = pool ? pool.donated.length + pool.core.length : funnel.written_to_upstash;
        redisStatus = `متصل (به‌روزرسانی شد: ${redisNodesCount}→${freshCount} نود در کش)`;
      } else if (cachedPool) {
        redisStatus = `متصل (${redisNodesCount} نود در کش)`;
      } else {
        redisStatus = 'متصل (کش خالی / تازه‌سازی خودکار)';
      }
    } catch {
      redisStatus = 'خطا در اتصال Redis';
    }
  }

  let sampleOutbounds: Array<{ tag: string; type: string }> = [];
  if (pool) {
    const compiled = compileIosTierExportConfig(pool.core, pool.donated, { tier: 'lite' });
    const merged = mergePanelOutboundsIntoSingboxConfig(
      compiled.config,
      panelExtra.outbounds,
      compiled.nodeCount
    );
    const allOutbounds = Array.isArray(merged.config.outbounds)
      ? (merged.config.outbounds as Array<Record<string, unknown>>)
      : [];
    sampleOutbounds = allOutbounds
      .filter((ob) => {
        const t = String(ob.type || '').toLowerCase();
        return Boolean(t) && t !== 'selector' && t !== 'urltest' && t !== 'direct' && t !== 'block' && t !== 'dns';
      })
      .map((ob) => ({
        tag: String(ob.tag || 'node').slice(0, 48),
        type: String(ob.type || 'unknown').toLowerCase(),
      }));
  }

  const effectiveTurso =
    funnel && funnel.turso_raw_nodes > diag.turso.total
      ? funnel.turso_stats
      : diag.turso;
  const tursoSummary = diag.turso.configured || Boolean(funnel?.turso_configured)
    ? `کل: <b>${effectiveTurso.total}</b> | فعال: <b>${effectiveTurso.active}</b> | در انتظار: <b>${effectiveTurso.pending}</b> | آفلاین: <b>${effectiveTurso.offline}</b>`
    : 'تنظیم‌نشده';

  const sampleLines =
    sampleOutbounds.length > 0
      ? sampleOutbounds
          .slice(0, 5)
          .map((o, i) => `  ${i + 1}. <code>${escapeTelegramHtml(o.tag)}</code> (${escapeTelegramHtml(o.type)})`)
          .join('\n')
      : '  • هیچ اوتباند فعالی برای خروجی وجود ندارد.';

  let funnelSection = '';
  if (funnel) {
    const skipEntries = Object.entries(funnel.formatter_skip_reasons);
    const skipSummary =
      skipEntries.length > 0
        ? skipEntries.map(([k, v]) => `${k}=${v}`).join(', ')
        : 'none';

    const singboxDropEntries = Object.entries(funnel.dropped_by_singbox_parse_or_validation);
    const singboxDropSummary =
      singboxDropEntries.length > 0
        ? singboxDropEntries.map(([k, v]) => `${k}=${v}`).join('; ')
        : 'none';

    const rejectionBlock: string[] = [];
    if (funnel.after_status_and_staleness_filter === 0 && funnel.raw_db_nodes > 0) {
      const reasons = [
        ...funnel.status_staleness_rejection_reasons,
        ...(funnel.edge_probe_summary?.failureReasons || []),
      ];
      rejectionBlock.push(
        `⚠️ <b>علت ریزش کامل نودها:</b> <code>${escapeTelegramHtml(
          reasons.length > 0 ? reasons.join(', ') : 'unknown_filter_drop'
        )}</code>`
      );
    } else if (funnel.status_staleness_rejection_reasons.length > 0) {
      rejectionBlock.push(
        `ℹ️ <b>فیلتر وضعیت/تاریخ:</b> <code>${escapeTelegramHtml(
          funnel.status_staleness_rejection_reasons.join(', ')
        )}</code>`
      );
    }

    funnelSection =
      `\n\n🔬 <b>قیف مرحله‌به‌مرحله نودها (Pipeline Funnel):</b>\n` +
      `• <code>active_in_d1</code>: <b>${funnel.active_in_d1}</b>\n` +
      (funnel.dropped_by_quarantine > 0
        ? `• <code>dropped_by_quarantine</code>: <b>${funnel.dropped_by_quarantine}</b>\n`
        : '') +
      (funnel.dropped_by_turso_override > 0
        ? `• <code>dropped_by_turso_override</code>: <b>${funnel.dropped_by_turso_override}</b>\n`
        : '') +
      (funnel.kept_d1_over_stale_turso > 0
        ? `• <code>kept_d1_over_stale_turso</code>: <b>${funnel.kept_d1_over_stale_turso}</b>\n`
        : '') +
      (funnel.stale_fallback_kept > 0
        ? `• <code>stale_fallback_kept</code>: <b>${funnel.stale_fallback_kept}</b> (${escapeTelegramHtml(`fresh<=${funnel.fresh_window_minutes}m`)})\n`
        : '') +
      `• <code>dropped_by_dedup_or_country_cap</code>: <b>${funnel.dropped_by_dedup_or_country_cap}</b>\n` +
      `• <code>dropped_by_tier_or_category</code>: <b>${funnel.dropped_by_tier_or_category}</b>\n` +
      `• <code>dropped_by_core_or_health_score</code>: <b>${funnel.dropped_by_core_or_health_score}</b>\n` +
      `• <code>dropped_by_singbox_parse_or_validation</code>: <code>${escapeTelegramHtml(singboxDropSummary)}</code>\n` +
      `• <code>written_to_upstash</code>: <b>${funnel.written_to_upstash}</b>\n` +
      `• <code>raw_db_nodes</code>: <b>${funnel.raw_db_nodes}</b> (D1: ${funnel.d1_raw_nodes}, Turso: ${funnel.turso_raw_nodes}, Core: ${funnel.core_active_nodes})\n` +
      `• <code>after_harvester_toggle</code>: <b>${funnel.after_harvester_toggle}</b> (harvester=${funnel.harvester_enabled ? 'on' : 'off'})\n` +
      `• <code>after_status_and_staleness_filter</code>: <b>${funnel.after_status_and_staleness_filter}</b>\n` +
      `• <code>after_tier_and_category_filter</code>: <b>${funnel.after_tier_and_category_filter}</b>\n` +
      `• <code>after_formatter_validation</code>: <b>${funnel.after_formatter_validation}</b> (skips: <code>${escapeTelegramHtml(skipSummary)}</code>)\n` +
      `• <code>final_served_to_app</code>: <b>${funnel.final_served_to_app}</b>\n` +
      `• <code>final_served_to_hiddify</code>: <b>${funnel.final_served_to_hiddify}</b>` +
      (rejectionBlock.length > 0 ? `\n${rejectionBlock.join('\n')}` : '');
  }

  const liveChecks = await runLiveHttpSelfCheck(env, subEpoch).catch(() => []);
  const liveSection =
    liveChecks.length > 0
      ? `\n\n🌐 <b>بررسی زنده HTTP (Live Self-Check):</b>\n` +
        liveChecks
          .map(
            (c) =>
              `• <code>${escapeTelegramHtml(c.label)}</code>: HTTP <b>${c.status}</b> | nodes=<b>${c.nodesCount}</b> | <code>X-Cache=${escapeTelegramHtml(c.xCache)}</code> | <code>sub_v=${escapeTelegramHtml(c.subV)}</code> | <code>ETag=${escapeTelegramHtml(c.etag.slice(0, 32))}</code>`
          )
          .join('\n')
      : '';

  await deps.sendMessage(
    chatId,
    `🧪 <b>وضعیت تشخیصی مخزن نودها و سابسکریپشن (/debug_nodes)</b>\n\n` +
      `🗄 <b>D1 (donated_outbounds):</b> کل: <b>${diag.d1.total}</b> | فعال: <b>${diag.d1.active}</b> | در انتظار: <b>${diag.d1.pending}</b> | آفلاین: <b>${diag.d1.offline}</b> | Core فعال: <b>${diag.d1.coreActive}</b>\n` +
      `🛰 <b>Turso (harvested_nodes):</b> ${tursoSummary}\n` +
      `🖥 <b>پنل‌های اهدایی (donated_panels):</b> <b>${diag.panelsActive}</b> فعال از <b>${diag.panelsTotal}</b> (نودهای پنل: <b>${panelExtra.outbounds.length}</b>)\n` +
      `⚡ <b>Upstash Redis:</b> ${escapeTelegramHtml(redisStatus)} | <code>sub_v=${escapeTelegramHtml(subEpoch)}</code>\n` +
      `📦 <b>نمونه خروجی Hiddify / sing-box (${sampleOutbounds.length} اوتباند):</b>\n${sampleLines}` +
      funnelSection +
      liveSection
  );
}

function safeParseJsonObj(raw?: string | null): Record<string, unknown> | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // ignore
  }
  return null;
}

async function processAddRelayInput(
  env: Env,
  chatId: number,
  rawText: string,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  const cleaned = rawText.replace(/^\/add_relay(?:@[A-Za-z0-9_]+)?\s*/i, '').trim();
  const lines = cleaned
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  if (lines.length === 0) {
    await deps.sendMessage(
      chatId,
      `🇮🇷 <b>افزودن رله داخلی (Domestic Transit Relay)</b>\n\n` +
        `این رله‌ها <b>فقط برای عبور ترافیک زنجیره‌ای (detour)</b> استفاده می‌شوند و هرگز در استخر خروجی عادی قرار نمی‌گیرند.\n\n` +
        `لطفاً لینک کانفیگ (<code>vless://</code>, <code>trojan://</code>, <code>vmess://</code>, <code>ss://</code>) را ارسال کنید:\n` +
        `برای لغو: /cancel`
    );
    return;
  }

  let savedCount = 0;
  const errors: string[] = [];
  const savedTags: string[] = [];

  for (const line of lines.slice(0, 10)) {
    const firstSpace = line.search(/\s+/);
    const uri = firstSpace > 0 ? line.slice(0, firstSpace).trim() : line;
    const customLabel = firstSpace > 0 ? line.slice(firstSpace + 1).trim() : '';

    try {
      const parsed = await parseOutboundInput(uri, { bypassConditions: true });
      const audit = auditOutboundSecurity(parsed.protocol, parsed.config_json, {
        bypassConditions: true,
      });
      if (!audit.passed) {
        errors.push(`• ${escapeTelegramHtml(uri.slice(0, 32))}...: ${escapeTelegramHtml(audit.reason || 'ناامن')}`);
        continue;
      }

      const tag = customLabel || parsed.tag || `IR-Relay-${parsed.server_address}`;
      const inserted = await upsertDomesticRelayInTurso(env, {
        tag,
        protocol: parsed.protocol,
        server_address: parsed.server_address,
        server_port: parsed.server_port,
        config_json: JSON.stringify(parsed.config_json),
        compiled_outbound_json: parsed.compiled_outbound_json,
        raw_link: parsed.raw_link,
        country_code: 'IR',
      });

      if (!inserted) {
        errors.push('• ذخیره در Turso ناموفق بود (TURSO_DATABASE_URL / TURSO_AUTH_TOKEN بررسی شود).');
        continue;
      }
      savedCount += 1;
      savedTags.push(`${inserted.tag} (${inserted.server_address}:${inserted.server_port})`);
    } catch (err) {
      errors.push(
        `• ${escapeTelegramHtml(err instanceof Error ? err.message : 'لینک رله نامعتبر است')}`
      );
    }
  }

  if (savedCount > 0) {
    await deps.sendMessage(
      chatId,
      `✅ <b>${savedCount} رله داخلی (Transit Only) با موفقیت ثبت شد!</b>\n\n` +
        `🔗 <b>رله‌های ثبت‌شده:</b>\n${savedTags.map((t) => `• <code>${escapeTelegramHtml(t)}</code>`).join('\n')}\n` +
        (errors.length > 0 ? `\n⚠️ موارد رد شده:\n${errors.join('\n')}` : '') +
        `\n\n🔒 وضعیت: <code>is_transit_only = 1</code> (جدا از نودهای خروجی عمومی)`
    );
  } else {
    await deps.sendMessage(
      chatId,
      `❌ هیچ رله داخلی معتبری ثبت نشد.\n\n${errors.join('\n') || 'فرمت ورودی نامعتبر است.'}`
    );
  }
}

async function sendAdminExportBridge(
  env: Env,
  chatId: number,
  deps: TelegramPanelFlowDeps
): Promise<void> {
  const privateKey = String(env.BRIDGE_SIGNING_PRIVATE_KEY || '').trim();
  if (!privateKey) {
    await deps.sendMessage(
      chatId,
      `⚠️ کلید امضای <code>BRIDGE_SIGNING_PRIVATE_KEY</code> در تنظیمات Cloudflare Worker تعریف نشده است.`
    );
    return;
  }

  const [relaysRows, pool, panelExtra] = await Promise.all([
    listActiveDomesticRelaysFromTurso(env, 4).catch(() => []),
    getCachedActiveNodesPool(env.DB, env.SENTRA_KV, Date.now(), env).catch(() => null),
    collectActivePanelExtraNodes(env, 2).catch(() => ({ uris: [], outbounds: [] })),
  ]);

  const relays: BridgeOutboundEntry[] = relaysRows.slice(0, 3).map((r, idx) => ({
    tag: `domestic-relay-${idx}`,
    protocol: r.protocol,
    server: r.server_address,
    port: r.server_port,
    uri: r.raw_link || undefined,
    outbound: safeParseJsonObj(r.compiled_outbound_json || r.config_json) || undefined,
  }));

  const nodes: BridgeOutboundEntry[] = [];
  if (pool) {
    for (const row of pool.donated.slice(0, 5)) {
      const ob = safeParseJsonObj(row.compiled_outbound_json || row.config_json);
      if (!row.server_address || row.server_address === '127.0.0.1') continue;
      nodes.push({
        tag: row.tag || `node-${nodes.length + 1}`,
        protocol: row.protocol,
        server: row.server_address,
        port: row.server_port,
        uri: row.raw_link || undefined,
        outbound: ob || undefined,
      });
    }
    for (const core of pool.core.slice(0, 3)) {
      if (!core.server_address || core.server_address === '127.0.0.1') continue;
      nodes.push({
        tag: core.tag || `core-${nodes.length + 1}`,
        protocol: core.protocol,
        server: core.server_address,
        port: core.server_port,
      });
    }
  }
  for (let i = 0; i < panelExtra.outbounds.length && nodes.length < 6; i += 1) {
    const ob = panelExtra.outbounds[i];
    const server = String(ob.server || '').trim();
    const port = Number(ob.server_port || 0);
    const proto = String(ob.type || '').trim();
    if (!server || server === '127.0.0.1' || !proto || port <= 0) continue;
    nodes.push({
      tag: String(ob.tag || `panel-${i + 1}`),
      protocol: proto,
      server,
      port,
      uri: panelExtra.uris[i] || undefined,
      outbound: ob,
    });
  }

  if (relays.length === 0 && nodes.length === 0) {
    await deps.sendMessage(
      chatId,
      `⚠️ هیچ رله داخلی یا نود فعال خروجی برای ساخت بسته آفلاین یافت نشد.`
    );
    return;
  }

  const signed = await buildAndSignBridgeBlob(
    {
      relays,
      nodes,
      ttlSeconds: 7 * 24 * 60 * 60,
    },
    privateKey
  );

  const expiresIso = new Date(signed.payload.expires_at * 1000).toISOString().slice(0, 10);
  await deps.sendMessage(
    chatId,
    `📦 <b>بسته اتصال آفلاین امضاشده (Ed25519 Bridge Blob)</b>\n\n` +
      `🛡 <b>رله‌های داخلی:</b> ${signed.payload.relays.length} | 🌐 <b>نودهای خروجی:</b> ${signed.payload.nodes.length}\n` +
      `📏 <b>اندازه کد:</b> ${signed.byteLength} بایت | 📅 <b>انقضا:</b> <code>${expiresIso}</code>\n\n` +
      `کد زیر را کپی کرده یا در رکورد DNS TXT با نام <code>_bridge.&lt;domain&gt;</code> منتشر کنید:\n\n` +
      `<code>${escapeTelegramHtml(signed.blob)}</code>`
  );

  if (deps.sendPhoto) {
    try {
      const pngBytes = await renderQrPngBytes(signed.blob, { scale: 5, quietZone: 4 });
      await deps.sendPhoto(
        chatId,
        pngBytes,
        `📱 QR کد اتصال آفلاین SentraVPN (${signed.payload.nodes.length} نود • اعتبار تا ${expiresIso})`
      );
    } catch {
      // Non-fatal if QR payload exceeds matrix capacity or Telegram rejects image
    }
  }
}

/**
 * Handles `/donate_panel`, `/my_panels`, `/get_sub`, `/usage_stats`, `/debug_nodes`,
 * `/export_bridge`, `/add_relay`, and active wizard steps. Returns `true` if the message was consumed.
 */
export async function tryHandleTelegramPanelCommandOrState(params: {
  env: Env;
  chatId: number;
  telegramId: number;
  messageId: number;
  text: string;
  isAdmin?: boolean;
  deps: TelegramPanelFlowDeps;
}): Promise<boolean> {
  const { env, chatId, telegramId, messageId, text, deps } = params;
  const trimmed = text.trim();
  const cmd = trimmed.split(/\s+/)[0].replace(/@[A-Za-z0-9_]+$/, '').toLowerCase();
  const allowedAdmin = isAdmin(env, telegramId);

  // 1. /get_sub — OPEN TO ALL REGULAR USERS
  if (cmd === '/get_sub') {
    const tiers = await listUsageTiers(env);
    const tierIcons: Record<UsageTierSlug, string> = {
      browsing: '🌐',
      gaming: '🎮',
      download: '⚡',
      general: '📦',
    };
    const inlineKeyboard = tiers.map((tier) => [
      {
        text: `${tierIcons[tier.slug] || '🔹'} ${tier.display_name} (${tier.quota_gb} GB • ۳ دستگاه)`,
        callback_data: `get_sub_tier:${tier.slug}`,
      },
    ]);

    await deps.sendMessage(
      chatId,
      `🎟 <b>دریافت اشتراک هوشمند SentraVPN</b>\n\n` +
        `پروفایل مصرف خود را انتخاب کنید تا حساب اختصاصی با سقف <b>۳ دستگاه هم‌زمان</b> و لینک هوشمند <code>/sub</code> برای <b>SentraVPN</b>، <b>Hiddify</b> و <b>sing-box (iOS)</b> صادر شود:`,
      { inline_keyboard: inlineKeyboard }
    );
    return true;
  }

  // 2. Admin-only panel donation, management, offline bridge & node diagnostic commands
  if (
    cmd === '/donate_panel' ||
    cmd === '/my_panels' ||
    cmd === '/usage_stats' ||
    cmd === '/debug_nodes' ||
    cmd === '/export_bridge' ||
    cmd === '/add_relay'
  ) {
    if (!allowedAdmin) {
      // Reject immediately without touching Redis or creating any wizard state
      await deps.sendMessage(chatId, ADMIN_ONLY_ERROR_TEXT);
      return true;
    }

    if (cmd === '/donate_panel') {
      await startPanelDonateWizard(env, chatId, telegramId, deps);
      return true;
    }
    if (cmd === '/my_panels') {
      await sendAdminPanelsList(env, chatId, deps);
      return true;
    }
    if (cmd === '/usage_stats') {
      await sendAdminUsageStats(env, chatId, deps);
      return true;
    }
    if (cmd === '/debug_nodes') {
      await sendAdminDebugNodes(env, chatId, deps);
      return true;
    }
    if (cmd === '/export_bridge') {
      await sendAdminExportBridge(env, chatId, deps);
      return true;
    }
    if (cmd === '/add_relay') {
      const rest = trimmed.replace(/^\/add_relay(?:@[A-Za-z0-9_]+)?\s*/i, '').trim();
      if (!rest) {
        await setWizardState(env, telegramId, {
          step: 'await_relay_uri',
          updatedAt: Date.now(),
        });
      }
      await processAddRelayInput(env, chatId, trimmed, deps);
      return true;
    }
  }

  // Never read or write Redis panel donation wizard state for non-admins
  if (!allowedAdmin) {
    return false;
  }

  // Cancel active panel donation wizard cleanly (admins only)
  if (cmd === '/cancel') {
    const existing = await getWizardState(env, telegramId);
    if (existing) {
      await clearWizardState(env, telegramId);
      await deps.sendMessage(chatId, '❌ فرآیند لغو شد.');
      return true;
    }
    return false;
  }

  // 3. Active stateful wizard (admins only)
  const wizard = await getWizardState(env, telegramId);
  if (!wizard) return false;

  if (wizard.step === 'await_relay_uri') {
    await clearWizardState(env, telegramId);
    await processAddRelayInput(env, chatId, trimmed, deps);
    return true;
  }

  if (wizard.step === 'await_url') {
    // Handle direct full Hiddify Admin URL (`https://domain/{ADMIN_PATH}/{ADMIN_UUID}/...`)
    const parsedHiddify = parseHiddifyAdminUrl(trimmed);
    if (parsedHiddify) {
      // Immediately erase message containing Admin UUID secret
      await deps.deleteMessage(chatId, messageId);
      try {
        const creds: DonatedPanelCredentials = {
          api_key: parsedHiddify.adminUuid,
          admin_path: parsedHiddify.adminPath,
          admin_uuid: parsedHiddify.adminUuid,
        };
        const detected = await detectPanelType(trimmed, creds);
        const vaultKey = resolvePanelVaultKey(env);
        const encrypted = await encryptPanelCredentials(detected.normalizedCreds, vaultKey);
        const saved = await createDonatedPanel(env, {
          panel_type: detected.panelType,
          base_url: detected.normalizedBaseUrl,
          encrypted_credentials: encrypted,
          donor_tg_id: telegramId,
          detected_inbounds_json: JSON.stringify(detected.inbounds),
        });
        await clearWizardState(env, telegramId);
        await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
        await flushNodeAndSubCachesUpstash(env);
        await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null).catch(() => undefined);

        const protoList = Array.from(
          new Set(detected.inbounds.map((i) => i.protocol.toUpperCase()))
        ).join(', ');
        await deps.sendMessage(
          chatId,
          `✅ <b>پنل Hiddify با موفقیت متصل و رمزنگاری شد!</b>\n\n` +
            `🆔 شناسه پنل: <code>#${saved.id}</code>\n` +
            `🔌 پروتکل‌های شناسایی‌شده (فقط خواندنی): <b>${escapeTelegramHtml(protoList || 'VLESS, TROJAN')}</b>\n` +
            `🔐 پیام حاوی کلید ادمین شما بلافاصله حذف و با <b>AES-256-GCM</b> ذخیره شد.`
        );
      } catch (err) {
        await clearWizardState(env, telegramId);
        await deps.sendMessage(
          chatId,
          `❌ اتصال به پنل Hiddify ناموفق بود: ${escapeTelegramHtml(
            redactPanelSecrets(err instanceof Error ? err.message : 'خطای ناشناخته')
          )}`
        );
      }
      return true;
    }

    try {
      const normalized = normalizeDonatedPanelBaseUrl(trimmed);
      await setWizardState(env, telegramId, {
        step: 'await_username',
        baseUrl: normalized,
        updatedAt: Date.now(),
      });
      await deps.sendMessage(
        chatId,
        `✅ آدرس پنل ثبت شد: <code>${escapeTelegramHtml(normalized)}</code>\n\n` +
          `2️⃣ اکنون <b>نام کاربری ادمین (Username)</b> را ارسال کنید:\n` +
          `(اگر فقط از API Key استفاده می‌کنید، کلمه <code>apikey</code> را ارسال کنید)`
      );
    } catch (err) {
      await deps.sendMessage(
        chatId,
        `⚠️ آدرس پنل نامعتبر است: ${escapeTelegramHtml(
          err instanceof Error ? err.message : 'URL نامعتبر'
        )}\nلطفاً یک آدرس معتبر HTTPS ارسال کنید یا /cancel بزنید.`
      );
    }
    return true;
  }

  if (wizard.step === 'await_username') {
    const cleanUser = trimmed.toLowerCase() === 'apikey' || trimmed === '/skip' ? '' : trimmed;
    await setWizardState(env, telegramId, {
      step: 'await_secret',
      baseUrl: wizard.baseUrl,
      username: cleanUser,
      updatedAt: Date.now(),
    });
    await deps.sendMessage(
      chatId,
      `3️⃣ اکنون <b>رمز عبور (Password)</b> یا <b>کلید API</b> پنل را ارسال کنید:\n` +
        `🔒 پیام شما بلافاصله پس از دریافت از تاریخچه چت حذف و با AES-256-GCM رمزنگاری می‌شود.`
    );
    return true;
  }

  if (wizard.step === 'await_secret') {
    // IMMEDIATELY delete user's password/API key message before making any network calls
    await deps.deleteMessage(chatId, messageId);

    const baseUrl = wizard.baseUrl || '';
    const creds: DonatedPanelCredentials = wizard.username
      ? { username: wizard.username, password: trimmed }
      : { api_key: trimmed };

    try {
      const detected = await detectPanelType(baseUrl, creds);
      const vaultKey = resolvePanelVaultKey(env);
      const encrypted = await encryptPanelCredentials(detected.normalizedCreds, vaultKey);
      const saved = await createDonatedPanel(env, {
        panel_type: detected.panelType,
        base_url: detected.normalizedBaseUrl,
        encrypted_credentials: encrypted,
        donor_tg_id: telegramId,
        detected_inbounds_json: JSON.stringify(detected.inbounds),
      });
      await clearWizardState(env, telegramId);
      await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
      await flushNodeAndSubCachesUpstash(env);
      await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null).catch(() => undefined);

      const inboundsSummary =
        detected.inbounds
          .slice(0, 8)
          .map((inb) => `• <code>${escapeTelegramHtml(inb.tag)}</code> (${escapeTelegramHtml(inb.protocol.toUpperCase())})`)
          .join('\n') || '• پروتکل‌های پیش‌فرض پنل';

      await deps.sendMessage(
        chatId,
        `✅ <b>پنل با موفقیت تأیید و ثبت شد!</b>\n\n` +
          `🆔 شناسه: <code>#${saved.id}</code>\n` +
          `🧩 نوع پنل شناسایی‌شده: <b>${escapeTelegramHtml(detected.panelType.toUpperCase())}</b>\n` +
          `🌐 آدرس: <code>${escapeTelegramHtml(detected.normalizedBaseUrl)}</code>\n` +
          `🔌 اینباندهای موجود (بدون هیچ تغییری):\n${inboundsSummary}\n\n` +
          `🔐 اطلاعات ورود شما از چت پاک شد و به‌صورت رمزنگاری‌شده (AES-256-GCM) در خزانه ذخیره گردید.`
      );
    } catch (err) {
      await clearWizardState(env, telegramId);
      await deps.sendMessage(
        chatId,
        `❌ احراز هویت یا شناسایی پنل ناموفق بود.\n` +
          `علت: ${escapeTelegramHtml(
            redactPanelSecrets(err instanceof Error ? err.message : 'خطای ارتباط با پنل')
          )}\n` +
          `لطفاً اطلاعات را بررسی کرده و دوباره /donate_panel را ارسال کنید.`
      );
    }
    return true;
  }

  return false;
}

function isPanelManagementCallback(data: string): boolean {
  return (
    data.startsWith('panel_mgr:') ||
    data.startsWith('panel_donate:') ||
    data === 'donate_panel' ||
    data === 'my_panels' ||
    data === 'usage_stats'
  );
}

/**
 * Handles inline callback queries for:
 * - `/get_sub` tier selection (`get_sub_tier:<slug>`) — open to all regular users
 * - Admin panel management callbacks (`panel_mgr:*`, `panel_donate:*`, etc.) — strictly gated by `isAdmin`
 * Returns `true` if handled.
 */
export async function tryHandleTelegramPanelCallback(params: {
  env: Env;
  chatId: number;
  telegramId: number;
  data: string;
  deps: TelegramPanelFlowDeps;
}): Promise<boolean> {
  const { env, chatId, telegramId, data, deps } = params;

  // 1. Admin-only panel management inline callbacks
  if (isPanelManagementCallback(data)) {
    if (!isAdmin(env, telegramId)) {
      await deps.sendMessage(chatId, ADMIN_ONLY_ERROR_TEXT);
      return true;
    }

    if (data === 'panel_mgr:donate' || data === 'donate_panel') {
      await startPanelDonateWizard(env, chatId, telegramId, deps);
      return true;
    }
    if (data === 'panel_mgr:list' || data === 'my_panels') {
      await sendAdminPanelsList(env, chatId, deps);
      return true;
    }
    if (data === 'panel_mgr:usage' || data === 'usage_stats') {
      await sendAdminUsageStats(env, chatId, deps);
      return true;
    }
    const delMatch = /^panel_mgr:delete:(\d+)$/.exec(data);
    if (delMatch) {
      const panelId = Number(delMatch[1]);
      const deleted = await deleteDonatedPanel(env, panelId);
      if (deleted) {
        await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
        await flushNodeAndSubCachesUpstash(env);
        await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null).catch(() => undefined);
      }
      await deps.sendMessage(
        chatId,
        deleted
          ? `✅ پنل <code>#${panelId}</code> با موفقیت حذف شد.`
          : `⚠️ پنل <code>#${panelId}</code> یافت نشد.`
      );
      return true;
    }
    return true;
  }

  // 2. Public user subscription tier selection (`get_sub_tier:<slug>`)
  if (!data.startsWith('get_sub_tier:')) return false;

  const rawSlug = data.slice('get_sub_tier:'.length).trim().toLowerCase();
  if (!isValidUsageTierSlug(rawSlug)) {
    await deps.sendMessage(chatId, '⚠️ بخش مصرف انتخاب‌شده نامعتبر است.');
    return true;
  }

  try {
    const result = await provisionUserOnBestDonatedPanel(env, {
      sentraUserId: `tg_${telegramId}`,
      tierSlug: rawSlug,
      publicBaseUrl: env.PUBLIC_BASE_URL,
    });
    const usage = buildTierUsageSnapshot(result.account, result.tier);
    const subUrlEscaped = escapeTelegramHtml(result.subUrl);
    const singboxUrlEscaped = escapeTelegramHtml(`${result.subUrl}?format=singbox`);

    await deps.sendMessage(
      chatId,
      `✅ <b>اشتراک هوشمند شما آماده است!</b>\n\n` +
        `🏷 <b>پروفایل:</b> ${escapeTelegramHtml(result.tier.display_name)}\n` +
        `📊 <b>حجم کل:</b> ${formatGigabytes(usage.quota_bytes)} (مصرف‌شده: ${formatGigabytes(usage.used_bytes)})\n` +
        `📱 <b>سقف دستگاه:</b> ${usage.active_devices_count} / ${usage.max_devices} دستگاه هم‌زمان\n` +
        `📅 <b>اعتبار تا:</b> <code>${escapeTelegramHtml(usage.expire_at.slice(0, 10))}</code>\n\n` +
        `🔗 <b>لینک هوشمند اشتراک (SentraVPN / Hiddify / sing-box iOS):</b>\n` +
        `<code>${subUrlEscaped}</code>\n\n` +
        `📘 <b>راهنمای اتصال سریع:</b>\n` +
        `• <b>SentraVPN (ویندوز/اندروید):</b> لینک بالا را در بخش اتصال وارد کنید.\n` +
        `• <b>Hiddify:</b> گزینه New Profile → Add from Clipboard (حجم و روتینگ خودکار اعمال می‌شود).\n` +
        `• <b>sing-box (iOS/macOS):</b> لینک پروفایل ریموت: <code>${singboxUrlEscaped}</code>`
    );
  } catch (err) {
    await deps.sendMessage(
      chatId,
      `⚠️ در حال حاضر امکان صدور اشتراک وجود ندارد: ${escapeTelegramHtml(
        redactPanelSecrets(err instanceof Error ? err.message : 'هیچ پنل فعالی در دسترس نیست')
      )}`
    );
  }
  return true;
}
