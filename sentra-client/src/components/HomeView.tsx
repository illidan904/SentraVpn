import React from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock,
  Copy,
  Crown,
  Download,
  Gamepad2,
  Globe,
  Lock,
  Power,
  ShieldCheck,
  SlidersHorizontal,
  User,
  Wrench,
  Zap,
} from 'lucide-react';
import type {
  ActiveGamingDnsState,
  ActiveServerSelection,
  BootstrapSubscription,
  ConnectionModeId,
  ConnectionModeItem,
  ConnectionStatus,
  RoutingMode,
  TelemetrySnapshot,
} from '../types/sentra';
import { detectNetworkIsp } from '../services/gamingAnalyzer.js';
import { matchIranIsp } from '../../../shared/iranIsps.js';
import { type Language, type TranslationKey, t } from '../i18n/translations';
import {
  computeUsagePercent,
  formatBytes,
  formatDuration,
  formatPing,
  formatRemainingDays,
  formatSpeed,
  getLatencyTier,
  isFreeUnlimitedExpiryPlan,
  resolveSubscriptionQuotas,
} from '../utils/proxyParser';
import { SentraLogo } from './SentraLogo';
import { WorldMapBackdrop } from './WorldMapBackdrop';
import { TrafficHistoryChart } from './TrafficHistoryChart';
import { QuickConnectWidget } from './QuickConnectWidget';
import { SitePingCard } from './SitePingCard';
import { LanShareCard } from './LanShareCard';
import type { TrafficPoint } from '../utils/trafficHistory';
import { isTauriRuntime } from '../services/api';
import { stripProtocolJargon } from '../utils/smartConnect';

interface HomeViewProps {
  lang: Language;
  username?: string;
  subscription?: BootstrapSubscription | null;
  connectCode?: string | null;
  connectionStatus: ConnectionStatus;
  connectionError: string | null;
  selectedMode: ConnectionModeId;
  modes: ConnectionModeItem[];
  activeServer: ActiveServerSelection | null;
  autoMode: boolean;
  autoResolving: boolean;
  telemetry: TelemetrySnapshot;
  sessionSeconds: number;
  isSessionTimerRunning: boolean;
  trafficHistory: TrafficPoint[];
  trafficNowMs: number;
  pingingActive: boolean;
  activeServerTested: boolean;
  onToggleConnect: () => void;
  onSelectMode: (mode: ConnectionModeId) => void;
  onOpenProfiles: () => void;
  onOpenUpgrade: () => void;
  onOpenGaming?: () => void;
  wgGamingEnabled?: boolean;
  activeGamingDns?: ActiveGamingDnsState | null;
  onPingActiveServer: () => void;
  onOpenDiagnostics?: () => void;
  routingMode?: RoutingMode;
  onChangeRoutingMode?: (mode: RoutingMode) => void;
  killSwitch?: boolean;
  onToggleKillSwitch?: (enabled: boolean) => void;
  onOpenOfflineBridge?: (initialTab?: 'offline' | 'lan' | 'dns') => void;
  onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
}

const MODE_DEFINITIONS: Array<{
  id: ConnectionModeId;
  labelKey: TranslationKey;
  icon: React.ComponentType<{ size?: number; className?: string }>;
}> = [
  { id: 'web_browsing', labelKey: 'modeWeb', icon: Globe },
  { id: 'download', labelKey: 'modeDownload', icon: Download },
  { id: 'gaming', labelKey: 'modeGaming', icon: Gamepad2 },
  { id: 'static_ip', labelKey: 'modeStaticIp', icon: ShieldCheck },
];

export const HomeView: React.FC<HomeViewProps> = ({
  lang,
  username,
  subscription,
  connectCode,
  connectionStatus,
  connectionError,
  selectedMode,
  modes,
  activeServer,
  autoMode,
  autoResolving,
  telemetry,
  sessionSeconds,
  isSessionTimerRunning,
  trafficHistory,
  trafficNowMs,
  pingingActive,
  activeServerTested,
  onToggleConnect,
  onSelectMode,
  onOpenProfiles,
  onOpenUpgrade,
  onOpenGaming,
  wgGamingEnabled = false,
  activeGamingDns = null,
  onPingActiveServer,
  onOpenDiagnostics,
  routingMode = 'tunnel',
  onChangeRoutingMode,
  killSwitch = false,
  onToggleKillSwitch,
  onOpenOfflineBridge,
  onShowToast,
  onLogEvent,
}) => {
  const [copiedCode, setCopiedCode] = React.useState(false);
  const [advancedDrawerOpen, setAdvancedDrawerOpen] = React.useState(false);
  const [gamingIspName, setGamingIspName] = React.useState<string | null>(null);
  const [gamingIspAsn, setGamingIspAsn] = React.useState<number | null>(null);
  const [gamingRecommendedPingMs, setGamingRecommendedPingMs] = React.useState<number | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    void detectNetworkIsp('all')
      .then(
        (
          info: {
            asn?: number | null;
            isp_name?: string | null;
            isp?: { asn?: number | null; name_en?: string; name_fa?: string; id?: string } | null;
            recommended_dns?: { avg_ping_ms?: number | null } | null;
          } | null
        ) => {
          if (cancelled || !info) return;
          const asnValue = info.asn ?? info.isp?.asn ?? null;
          const rawIspName = info.isp_name || info.isp?.name_en || '';
          const matched = matchIranIsp({
            asn: asnValue,
            asOrganization: rawIspName,
          });
          if (matched.profile) {
            setGamingIspName(lang === 'fa' ? matched.profile.nameFa : matched.profile.nameEn);
            setGamingIspAsn(matched.asn || matched.profile.asns[0] || null);
          } else if (info.isp?.name_fa || info.isp?.name_en || rawIspName) {
            setGamingIspName(
              lang === 'fa'
                ? info.isp?.name_fa || rawIspName
                : info.isp?.name_en || rawIspName
            );
            setGamingIspAsn(asnValue);
          }
          if (typeof info.recommended_dns?.avg_ping_ms === 'number') {
            setGamingRecommendedPingMs(Math.round(info.recommended_dns.avg_ping_ms));
          }
        }
      )
      .catch(() => {
        // Silent fallback — Home view stays responsive even if ISP probe is unreachable
      });
    return () => {
      cancelled = true;
    };
  }, [lang]);

  const isConnected = connectionStatus === 'connected';
  const isConnecting = connectionStatus === 'connecting' || autoResolving;
  const isRtl = lang === 'fa';
  const ChevronIcon = isRtl ? ChevronLeft : ChevronRight;

  const effectiveConnectCode = subscription?.connect_code ?? connectCode ?? null;
  const formattedConnectCode =
    effectiveConnectCode && /^\d{8}$/.test(effectiveConnectCode.trim())
      ? `${effectiveConnectCode.trim().slice(0, 4)} ${effectiveConnectCode.trim().slice(4)}`
      : effectiveConnectCode || '—';

  const quotas = resolveSubscriptionQuotas(subscription, modes);
  const usedBytes = quotas.totalUsedBytes;
  const limitBytes = quotas.totalLimitBytes;
  const usagePct = computeUsagePercent(usedBytes, limitBytes);
  const remainingBytes = limitBytes > 0 ? Math.max(0, limitBytes - usedBytes) : 0;
  const isFreePlan = isFreeUnlimitedExpiryPlan(subscription?.plan_tier, subscription?.tier);
  const remainingDaysText = subscription
    ? formatRemainingDays(subscription.remaining_days, lang, {
        planTier: subscription.plan_tier,
        tier: subscription.tier,
      })
    : '—';
  const expiryDateShort =
    !isFreePlan && subscription?.expires_at ? String(subscription.expires_at).slice(0, 10) : null;

  const handleCopyConnectCode = async () => {
    if (!effectiveConnectCode) return;
    try {
      await navigator.clipboard.writeText(effectiveConnectCode.trim());
      setCopiedCode(true);
      window.setTimeout(() => setCopiedCode(false), 1800);
    } catch {
      // Clipboard may be restricted in non-secure context
    }
  };

  const modeById = new Map(modes.map((m) => [m.id, m]));

  const statusLabel = isConnected
    ? t(lang, 'statusConnected')
    : autoResolving
    ? t(lang, 'autoTesting')
    : isConnecting
    ? t(lang, 'statusConnecting')
    : connectionStatus === 'error'
    ? t(lang, 'statusError')
    : t(lang, 'statusDisconnected');

  const displayPing = telemetry.ping_ms ?? activeServer?.latency_ms ?? null;
  const pingTier = getLatencyTier(displayPing, activeServerTested);
  const pingColorClass =
    pingTier === 'good'
      ? 'text-emerald-600 dark:text-emerald-400'
      : pingTier === 'fair'
      ? 'text-amber-600 dark:text-amber-400'
      : pingTier === 'poor' || pingTier === 'timeout'
      ? 'text-rose-600 dark:text-rose-400'
      : 'text-slate-600 dark:text-slate-300';

  return (
    <section className="relative flex flex-1 flex-col justify-between overflow-y-auto overflow-x-hidden px-4 md:px-8 py-5 pb-24 md:pb-8 animate-sentra-view">
      <WorldMapBackdrop
        activeCountryCode={activeServer?.country_code}
        isConnected={isConnected}
      />

      {/* Compact Subscription & Network Strip (Matte Obsidian · tabular-nums · Zero Protocol Jargon) */}
      <div className="relative z-10 mx-auto w-full max-w-3xl shrink-0 space-y-3">
        <div
          data-testid="home-subscription-network-strip"
          className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 rounded-xl border border-slate-200/90 dark:border-[#262A34] bg-white/95 dark:bg-[#14161B] px-4 py-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums text-slate-600 dark:text-slate-300">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
              <Clock size={13} strokeWidth={1.5} className="text-emerald-500" />
              <span>{remainingDaysText}</span>
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">|</span>
            <span dir="ltr" className="font-mono text-[11px] text-slate-700 dark:text-slate-300">
              {subscription
                ? limitBytes > 0
                  ? `${formatBytes(usedBytes)} / ${formatBytes(limitBytes)}`
                  : formatBytes(usedBytes)
                : '—'}
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">|</span>
            <span
              data-testid="home-strip-isp"
              className="inline-flex items-center gap-1.5 text-slate-700 dark:text-slate-200"
            >
              <Globe size={13} strokeWidth={1.5} className="text-emerald-500" />
              <span>{gamingIspName || t(lang, 'gamingAdaptiveBadge')}</span>
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">|</span>
            <span
              data-testid="home-strip-latency"
              dir="ltr"
              className={`inline-flex items-center gap-1 font-mono font-semibold ${pingColorClass}`}
            >
              <Activity size={13} strokeWidth={1.5} />
              <span>
                {typeof displayPing === 'number' && displayPing > 0 ? `${displayPing} ms` : '—'}
              </span>
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {onOpenOfflineBridge && (
              <button
                type="button"
                data-testid="home-open-offline-bridge-btn"
                onClick={() => onOpenOfflineBridge('offline')}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50 hover:text-emerald-500 transition-colors duration-75"
              >
                <ShieldCheck size={13} strokeWidth={1.5} />
                <span>{lang === 'fa' ? 'پل اضطراری' : 'Bridge'}</span>
              </button>
            )}
            {onOpenDiagnostics && (
              <button
                type="button"
                data-testid="open-diagnostics-btn"
                onClick={onOpenDiagnostics}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50 hover:text-emerald-500 transition-colors"
              >
                <Wrench size={13} strokeWidth={1.5} />
                <span>{lang === 'fa' ? 'عیب‌یابی هوشمند' : 'Troubleshoot'}</span>
              </button>
            )}
            <button
              type="button"
              data-testid="open-advanced-drawer-btn"
              aria-expanded={advancedDrawerOpen}
              onClick={() => setAdvancedDrawerOpen((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition-colors ${
                advancedDrawerOpen
                  ? 'border-emerald-500/50 bg-emerald-500/10 text-emerald-500'
                  : 'border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] text-slate-700 dark:text-slate-200 hover:border-emerald-500/50'
              }`}
            >
              <SlidersHorizontal size={13} strokeWidth={1.5} />
              <span>{lang === 'fa' ? 'تنظیمات پیشرفته' : 'Advanced Settings'}</span>
            </button>
          </div>
        </div>

        {advancedDrawerOpen && (
          <div
            data-testid="home-advanced-drawer"
            className="rounded-xl border border-slate-200/90 dark:border-[#262A34] bg-white/95 dark:bg-[#14161B] p-4 space-y-3 text-xs"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                <SlidersHorizontal size={14} strokeWidth={1.5} className="text-emerald-500" />
                <span>
                  {lang === 'fa'
                    ? 'تنظیمات پیشرفته مسیریابی و حفاظت'
                    : 'Advanced Routing & Transport Overrides'}
                </span>
              </div>
              {activeServer?.protocol && (
                <span className="font-mono text-[11px] text-slate-400" dir="ltr">
                  {activeServer.protocol.toUpperCase()}
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
              <div className="rounded-lg border border-slate-200/80 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] p-3 space-y-2">
                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                  {lang === 'fa' ? 'حالت هسته / مسیریابی' : 'Transport / Routing Mode'}
                </div>
                <div className="grid grid-cols-3 gap-1">
                  {(['tunnel', 'system_proxy', 'proxy'] as RoutingMode[]).map((rm) => (
                    <button
                      key={rm}
                      type="button"
                      onClick={() => onChangeRoutingMode?.(rm)}
                      className={`rounded-md px-2 py-1.5 text-[11px] font-medium transition-colors ${
                        routingMode === rm
                          ? 'bg-emerald-600 text-white'
                          : 'bg-white dark:bg-[#14161B] text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-[#262A34]'
                      }`}
                    >
                      {rm === 'tunnel' ? 'TUN' : rm === 'system_proxy' ? 'Proxy' : 'Local'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-between gap-3 rounded-lg border border-slate-200/80 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] p-3">
                <div className="min-w-0">
                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                    {t(lang, 'killSwitchTitle')}
                  </div>
                  <div className="text-[10px] text-slate-500 dark:text-slate-400">
                    {lang === 'fa'
                      ? 'مسدودسازی نشت ترافیک هنگام قطع ناگهانی تونل'
                      : 'Block non-tunnel traffic on unexpected drop'}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  dir="ltr"
                  aria-checked={killSwitch}
                  onClick={() => onToggleKillSwitch?.(!killSwitch)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                    killSwitch ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                      killSwitch ? 'translate-x-5' : 'translate-x-0.5'
                    }`}
                  />
                </button>
              </div>
            </div>
          </div>
        )}

        <section
          data-testid="account-hero-card"
          aria-label={t(lang, 'accountHeroTitle')}
          className="rounded-2xl border border-slate-200/90 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 p-4 sm:p-5 shadow-sm space-y-3.5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-emerald-500/12 text-emerald-600 dark:text-emerald-400">
                <User size={20} />
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <h2 className="text-sm sm:text-base font-bold text-slate-900 dark:text-white truncate">
                    {t(lang, 'accountHeroTitle')}
                    {username ? ` · ${username}` : ''}
                  </h2>
                </div>
                <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                  <span className="font-semibold text-slate-800 dark:text-slate-200 capitalize">
                    {subscription?.tier || t(lang, 'syncing')}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{remainingDaysText}</span>
                  {expiryDateShort && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span dir="ltr">{t(lang, 'accountExpiryDate', { date: expiryDateShort })}</span>
                    </>
                  )}
                  {subscription && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>
                        {t(lang, 'devicesRatio', {
                          used: subscription.active_devices_count ?? 0,
                          max: subscription.max_concurrent_devices ?? 0,
                        })}
                      </span>
                    </>
                  )}
                </div>
              </div>
            </div>

            <button
              type="button"
              data-testid="open-upgrade-btn"
              onClick={onOpenUpgrade}
              className="inline-flex min-h-[44px] shrink-0 items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] px-4 py-2 text-xs font-bold text-white shadow-sm shadow-emerald-600/20 transition"
            >
              <Crown size={15} />
              <span>{t(lang, 'upgradeSubscriptionBtn')}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 pt-1">
            {/* 8-Digit Connect Code Box */}
            <div className="sm:col-span-5 flex items-center justify-between gap-2 rounded-xl border border-slate-200/80 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-950/60 px-3.5 py-2.5">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {t(lang, 'accountConnectCodeLabel')}
                </div>
                <div
                  dir="ltr"
                  data-testid="account-connect-code"
                  className="font-mono text-base sm:text-lg font-bold tracking-widest text-slate-900 dark:text-white tabular-nums"
                >
                  {formattedConnectCode}
                </div>
              </div>

              {effectiveConnectCode && (
                <button
                  type="button"
                  onClick={() => void handleCopyConnectCode()}
                  className="inline-flex min-h-[40px] shrink-0 items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50 active:scale-95 transition"
                >
                  {copiedCode ? (
                    <>
                      <Check size={13} className="text-emerald-500" />
                      <span>{t(lang, 'accountCodeCopied')}</span>
                    </>
                  ) : (
                    <>
                      <Copy size={13} />
                      <span>{t(lang, 'accountCopyCode')}</span>
                    </>
                  )}
                </button>
              )}
            </div>

            {/* Unified Quota Bar */}
            <div className="sm:col-span-7 flex flex-col justify-center gap-1.5 rounded-xl border border-slate-200/80 dark:border-slate-800 bg-slate-50/90 dark:bg-slate-950/60 px-3.5 py-2.5">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-700 dark:text-slate-200">
                  {limitBytes > 0
                    ? t(lang, 'accountQuotaRemaining', { remaining: formatBytes(remainingBytes) })
                    : t(lang, 'accountQuotaUnlimited')}
                </span>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums" dir="ltr">
                  {subscription
                    ? limitBytes > 0
                      ? `${formatBytes(usedBytes)} / ${formatBytes(limitBytes)} (${usagePct}%)`
                      : `${formatBytes(usedBytes)} · ${t(lang, 'accountQuotaUnlimited')}`
                    : '—'}
                </span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div
                  className={`h-full w-full origin-left rounded-full transition-transform duration-300 ${
                    usagePct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'
                  }`}
                  style={{
                    transform: `scaleX(${limitBytes > 0 ? Math.max(0, Math.min(1, usagePct / 100)) : 0.2})`,
                  }}
                />
              </div>
            </div>
          </div>
        </section>

        <div className="flex flex-col lg:flex-row lg:items-stretch gap-2.5">
          <div className="lg:flex-1 lg:min-w-[248px] min-w-0">
            <QuickConnectWidget
              lang={lang}
              connectionStatus={connectionStatus}
              autoResolving={autoResolving}
              activeServer={activeServer}
              autoMode={autoMode}
              onToggleConnect={onToggleConnect}
            />
          </div>

          <div
            role="radiogroup"
            aria-label={t(lang, 'connectionModeAria')}
            className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 rounded-2xl border border-slate-200/90 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 p-1.5 lg:shrink-0"
          >
            {MODE_DEFINITIONS.map((m) => {
              const Icon = m.icon;
              const serverInfo = modeById.get(m.id);
              const isLocked = serverInfo?.status === 'locked';
              const isComingSoon =
                serverInfo?.status === 'coming_soon' || (!serverInfo && m.id === 'gaming');
              const isSelected = selectedMode === m.id && !isComingSoon;
              return (
                <button
                  key={m.id}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  disabled={isLocked}
                  onClick={() => onSelectMode(m.id)}
                  className={`flex items-center justify-center gap-1.5 rounded-xl px-2.5 py-2 text-xs font-semibold whitespace-nowrap transition duration-150 active:scale-[0.97] ${
                    isSelected
                      ? 'bg-emerald-600 text-white shadow-sm shadow-emerald-600/25'
                      : isLocked
                      ? 'cursor-not-allowed text-slate-400 dark:text-slate-600'
                      : isComingSoon
                      ? 'text-slate-500 dark:text-slate-400 hover:bg-slate-100/90 dark:hover:bg-slate-800/70'
                      : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/80'
                  }`}
                >
                  {isLocked ? (
                    <Lock size={13} className="shrink-0" />
                  ) : (
                    <Icon
                      size={13}
                      className={`shrink-0 ${isComingSoon ? 'opacity-70' : ''}`}
                    />
                  )}
                  <span className="truncate">{t(lang, m.labelKey)}</span>
                  {isComingSoon && (
                    <span className="text-[10px] font-medium text-amber-600 dark:text-amber-400">
                      {t(lang, 'modeComingSoonBadge')}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Center Hero Connect Orb featuring official Sentra Bridge-S emblem */}
      <div className="relative z-10 my-auto flex flex-col items-center justify-center py-2.5 sm:py-4">
        <div className="relative flex items-center justify-center">
          {isConnecting && (
            <span className="pointer-events-none absolute h-48 w-48 rounded-full border border-emerald-500/40 animate-sentra-ripple" />
          )}

          {/* Outer architectural ring (static border/surface, no heavy animated box-shadow or blur) */}
          <div
            className={`relative flex h-44 w-44 items-center justify-center rounded-full border transition-colors duration-200 ${
              isConnected
                ? 'border-emerald-500/60 bg-emerald-500/10'
                : isConnecting
                ? 'border-emerald-500/45 bg-emerald-500/6'
                : 'border-emerald-500/35 dark:border-slate-700/80 bg-emerald-50/85 dark:bg-slate-900/85'
            }`}
          >
            {/* Lightweight orbital arc only while actively connecting */}
            {isConnecting && (
              <svg
                className="pointer-events-none absolute inset-0 h-full w-full animate-sentra-orbit"
                viewBox="0 0 176 176"
                aria-hidden="true"
              >
                <circle
                  cx="88"
                  cy="88"
                  r="85"
                  fill="none"
                  stroke="#10B981"
                  strokeWidth="2.5"
                  strokeDasharray="110 420"
                  strokeLinecap="round"
                />
              </svg>
            )}

            <button
              type="button"
              onClick={onToggleConnect}
              aria-label={isConnected ? t(lang, 'disconnectAria') : t(lang, 'connectAria')}
              className={`group relative flex h-32 w-32 flex-col items-center justify-center gap-1.5 overflow-hidden rounded-full transition-transform duration-150 focus:outline-none focus-visible:ring-4 focus-visible:ring-emerald-500/30 ${
                isConnected
                  ? 'bg-emerald-600 text-white hover:bg-emerald-500 active:scale-[0.96]'
                  : isConnecting
                  ? 'bg-emerald-600/90 text-white active:scale-[0.97]'
                  : 'bg-white dark:bg-white border border-emerald-600/35 dark:border-transparent text-emerald-800 dark:text-slate-950 hover:bg-emerald-50/90 dark:hover:bg-slate-100 hover:scale-[1.02] active:scale-[0.96]'
              }`}
            >
              {/* Official Sentra Bridge-S Emblem inside Hero Orb */}
              <div
                className={`transition-transform duration-150 ${
                  isConnected
                    ? 'scale-105'
                    : isConnecting
                    ? 'animate-pulse'
                    : 'group-hover:scale-105'
                }`}
              >
                {isConnected || isConnecting ? (
                  <SentraLogo variant="icon" size={50} tone="light" />
                ) : (
                  <SentraLogo variant="icon" size={50} tone="dark" />
                )}
              </div>

              <span
                data-testid="smart-connect-cta-label"
                className="inline-flex items-center gap-1 text-xs font-bold tracking-tight"
              >
                <Power size={12} strokeWidth={1.5} className="shrink-0 opacity-85" />
                <span>
                  {isConnected
                    ? t(lang, 'disconnect')
                    : isConnecting
                    ? t(lang, 'connecting')
                    : lang === 'fa'
                    ? 'اتصال هوشمند'
                    : 'Smart Connect'}
                </span>
              </span>
            </button>
          </div>
        </div>

        {/* Subtle Bridge Signal Arch beneath orb when connected or connecting */}
        <svg
          width="148"
          height="18"
          viewBox="0 0 148 18"
          fill="none"
          aria-hidden="true"
          className={`mt-3 transition-opacity duration-300 ${
            isConnected || isConnecting ? 'opacity-100' : 'opacity-25'
          }`}
        >
          <path
            d="M6 14 Q74 1 142 14"
            className="stroke-slate-300 dark:stroke-slate-700"
            strokeWidth="2"
            strokeLinecap="round"
          />
          {(isConnected || isConnecting) && (
            <path
              d="M6 14 Q74 1 142 14"
              stroke="#10B981"
              strokeWidth="2.2"
              strokeLinecap="round"
              className="animate-sentra-cable-signal"
            />
          )}
        </svg>

        {/* Status, Timer & Real Latency */}
        <div className="mt-5 flex flex-col items-center gap-2 text-center">
          <div className="flex items-center gap-2">
            <span
              className={`h-2 w-2 rounded-full ${
                isConnected
                  ? 'bg-emerald-500'
                  : isConnecting
                  ? 'bg-amber-400 animate-pulse'
                  : connectionStatus === 'error'
                  ? 'bg-rose-500'
                  : 'bg-slate-400 dark:bg-slate-600'
              }`}
            />
            <span className="text-base font-bold text-slate-900 dark:text-white">
              {statusLabel}
            </span>
          </div>

          <div className="flex items-center gap-4 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-mono tabular-nums" dir="ltr">
              {formatDuration(sessionSeconds)}
            </span>
            <span className="h-3.5 w-px bg-slate-300 dark:bg-slate-700" />
            <button
              type="button"
              onClick={onPingActiveServer}
              disabled={!activeServer || pingingActive}
              title={!isTauriRuntime() ? t(lang, 'webPingTooltip') : undefined}
              aria-label={t(lang, 'testActivePingAria')}
              className={`inline-flex items-center gap-1.5 font-mono tabular-nums hover:opacity-80 disabled:opacity-50 transition ${pingColorClass}`}
              dir="ltr"
            >
              <Activity size={14} className={pingingActive ? 'animate-pulse text-emerald-500' : ''} />
              <span>
                {pingingActive
                  ? '...'
                  : formatPing(displayPing, lang, isTauriRuntime() ? activeServerTested : false)}
              </span>
            </button>
          </div>

          {connectionError && (
            <p
              role="alert"
              className="mt-2 max-w-md rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-700 dark:text-rose-300"
            >
              {connectionError}
            </p>
          )}
        </div>
      </div>

      {/* Bottom Stack: Active Server Bar + Site Accessibility Test */}
      <div className="relative z-10 mx-auto w-full max-w-2xl shrink-0 space-y-3">
        <div className="rounded-2xl border border-slate-200/90 dark:border-slate-800 bg-white/95 dark:bg-slate-900/95 px-4 py-3.5 shadow-sm">
          {/* Active Server Info + Switch Server (protocol jargon hidden from primary card) */}
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-100 dark:bg-[#0B0C0F] border border-slate-200/70 dark:border-[#262A34]">
                {autoMode && !activeServer ? (
                  <Zap size={18} strokeWidth={1.5} className="text-emerald-500" />
                ) : (
                  <Globe size={18} strokeWidth={1.5} className="text-emerald-500" />
                )}
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    data-testid="home-active-server-name"
                    className="truncate text-sm font-bold text-slate-900 dark:text-white"
                  >
                    {autoMode
                      ? activeServer
                        ? `${lang === 'fa' ? 'اتصال هوشمند' : 'Smart Connect'} · ${stripProtocolJargon(
                            activeServer.country_name || activeServer.name,
                            activeServer.country_code || 'Auto'
                          )}`
                        : lang === 'fa'
                        ? 'اتصال هوشمند'
                        : 'Smart Connect'
                      : activeServer
                      ? stripProtocolJargon(
                          activeServer.country_name || activeServer.name,
                          activeServer.country_code || 'Auto'
                        )
                      : t(lang, 'noServerSelected')}
                  </span>
                </div>
                <div className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
                  {activeServer
                    ? stripProtocolJargon(
                        activeServer.country_name || activeServer.country_code,
                        activeServer.country_code || 'Global'
                      )
                    : autoMode
                    ? t(lang, 'autoFastestSub')
                    : t(lang, 'selectServerHint')}
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={onOpenProfiles}
              className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/80 px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50 hover:text-emerald-600 dark:hover:text-emerald-400 whitespace-nowrap transition duration-150 active:scale-[0.97]"
            >
              <span>{t(lang, 'changeServer')}</span>
              <ChevronIcon size={15} />
            </button>
          </div>

          {/* Live Usage Insights: Persistent Session Time alongside Speed Metrics */}
          <div className="mt-3 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-t border-slate-200/70 dark:border-slate-800/80 pt-2.5">
            <div
              data-testid="session-time-counter"
              aria-label={t(lang, 'sessionTimeAria')}
              className="inline-flex items-center gap-2 text-xs"
            >
              <Clock
                size={13}
                aria-hidden="true"
                className={
                  isSessionTimerRunning
                    ? 'shrink-0 text-emerald-500'
                    : 'shrink-0 text-slate-400 dark:text-slate-500'
                }
              />
              <span className="font-medium text-slate-500 dark:text-slate-400">
                {t(lang, 'sessionTimeLabel')}
              </span>
              <span
                data-testid="session-time-value"
                dir="ltr"
                className={`font-mono font-semibold tabular-nums ${
                  isSessionTimerRunning
                    ? 'text-slate-900 dark:text-white'
                    : 'text-slate-600 dark:text-slate-300'
                }`}
              >
                {formatDuration(sessionSeconds)}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3.5 font-mono text-xs tabular-nums" dir="ltr">
              <span
                data-testid="session-total-traffic"
                aria-label={t(lang, 'sessionTotalAria')}
                className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300"
              >
                <span className="font-sans text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {t(lang, 'sessionTotalLabel')}
                </span>
                <span className="font-semibold text-slate-900 dark:text-white">
                  {formatBytes(
                    Math.max(0, (telemetry.total_download_bytes || 0) + (telemetry.total_upload_bytes || 0))
                  )}
                </span>
              </span>
              <span aria-hidden="true" className="h-3 w-px bg-slate-200 dark:bg-[#262A34]" />
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                <ArrowDown size={13} strokeWidth={1.5} aria-hidden="true" />
                <span>{formatSpeed(telemetry.download_speed_bps)}</span>
              </span>
              <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                <ArrowUp size={13} strokeWidth={1.5} aria-hidden="true" />
                <span>{formatSpeed(telemetry.upload_speed_bps)}</span>
              </span>
            </div>
          </div>

          {/* Real-Time 60s Upload/Download Traffic Line Chart directly below speed counters */}
          <TrafficHistoryChart
            lang={lang}
            history={trafficHistory}
            nowMs={trafficNowMs}
            isConnected={isConnected}
          />
        </div>

        {/* Home Gaming Hub Card (Matte Obsidian · Smart Gaming DNS Active · WireGuard Locked by Default) */}
        <div
          data-testid="home-gaming-slide"
          className="rounded-xl border border-slate-200 dark:border-[#262A34] bg-[#14161B] text-slate-100 p-4 sm:p-5"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3.5">
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] text-emerald-400">
                  <Gamepad2 size={17} strokeWidth={1.5} />
                </span>
                <div className="min-w-0">
                  <h2 className="text-sm font-bold tracking-tight text-slate-100">
                    {t(lang, 'homeGamingTitle')}
                  </h2>
                  <p className="text-[11px] leading-snug text-slate-400">
                    {t(lang, 'homeGamingSubtitle')}
                  </p>
                </div>
              </div>

              {/* Unboxed telemetry line: Detected Iranian ISP · Live Gaming Ping · Active DNS */}
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 pt-1 text-[11px] text-slate-400">
                <span data-testid="home-gaming-isp" className="inline-flex items-center gap-1">
                  <span>{t(lang, 'homeGamingIspLabel')}:</span>
                  <strong className="font-semibold text-slate-100">
                    {gamingIspName || t(lang, 'gamingAdaptiveBadge')}
                  </strong>
                  {gamingIspAsn ? (
                    <span className="font-mono text-[10px] text-slate-400 tabular-nums" dir="ltr">
                      AS{gamingIspAsn}
                    </span>
                  ) : null}
                </span>

                <span aria-hidden="true" className="text-slate-600">·</span>

                <span data-testid="home-gaming-ping" className="inline-flex items-center gap-1">
                  <span>{t(lang, 'homeGamingPingLabel')}:</span>
                  <strong className="font-mono font-semibold tabular-nums text-emerald-400" dir="ltr">
                    {typeof telemetry.ping_ms === 'number' && telemetry.ping_ms > 0
                      ? `${telemetry.ping_ms} ms`
                      : typeof gamingRecommendedPingMs === 'number'
                      ? `~${gamingRecommendedPingMs} ms`
                      : '—'}
                  </strong>
                </span>

                {activeGamingDns && (
                  <>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                      <span>{t(lang, 'homeGamingLiveDnsActive')}:</span>
                      <span>{activeGamingDns.game_name || activeGamingDns.provider_name}</span>
                    </span>
                  </>
                )}
              </div>
            </div>

            <button
              type="button"
              data-testid="home-gaming-open-btn"
              onClick={() => onOpenGaming?.()}
              className="inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-4 py-2 text-xs font-semibold text-white whitespace-nowrap transition-colors duration-100"
            >
              <Zap size={14} strokeWidth={1.5} />
              <span>{t(lang, 'homeGamingOpenBtn')}</span>
              <ChevronIcon size={14} strokeWidth={1.5} />
            </button>
          </div>

          {/* Two-Column Capabilities Row: Smart Gaming DNS vs WireGuard Gaming */}
          <div className="mt-3.5 grid grid-cols-1 sm:grid-cols-2 gap-2.5 border-t border-[#262A34] pt-3">
            <div className="flex items-center justify-between gap-2 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2">
              <div className="flex items-center gap-2 min-w-0">
                <ShieldCheck size={15} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
                <span className="truncate text-xs font-medium text-slate-200">
                  {t(lang, 'homeGamingDnsLabel')}
                </span>
              </div>
              <span
                data-testid="home-gaming-dns-status"
                className="shrink-0 font-mono text-[11px] font-semibold text-emerald-400 whitespace-nowrap"
              >
                {t(lang, 'homeGamingDnsActive')}
              </span>
            </div>

            <div className="flex items-center justify-between gap-2 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2">
              <div className="flex items-center gap-2 min-w-0">
                {wgGamingEnabled ? (
                  <Zap size={15} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
                ) : (
                  <Lock size={14} strokeWidth={1.5} className="shrink-0 text-amber-400" />
                )}
                <span className="truncate text-xs font-medium text-slate-200">
                  {t(lang, 'homeGamingWgLabel')}
                </span>
              </div>
              <span
                data-testid="home-gaming-wg-status"
                className={`shrink-0 font-mono text-[11px] font-semibold whitespace-nowrap ${
                  wgGamingEnabled ? 'text-emerald-400' : 'text-amber-400'
                }`}
              >
                {wgGamingEnabled ? t(lang, 'homeGamingWgActive') : t(lang, 'homeGamingWgLocked')}
              </span>
            </div>
          </div>
        </div>

        {/* Local LAN / Hotspot Proxy Bridge + Offline APK Share */}
        <LanShareCard
          lang={lang}
          connectionStatus={connectionStatus}
          onLogEvent={onLogEvent}
          onShowToast={onShowToast}
        />

        {/* Site Accessibility / Site Ping Card (Gemini, TradingView, Binance, YouTube & Custom) */}
        <SitePingCard lang={lang} onLogEvent={onLogEvent} />
      </div>
    </section>
  );
};
