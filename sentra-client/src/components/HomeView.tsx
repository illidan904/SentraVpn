import React, { useEffect, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Check,
  Clock,
  Copy,
  Layers,
  Power,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Wrench,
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
import { type Language, t } from '../i18n/translations';
import {
  formatBytes,
  formatDuration,
  formatPing,
  formatSpeed,
  getLatencyTier,
} from '../utils/proxyParser';
import { formatGbCompact, resolveDualQuotaSummary } from '../utils/dualQuota';
import { SentraLogo } from './SentraLogo';
import { TrafficHistoryChart } from './TrafficHistoryChart';
import { SitePingCard } from './SitePingCard';
import type { TrafficPoint } from '../utils/trafficHistory';
import { isTauriRuntime } from '../services/api';
import {
  type ControlPlaneStatus,
  formatControlPlaneSourceBadge,
  getControlPlaneStatusNative,
} from '../services/gamingEngineApi';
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
  splitTunneling?: boolean;
  onToggleSplitTunneling?: (enabled: boolean) => void;
  killSwitch?: boolean;
  onToggleKillSwitch?: (enabled: boolean) => void;
  onOpenOfflineBridge?: (initialTab?: 'offline' | 'lan' | 'dns') => void;
  onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
}

export const HomeView: React.FC<HomeViewProps> = ({
  lang,
  subscription,
  connectionStatus,
  connectionError,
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
  onOpenProfiles,
  onPingActiveServer,
  onOpenDiagnostics,
  routingMode = 'tunnel',
  onChangeRoutingMode,
  splitTunneling = true,
  onToggleSplitTunneling,
  killSwitch = false,
  onToggleKillSwitch,
  onOpenOfflineBridge,
  onShowToast,
  onLogEvent,
}) => {
  const [copiedIp, setCopiedIp] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [controlPlaneStatus, setControlPlaneStatus] = useState<ControlPlaneStatus | null>(null);

  useEffect(() => {
    let active = true;
    void getControlPlaneStatusNative().then((st) => {
      if (active && st) setControlPlaneStatus(st);
    });
    return () => {
      active = false;
    };
  }, []);

  const mirrorBadgeLabel = formatControlPlaneSourceBadge(controlPlaneStatus, lang);

  const isConnected = connectionStatus === 'connected';
  const isConnecting = connectionStatus === 'connecting' || autoResolving;
  const dualQuota = resolveDualQuotaSummary(subscription);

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
      : 'text-slate-500 dark:text-slate-400';

  const activeServerDisplayName = activeServer
    ? stripProtocolJargon(
        activeServer.country_name || activeServer.name,
        activeServer.country_code || 'Static IP'
      )
    : autoMode
    ? lang === 'fa'
      ? 'اتصال خودکار به سریع‌ترین آی‌پی ثابت'
      : 'Auto Fastest Static IP'
    : t(lang, 'noServerSelected');

  const handleCopyStaticIp = async () => {
    const value = activeServer?.server_address?.trim();
    if (!value) {
      onShowToast?.(
        'info',
        lang === 'fa' ? 'ابتدا یک سرور آی‌پی ثابت انتخاب کنید.' : 'Select a Static IP server first.'
      );
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      setCopiedIp(true);
      onShowToast?.(
        'success',
        lang === 'fa' ? `آدرس سرور کپی شد: ${value}` : `Static IP copied: ${value}`
      );
      window.setTimeout(() => setCopiedIp(false), 1800);
    } catch {
      onShowToast?.('info', value);
    }
  };

  return (
    <section className="flex flex-1 flex-col overflow-y-auto overflow-x-hidden px-4 md:px-8 py-6 pb-24 md:pb-10">
      <div className="mx-auto w-full max-w-3xl space-y-5">
        {/* Focused Static-IP Hero Card */}
        <div className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-5 sm:p-7 space-y-6">
          {/* Header Row: Mode Title + Live Status */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <h1 className="text-base sm:text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {lang === 'fa' ? 'آی‌پی ثابت اختصاصی' : 'Dedicated Static IP'}
              </h1>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {lang === 'fa'
                  ? 'مناسب ترید، صرافی‌ها، هوش مصنوعی و وب‌گردی بدون تغییر IP'
                  : 'Stable IP for trading, exchanges, AI platforms, and daily browsing'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2 text-xs font-semibold">
              {mirrorBadgeLabel && (
                <span
                  data-testid="control-plane-mirror-indicator"
                  className="inline-flex items-center rounded-lg border border-amber-500/35 bg-amber-500/[0.08] px-2.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
                >
                  {mirrorBadgeLabel}
                </span>
              )}
              <span
                className={`h-2 w-2 rounded-full ${
                  isConnected
                    ? 'bg-emerald-500'
                    : isConnecting
                    ? 'bg-amber-400'
                    : connectionStatus === 'error'
                    ? 'bg-rose-500'
                    : 'bg-slate-400 dark:bg-slate-600'
                }`}
              />
              <span className="text-slate-800 dark:text-slate-200">{statusLabel}</span>
            </div>
          </div>

          {/* Centerpiece Connect / Disconnect Action */}
          <div className="flex flex-col items-center justify-center py-3 sm:py-5 gap-4">
            <button
              type="button"
              onClick={onToggleConnect}
              aria-label={isConnected ? t(lang, 'disconnectAria') : t(lang, 'connectAria')}
              className={`group relative flex h-36 w-36 flex-col items-center justify-center gap-2 rounded-full border transition-all duration-150 focus:outline-none focus-visible:ring-4 focus-visible:ring-emerald-500/25 active:scale-[0.97] ${
                isConnected
                  ? 'border-emerald-500/50 bg-emerald-600 text-white hover:bg-emerald-500'
                  : isConnecting
                  ? 'border-emerald-500/40 bg-emerald-600/90 text-white'
                  : 'border-slate-200 dark:border-white/[0.12] bg-slate-50 dark:bg-[#181B22] text-slate-900 dark:text-slate-100 hover:border-emerald-500/50'
              }`}
            >
              <SentraLogo
                variant="icon"
                size={46}
                tone={isConnected || isConnecting ? 'light' : 'dark'}
              />
              <span
                data-testid="smart-connect-cta-label"
                className="inline-flex items-center gap-1.5 text-xs font-bold"
              >
                <Power size={13} strokeWidth={1.75} className="shrink-0" />
                <span>
                  {isConnected
                    ? t(lang, 'disconnect')
                    : isConnecting
                    ? t(lang, 'connecting')
                    : lang === 'fa'
                    ? 'اتصال به آی‌پی ثابت'
                    : 'Connect Static IP'}
                </span>
              </span>
            </button>

            {/* Active Static Server, Ping & Session Timer */}
            <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5 text-xs text-slate-600 dark:text-slate-400">
              <span
                data-testid="home-active-server-name"
                className="font-semibold text-slate-900 dark:text-slate-100"
              >
                {activeServerDisplayName}
              </span>
              {activeServer?.server_address && (
                <>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
                  <span dir="ltr" className="tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                    {activeServer.server_address}
                  </span>
                </>
              )}
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
              <button
                type="button"
                onClick={onPingActiveServer}
                disabled={!activeServer || pingingActive}
                aria-label={t(lang, 'testActivePingAria')}
                className={`inline-flex items-center gap-1 tabular-nums font-semibold hover:opacity-80 disabled:opacity-50 ${pingColorClass}`}
                dir="ltr"
              >
                <Activity size={13} strokeWidth={1.6} />
                <span>
                  {pingingActive
                    ? '...'
                    : formatPing(displayPing, lang, isTauriRuntime() ? activeServerTested : false)}
                </span>
              </button>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">·</span>
              <span
                data-testid="session-time-counter"
                aria-label={t(lang, 'sessionTimeAria')}
                className="inline-flex items-center gap-1 tabular-nums"
              >
                <Clock
                  size={12}
                  strokeWidth={1.6}
                  className={isSessionTimerRunning ? 'text-emerald-500' : 'text-slate-400'}
                />
                <span data-testid="session-time-value" dir="ltr">
                  {formatDuration(sessionSeconds)}
                </span>
              </span>
            </div>

            {connectionError && (
              <p
                role="alert"
                className="max-w-md rounded-xl border border-rose-500/30 bg-rose-500/[0.08] px-3.5 py-2 text-center text-xs text-rose-700 dark:text-rose-300"
              >
                {connectionError}
              </p>
            )}
          </div>

          {/* Dual Fair-Usage Quota Meters (50 GB Static IP + 20 GB Gaming WireGuard) */}
          <div
            data-testid="dual-quota-meters"
            className="grid grid-cols-1 sm:grid-cols-2 gap-3 border-t border-slate-200/80 dark:border-white/[0.07] pt-5"
          >
            <div className="rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-slate-50/70 dark:bg-[#181B22] px-3.5 py-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  {lang === 'fa' ? 'آی‌پی ثابت' : 'Static IP'}
                </span>
                <span className="tabular-nums text-[11px] text-slate-600 dark:text-slate-300" dir="ltr">
                  {formatGbCompact(dualQuota.staticUsedBytes)} / 50 GB
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/[0.08]">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    dualQuota.staticPct >= 90 ? 'bg-rose-500' : 'bg-emerald-500'
                  }`}
                  style={{ width: `${Math.max(2, dualQuota.staticPct)}%` }}
                />
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-slate-50/70 dark:bg-[#181B22] px-3.5 py-3 space-y-2">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-200">
                  {lang === 'fa' ? 'وایرگارد گیمینگ' : 'Gaming WireGuard'}
                </span>
                <span className="tabular-nums text-[11px] text-slate-600 dark:text-slate-300" dir="ltr">
                  {formatGbCompact(dualQuota.gamingUsedBytes)} / 20 GB
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/[0.08]">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${
                    dualQuota.gamingPct >= 90 ? 'bg-rose-500' : 'bg-sky-500'
                  }`}
                  style={{ width: `${Math.max(2, dualQuota.gamingPct)}%` }}
                />
              </div>
            </div>
          </div>

          {/* Compact Quick Action Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={onOpenProfiles}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-white/[0.16] transition-colors"
              >
                <Layers size={13} strokeWidth={1.6} />
                <span>{lang === 'fa' ? 'انتخاب سرور' : 'Server Picker'}</span>
              </button>

              {onToggleSplitTunneling && (
                <button
                  type="button"
                  onClick={() => onToggleSplitTunneling(!splitTunneling)}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
                    splitTunneling
                      ? 'border-emerald-500/35 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-300'
                      : 'border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] text-slate-600 dark:text-slate-300'
                  }`}
                >
                  <ShieldCheck size={13} strokeWidth={1.6} />
                  <span>{lang === 'fa' ? 'تفکیک ترافیک ایران' : 'Split Tunnel'}</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => void handleCopyStaticIp()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-white/[0.16] transition-colors"
              >
                {copiedIp ? (
                  <Check size={13} className="text-emerald-500" />
                ) : (
                  <Copy size={13} strokeWidth={1.6} />
                )}
                <span>{lang === 'fa' ? 'کپی آی‌پی ثابت' : 'Copy Static IP'}</span>
              </button>
            </div>

            <div className="flex items-center gap-2">
              {onOpenOfflineBridge && (
                <button
                  type="button"
                  data-testid="home-open-offline-bridge-btn"
                  onClick={() => onOpenOfflineBridge('offline')}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
                >
                  <Shield size={13} strokeWidth={1.6} />
                  <span>{lang === 'fa' ? 'پل اضطراری' : 'Bridge'}</span>
                </button>
              )}

              {onOpenDiagnostics && (
                <button
                  type="button"
                  data-testid="open-diagnostics-btn"
                  onClick={onOpenDiagnostics}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
                >
                  <Wrench size={13} strokeWidth={1.6} />
                  <span>{lang === 'fa' ? 'عیب‌یابی' : 'Diagnostics'}</span>
                </button>
              )}

              <button
                type="button"
                data-testid="open-advanced-drawer-btn"
                aria-expanded={advancedOpen}
                onClick={() => setAdvancedOpen((prev) => !prev)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#181B22] px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
              >
                <SlidersHorizontal size={13} strokeWidth={1.6} />
              </button>
            </div>
          </div>

          {advancedOpen && (
            <div
              data-testid="home-advanced-drawer"
              className="grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] p-3.5 text-xs"
            >
              <div className="space-y-2">
                <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                  {lang === 'fa' ? 'حالت مسیریابی هسته' : 'Core Routing Mode'}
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
                          : 'bg-white dark:bg-[#121419] text-slate-600 dark:text-slate-300 border border-slate-200/80 dark:border-white/[0.07]'
                      }`}
                    >
                      {rm === 'tunnel' ? 'TUN' : rm === 'system_proxy' ? 'Proxy' : 'Local'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                    {t(lang, 'killSwitchTitle')}
                  </div>
                  <div className="text-[10px] text-slate-500 dark:text-slate-400">
                    {lang === 'fa'
                      ? 'جلوگیری از نشت آی‌پی هنگام قطع ناگهانی تونل'
                      : 'Block traffic if tunnel drops unexpectedly'}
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
          )}

          {/* Subtle Live Session Bandwidth + Traffic Chart */}
          <div className="border-t border-slate-200/80 dark:border-white/[0.07] pt-3.5 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs tabular-nums">
              <span
                data-testid="session-total-traffic"
                aria-label={t(lang, 'sessionTotalAria')}
                className="text-slate-500 dark:text-slate-400"
              >
                {t(lang, 'sessionTotalLabel')}:{' '}
                <strong className="font-semibold text-slate-900 dark:text-slate-100" dir="ltr">
                  {formatBytes(
                    Math.max(0, (telemetry.total_download_bytes || 0) + (telemetry.total_upload_bytes || 0))
                  )}
                </strong>
              </span>

              <div className="flex items-center gap-3 text-[11px]" dir="ltr">
                <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                  <ArrowDown size={12} strokeWidth={1.6} aria-hidden="true" />
                  <span>{formatSpeed(telemetry.download_speed_bps)}</span>
                </span>
                <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                  <ArrowUp size={12} strokeWidth={1.6} aria-hidden="true" />
                  <span>{formatSpeed(telemetry.upload_speed_bps)}</span>
                </span>
              </div>
            </div>

            <TrafficHistoryChart
              lang={lang}
              history={trafficHistory}
              nowMs={trafficNowMs}
              isConnected={isConnected}
            />
          </div>
        </div>

        {/* Focused Site Ping Card (Gemini, TradingView, Binance, Bybit, ChatGPT + Custom) */}
        <SitePingCard lang={lang} onLogEvent={onLogEvent} />
      </div>
    </section>
  );
};
