import React from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  Gamepad2,
  Globe,
  Lock,
  Power,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import type {
  ActiveServerSelection,
  ConnectionModeId,
  ConnectionModeItem,
  ConnectionStatus,
  TelemetrySnapshot,
} from '../types/sentra';
import { type Language, type TranslationKey, t } from '../i18n/translations';
import {
  formatBytes,
  formatDuration,
  formatPing,
  formatSpeed,
  getLatencyTier,
} from '../utils/proxyParser';
import { SentraLogo } from './SentraLogo';
import { WorldMapBackdrop } from './WorldMapBackdrop';
import { TrafficHistoryChart } from './TrafficHistoryChart';
import { QuickConnectWidget } from './QuickConnectWidget';
import { SitePingCard } from './SitePingCard';
import type { TrafficPoint } from '../utils/trafficHistory';

interface HomeViewProps {
  lang: Language;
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
  onPingActiveServer: () => void;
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
  onPingActiveServer,
  onLogEvent,
}) => {
  const isConnected = connectionStatus === 'connected';
  const isConnecting = connectionStatus === 'connecting' || autoResolving;
  const isRtl = lang === 'fa';
  const ChevronIcon = isRtl ? ChevronLeft : ChevronRight;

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

      {/* Top Control Bar: Quick Connect Widget + Mode Selector (Web, Download, Gaming, Static IP) */}
      <div className="relative z-10 mx-auto w-full max-w-3xl shrink-0">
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

              <span className="inline-flex items-center gap-1 text-xs font-bold tracking-tight">
                <Power size={12} className="shrink-0 opacity-85" />
                <span>
                  {isConnected
                    ? t(lang, 'disconnect')
                    : isConnecting
                    ? t(lang, 'connecting')
                    : t(lang, 'connect')}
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
              aria-label={t(lang, 'testActivePingAria')}
              className={`inline-flex items-center gap-1.5 font-mono tabular-nums hover:opacity-80 disabled:opacity-50 transition ${pingColorClass}`}
              dir="ltr"
            >
              <Activity size={14} className={pingingActive ? 'animate-pulse text-emerald-500' : ''} />
              <span>{pingingActive ? '...' : formatPing(displayPing, lang, activeServerTested)}</span>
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
          {/* Active Server Info + Switch Server */}
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800 text-xl">
                {autoMode && !activeServer ? (
                  <Zap size={18} className="text-emerald-500" />
                ) : (
                  activeServer?.flag || '🌐'
                )}
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="truncate text-sm font-bold text-slate-900 dark:text-white">
                    {autoMode
                      ? activeServer
                        ? `${t(lang, 'autoSelect')} · ${activeServer.name}`
                        : t(lang, 'autoSelect')
                      : activeServer
                      ? activeServer.name
                      : t(lang, 'noServerSelected')}
                  </span>
                </div>
                <div className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
                  {activeServer
                    ? activeServer.country_name || activeServer.country_code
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
              {isSessionTimerRunning && (
                <span
                  aria-hidden="true"
                  className="h-1.5 w-1.5 rounded-full bg-emerald-500 animate-pulse"
                />
              )}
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
              <span aria-hidden="true" className="h-3 w-px bg-slate-200 dark:bg-slate-700" />
              <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                <ArrowDown size={13} aria-hidden="true" />
                <span>{formatSpeed(telemetry.download_speed_bps)}</span>
              </span>
              <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                <ArrowUp size={13} aria-hidden="true" />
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

        {/* Site Accessibility / Site Ping Card (Gemini, TradingView, Binance, YouTube & Custom) */}
        <SitePingCard lang={lang} onLogEvent={onLogEvent} />
      </div>
    </section>
  );
};
