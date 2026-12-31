import React, { useState } from 'react';
import {
  BatteryWarning,
  Check,
  CheckCircle2,
  ChevronDown,
  Copy,
  Globe,
  Link2,
  Loader2,
  LogOut,
  Moon,
  Network,
  Send,
  Settings,
  Shield,
  SlidersHorizontal,
  Smartphone,
  Stethoscope,
  Sun,
  Trash2,
  XCircle,
} from 'lucide-react';
import type {
  BootstrapSubscription,
  ConnectionModeId,
  LiveOutboundNode,
  RoutingMode,
  ThemeMode,
  UserDeviceItem,
} from '../types/sentra';
import {
  type ConnectionDoctorReport,
  runConnectionDoctorChecks,
} from '../services/api';
import { type Language, type TranslationKey, t } from '../i18n/translations';
import type { BatteryOptimizationStatus } from '../utils/reconnectPolicy';
import { formatGbCompact, resolveDualQuotaSummary } from '../utils/dualQuota';
import { NetworkSpeedTestCard } from './NetworkSpeedTestCard';
import { VolunteerBridgePanel } from './VolunteerBridgePanel';
import { normalizeTelegramBotUsername } from '../constants';

interface SettingsViewProps {
  lang: Language;
  onChangeLanguage: (lang: Language) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  reduceMotion: boolean;
  onToggleReduceMotion: (enabled: boolean) => void;
  routingMode: RoutingMode;
  selectedMode: ConnectionModeId;
  splitTunneling: boolean;
  killSwitch: boolean;
  autoReconnect: boolean;
  batteryOptStatus: BatteryOptimizationStatus | null;
  useWarp: boolean;
  customDns: string;
  devices: UserDeviceItem[];
  currentDeviceId?: string | null;
  outbounds?: LiveOutboundNode[];
  maxDevices: number;
  botUsername: string;
  username: string;
  subscription?: BootstrapSubscription | null;
  connectCode?: string | null;
  onLogout: () => void;
  onChangeRoutingMode: (mode: RoutingMode) => void;
  onToggleSplitTunneling: (enabled: boolean) => void;
  onToggleKillSwitch: (enabled: boolean) => void;
  onToggleAutoReconnect: (enabled: boolean) => void;
  onOpenBatteryOptimizationSettings: () => void;
  onToggleWarp: (enabled: boolean) => void;
  onChangeCustomDns: (dns: string) => void;
  onRemoveDevice: (deviceId: string) => Promise<void>;
  onRequestTelegramLinkCode: () => Promise<string>;
  relayMode?: boolean;
  onToggleRelayMode?: (enabled: boolean) => void;
  onOpenOfflineBridge?: (initialTab?: 'offline' | 'lan' | 'dns') => void;
  onConnectedAsPeer?: (label: string) => void;
  onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
  onLogEvent?: (message: string) => void;
}

const ROUTING_OPTIONS: Array<{
  id: RoutingMode;
  titleKey: TranslationKey;
  descKey: TranslationKey;
}> = [
  { id: 'tunnel', titleKey: 'routeTunnelTitle', descKey: 'routeTunnelDesc' },
  { id: 'system_proxy', titleKey: 'routeSysProxyTitle', descKey: 'routeSysProxyDesc' },
  { id: 'proxy', titleKey: 'routeLocalProxyTitle', descKey: 'routeLocalProxyDesc' },
];

export const SettingsView: React.FC<SettingsViewProps> = ({
  lang,
  onChangeLanguage,
  theme,
  onToggleTheme,
  reduceMotion,
  onToggleReduceMotion,
  routingMode,
  selectedMode,
  splitTunneling,
  killSwitch,
  autoReconnect,
  batteryOptStatus,
  useWarp,
  customDns,
  devices,
  currentDeviceId,
  outbounds = [],
  maxDevices,
  botUsername,
  username,
  subscription = null,
  connectCode = null,
  onLogout,
  onChangeRoutingMode,
  onToggleSplitTunneling,
  onToggleKillSwitch,
  onToggleAutoReconnect,
  onOpenBatteryOptimizationSettings,
  onToggleWarp,
  onChangeCustomDns,
  onRemoveDevice,
  onRequestTelegramLinkCode,
  relayMode = false,
  onToggleRelayMode,
  onOpenOfflineBridge,
  onConnectedAsPeer,
  onShowToast,
  onLogEvent,
}) => {
  const [advancedNetworkOpen, setAdvancedNetworkOpen] = useState(false);
  const [removingId, setRemovingId] = useState<string | null>(null);
  const [deviceError, setDeviceError] = useState<string | null>(null);
  const [linkCode, setLinkCode] = useState<string | null>(null);
  const [linkLoading, setLinkLoading] = useState(false);
  const [linkError, setLinkError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [copiedConnectCode, setCopiedConnectCode] = useState(false);
  const [doctorRunning, setDoctorRunning] = useState(false);
  const [doctorReport, setDoctorReport] = useState<ConnectionDoctorReport | null>(null);

  const isStaticIp = selectedMode === 'static_ip';
  const isGaming =
    selectedMode === 'gaming' ||
    selectedMode === 'gaming_dns' ||
    selectedMode === 'gaming_wireguard';
  const isWarpDisabled = isStaticIp || isGaming;
  const cleanBot = normalizeTelegramBotUsername(botUsername);
  const dualQuota = resolveDualQuotaSummary(subscription);
  const effectiveConnectCode = subscription?.connect_code ?? connectCode ?? null;
  const formattedConnectCode =
    effectiveConnectCode && /^\d{8}$/.test(effectiveConnectCode.trim())
      ? `${effectiveConnectCode.trim().slice(0, 4)} ${effectiveConnectCode.trim().slice(4)}`
      : effectiveConnectCode || '—';
  const expiryDateShort = subscription?.expires_at ? String(subscription.expires_at).slice(0, 10) : null;

  const handleCopyAccountConnectCode = async () => {
    if (!effectiveConnectCode) return;
    try {
      await navigator.clipboard.writeText(effectiveConnectCode.trim());
      setCopiedConnectCode(true);
      onShowToast?.(
        'success',
        lang === 'fa' ? 'کد اتصال ۸ رقمی کپی شد.' : '8-digit Connect Code copied.'
      );
      window.setTimeout(() => setCopiedConnectCode(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleGenerateLinkCode = async () => {
    setLinkError(null);
    setLinkLoading(true);
    try {
      const code = await onRequestTelegramLinkCode();
      setLinkCode(code);
    } catch (err) {
      setLinkError(err instanceof Error ? err.message : t(lang, 'otpFailed'));
    } finally {
      setLinkLoading(false);
    }
  };

  const handleCopyCode = async () => {
    if (!linkCode) return;
    try {
      await navigator.clipboard.writeText(`/link ${linkCode}`);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleRunDoctor = async () => {
    if (doctorRunning) return;
    setDoctorRunning(true);
    onLogEvent?.('[Doctor] Starting Connection Doctor health checks...');
    try {
      const report = await runConnectionDoctorChecks(outbounds);
      setDoctorReport(report);
      onLogEvent?.(
        `[Doctor] Completed: internet=${report.internet.ok ? `${report.internet.latencyMs}ms` : 'fail'}, api=${report.api.ok ? `${report.api.latencyMs}ms` : 'fail'}, core=${report.core.ok ? (report.core.version || 'ok') : 'missing'}, nodes=${report.nodes.reachableCount}/${report.nodes.testedCount}`
      );
    } finally {
      setDoctorRunning(false);
    }
  };

  return (
    <div className="animate-sentra-view flex-1 overflow-y-auto px-4 md:px-8 py-6 pb-24 md:pb-10">
      <div className="mx-auto max-w-4xl space-y-5">
        {/* Account, Subscription & 8-Digit Connect Code (Moved from Home) */}
        <section
          data-testid="settings-account-card"
          className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                {lang === 'fa' ? 'حساب کاربری و اشتراک' : 'Account & Subscription'}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                <span className="font-semibold text-slate-800 dark:text-slate-200" dir="ltr">
                  {username || 'Sentra User'}
                </span>
                <span aria-hidden="true"> · </span>
                <span>{lang === 'fa' ? dualQuota.planLabelFa : dualQuota.planLabelEn}</span>
                <span aria-hidden="true"> · </span>
                <span>
                  {lang === 'fa'
                    ? `${dualQuota.remainingDays} روز باقی‌مانده`
                    : `${dualQuota.remainingDays} days left`}
                </span>
                {expiryDateShort && (
                  <>
                    <span aria-hidden="true"> · </span>
                    <span dir="ltr">{expiryDateShort}</span>
                  </>
                )}
              </p>
            </div>

            <button
              type="button"
              onClick={onLogout}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/[0.08] hover:bg-rose-500/15 px-3.5 py-2 text-xs font-semibold text-rose-600 dark:text-rose-400 transition-colors"
            >
              <LogOut size={14} />
              <span>{t(lang, 'signOut')}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
            {/* 8-Digit Connect Code & Password Recovery */}
            <div className="sm:col-span-6 flex items-center justify-between gap-3 rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/80 dark:bg-[#181B22] px-4 py-3">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                  {lang === 'fa' ? 'کد اتصال ۸ رقمی' : '8-Digit Connect Code'}
                </div>
                <div
                  dir="ltr"
                  data-testid="account-connect-code"
                  className="mt-0.5 font-mono text-base font-bold tracking-widest text-slate-900 dark:text-slate-100 tabular-nums"
                >
                  {formattedConnectCode}
                </div>
                <div className="mt-0.5 text-[10px] text-slate-500 dark:text-slate-400">
                  {lang === 'fa'
                    ? 'برای بازیابی رمز عبور و اتصال سریع روی سایر دستگاه‌ها'
                    : 'Used for password recovery and fast login on other devices'}
                </div>
              </div>

              {effectiveConnectCode && (
                <button
                  type="button"
                  data-testid="copy-connect-code-btn"
                  onClick={() => void handleCopyAccountConnectCode()}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200/80 dark:border-white/[0.1] bg-white dark:bg-[#121419] px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50 transition-colors"
                >
                  {copiedConnectCode ? (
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

            {/* Dual Fair-Usage Summary */}
            <div className="sm:col-span-6 flex flex-col justify-center gap-2 rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/80 dark:bg-[#181B22] px-4 py-3 text-xs tabular-nums">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-400">
                  {lang === 'fa' ? 'سهمیه آی‌پی ثابت' : 'Static IP Fair-Usage'}
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100" dir="ltr">
                  {formatGbCompact(dualQuota.staticUsedBytes)} / 50 GB
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-400">
                  {lang === 'fa' ? 'سهمیه وایرگارد گیمینگ' : 'Gaming WireGuard'}
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100" dir="ltr">
                  {formatGbCompact(dualQuota.gamingUsedBytes)} / 20 GB
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-600 dark:text-slate-400">
                  {lang === 'fa' ? 'سقف دستگاه هم‌زمان' : 'Concurrent Device Limit'}
                </span>
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'fa'
                    ? `${devices.length} از ${maxDevices || 3} دستگاه`
                    : `${devices.length} / ${maxDevices || 3} devices`}
                </span>
              </div>
            </div>
          </div>
        </section>

        {/* Language Selector (English default LTR / فارسی RTL) */}
        <section className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                <Globe size={18} />
              </div>
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t(lang, 'languageTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t(lang, 'languageDesc')}
                </p>
              </div>
            </div>

            <div
              role="radiogroup"
              aria-label={t(lang, 'languageTitle')}
              className="grid grid-cols-2 gap-1.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-950/60 p-1 sm:w-auto w-full"
            >
              <button
                type="button"
                role="radio"
                aria-checked={lang === 'en'}
                data-testid="lang-option-en"
                onClick={() => onChangeLanguage('en')}
                className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors duration-150 active:scale-[0.98] ${
                  lang === 'en'
                    ? 'bg-emerald-600 text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {t(lang, 'langEnglish')}
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={lang === 'fa'}
                data-testid="lang-option-fa"
                onClick={() => onChangeLanguage('fa')}
                className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors duration-150 active:scale-[0.98] ${
                  lang === 'fa'
                    ? 'bg-emerald-600 text-white shadow-sm'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {t(lang, 'langPersian')}
              </button>
            </div>
          </div>
        </section>

        {/* Appearance */}
        <section className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5">
          <div className="flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200">
                {theme === 'dark' ? <Moon size={18} /> : <Sun size={18} />}
              </div>
              <div>
                <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t(lang, 'appearanceTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t(lang, 'appearanceDesc')}
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={onToggleTheme}
              className="inline-flex shrink-0 items-center gap-2 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:border-emerald-500/50 active:scale-[0.97] transition-transform duration-150"
            >
              {theme === 'dark' ? <Sun size={15} className="text-amber-400" /> : <Moon size={15} />}
              <span>{theme === 'dark' ? t(lang, 'lightMode') : t(lang, 'darkMode')}</span>
            </button>
          </div>

          <div className="mt-4 flex items-center justify-between gap-4 border-t border-slate-200/70 dark:border-slate-800 pt-4">
            <div className="min-w-0">
              <div className="text-xs font-semibold text-slate-900 dark:text-white">
                {t(lang, 'reduceMotionTitle')}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {t(lang, 'reduceMotionDesc')}
              </div>
            </div>
            <button
              type="button"
              role="switch"
              dir="ltr"
              data-testid="reduce-motion-switch"
              aria-checked={reduceMotion}
              aria-label={t(lang, 'reduceMotionAria')}
              onClick={() => onToggleReduceMotion(!reduceMotion)}
              className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors duration-150 ${
                reduceMotion ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform duration-150 ${
                  reduceMotion ? 'translate-x-6' : 'translate-x-1'
                }`}
              />
            </button>
          </div>
        </section>

        {/* Routing & Core Security */}
        <section className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5 space-y-5">
          <div className="flex items-center gap-2.5">
            <Network size={18} className="text-emerald-500" />
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              {t(lang, 'routingTitle')}
            </h2>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
            {ROUTING_OPTIONS.map((opt) => {
              const disabled = isStaticIp && opt.id !== 'tunnel';
              const active = routingMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  disabled={disabled}
                  onClick={() => onChangeRoutingMode(opt.id)}
                  className={`rounded-xl border p-3.5 text-start transition active:scale-[0.99] ${
                    active
                      ? 'border-emerald-500 bg-emerald-500/[0.07]'
                      : disabled
                      ? 'cursor-not-allowed border-slate-200/50 dark:border-slate-800/60 opacity-50'
                      : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-bold text-slate-900 dark:text-white">
                    {t(lang, opt.titleKey)}
                  </div>
                  <div className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                    {t(lang, opt.descKey)}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="divide-y divide-slate-200/70 dark:divide-slate-800">
            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  {t(lang, 'splitTunnelTitle')}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {t(lang, 'splitTunnelDesc')}
                </div>
              </div>
              <button
                type="button"
                role="switch"
                dir="ltr"
                data-testid="iran-bypass-switch"
                aria-checked={splitTunneling}
                aria-label={t(lang, 'splitTunnelAria')}
                onClick={() => onToggleSplitTunneling(!splitTunneling)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                  splitTunneling ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform duration-150 ${
                    splitTunneling ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  {t(lang, 'killSwitchTitle')}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {t(lang, 'killSwitchDesc')}
                </div>
              </div>
              <button
                type="button"
                role="switch"
                dir="ltr"
                data-testid="kill-switch-toggle"
                aria-checked={killSwitch}
                aria-label={t(lang, 'killSwitchAria')}
                onClick={() => onToggleKillSwitch(!killSwitch)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                  killSwitch ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform duration-150 ${
                    killSwitch ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            <div className="flex items-center justify-between gap-4 py-3">
              <div>
                <div className="text-xs font-semibold text-slate-900 dark:text-white">
                  {t(lang, 'autoReconnectTitle')}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {t(lang, 'autoReconnectDesc')}
                </div>
              </div>
              <button
                type="button"
                role="switch"
                dir="ltr"
                data-testid="auto-reconnect-switch"
                aria-checked={autoReconnect}
                aria-label={t(lang, 'autoReconnectAria')}
                onClick={() => onToggleAutoReconnect(!autoReconnect)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                  autoReconnect ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform duration-150 ${
                    autoReconnect ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            {onToggleRelayMode && (
              <div className="flex items-center justify-between gap-4 py-3">
                <div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white">
                    {t(lang, 'relayModeTitle')}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {t(lang, 'relayModeDesc')}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  dir="ltr"
                  data-testid="settings-relay-mode-switch"
                  aria-checked={relayMode}
                  aria-label={t(lang, 'relayModeTitle')}
                  onClick={() => onToggleRelayMode(!relayMode)}
                  className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors duration-75 ${
                    relayMode ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                  }`}
                >
                  <span
                    className={`inline-block h-4 w-4 rounded-full bg-white ${
                      relayMode ? 'translate-x-6' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>
            )}

            {batteryOptStatus?.isAndroid && (
              <div
                data-testid="battery-opt-settings-row"
                className="flex flex-wrap sm:flex-nowrap items-center justify-between gap-3 py-3"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 dark:text-white">
                    {batteryOptStatus.isOptimized && (
                      <BatteryWarning
                        size={14}
                        className="shrink-0 text-amber-500"
                      />
                    )}
                    <span>{t(lang, 'batteryOptSettingsTitle')}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {t(lang, 'batteryOptSettingsDesc')}
                  </div>
                </div>
                {batteryOptStatus.isOptimized ? (
                  <button
                    type="button"
                    data-testid="battery-opt-settings-row-btn"
                    onClick={onOpenBatteryOptimizationSettings}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-amber-500/40 bg-amber-500/10 hover:bg-amber-500/20 active:scale-[0.97] px-3 py-1.5 text-xs font-semibold text-amber-700 dark:text-amber-300 transition"
                  >
                    <Settings size={14} />
                    <span>{t(lang, 'batteryOptOpenSettings')}</span>
                  </button>
                ) : (
                  <span className="inline-flex shrink-0 items-center gap-1 rounded-lg bg-emerald-500/10 px-2.5 py-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-400">
                    <Check size={13} />
                    <span>{t(lang, 'batteryOptUnrestricted')}</span>
                  </span>
                )}
              </div>
            )}

            {/* Collapsible Advanced Network Settings Accordion */}
            <div className="pt-3">
              <button
                type="button"
                data-testid="advanced-network-accordion-toggle"
                aria-expanded={advancedNetworkOpen}
                aria-controls="advanced-network-panel"
                onClick={() => setAdvancedNetworkOpen((prev) => !prev)}
                className="flex w-full items-center justify-between gap-3 rounded-xl border border-slate-200/80 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] px-3.5 py-3 text-start hover:border-emerald-500/40 transition"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <SlidersHorizontal
                    size={16}
                    strokeWidth={1.5}
                    aria-hidden="true"
                    className="shrink-0 text-emerald-500"
                  />
                  <div className="min-w-0">
                    <div className="text-xs font-bold text-slate-900 dark:text-white">
                      {t(lang, 'advancedNetworkTitle')}
                    </div>
                    <div className="truncate text-[11px] text-slate-500 dark:text-slate-400">
                      {t(lang, 'advancedNetworkDesc')}
                    </div>
                  </div>
                </div>
                <ChevronDown
                  size={16}
                  strokeWidth={1.5}
                  aria-hidden="true"
                  className={`shrink-0 text-slate-400 transition-transform duration-200 ${
                    advancedNetworkOpen ? 'rotate-180 text-emerald-500' : ''
                  }`}
                />
              </button>

              {advancedNetworkOpen && (
                <div
                  id="advanced-network-panel"
                  data-testid="advanced-network-accordion-panel"
                  className="mt-3 rounded-xl border border-slate-200/80 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] px-4 py-2 divide-y divide-slate-200/70 dark:divide-[#262A34]"
                >
                  <div className="flex items-center justify-between gap-4 py-3">
                    <div>
                      <div className="text-xs font-semibold text-slate-900 dark:text-white">
                        {t(lang, 'warpTitle')}
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {isStaticIp
                          ? t(lang, 'warpStaticDisabled')
                          : isGaming
                          ? t(lang, 'warpGamingDisabled')
                          : t(lang, 'warpDesc')}
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      dir="ltr"
                      disabled={isWarpDisabled}
                      aria-checked={useWarp && !isWarpDisabled}
                      aria-label={t(lang, 'warpAria')}
                      onClick={() => onToggleWarp(!useWarp)}
                      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors disabled:opacity-40 ${
                        useWarp && !isWarpDisabled ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow-sm transition-transform duration-150 ${
                          useWarp && !isWarpDisabled ? 'translate-x-6' : 'translate-x-1'
                        }`}
                      />
                    </button>
                  </div>

                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 py-3">
                    <div>
                      <label
                        htmlFor="custom-dns-input"
                        className="text-xs font-semibold text-slate-900 dark:text-white"
                      >
                        {t(lang, 'customDnsTitle')}
                      </label>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {t(lang, 'customDnsDesc')}
                      </div>
                    </div>
                    <input
                      id="custom-dns-input"
                      type="text"
                      dir="ltr"
                      value={customDns}
                      onChange={(e) => onChangeCustomDns(e.target.value)}
                      className="w-full sm:w-56 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-950/80 px-3 py-2 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                    />
                  </div>

                  <div className="pb-2">
                    <NetworkSpeedTestCard lang={lang} onLogEvent={onLogEvent} />
                  </div>
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Connection Doctor (Quick 4-Step Health Diagnostics) */}
        <section
          data-testid="connection-doctor-section"
          className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/10 text-emerald-600 dark:text-emerald-400">
                <Stethoscope size={18} />
              </div>
              <div className="min-w-0">
                <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t(lang, 'doctorTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t(lang, 'doctorDesc')}
                </p>
              </div>
            </div>

            <button
              type="button"
              data-testid="connection-doctor-run-btn"
              disabled={doctorRunning}
              onClick={() => void handleRunDoctor()}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.97] disabled:opacity-60 px-3.5 py-2 text-xs font-semibold text-white shadow-sm shadow-emerald-600/20 transition"
            >
              {doctorRunning ? (
                <Loader2 size={14} className="animate-spin" />
              ) : (
                <Stethoscope size={14} />
              )}
              <span>
                {doctorRunning
                  ? t(lang, 'doctorRunningBtn')
                  : doctorReport
                  ? t(lang, 'doctorRerunBtn')
                  : t(lang, 'doctorRunBtn')}
              </span>
            </button>
          </div>

          {doctorReport && (
            <div
              data-testid="connection-doctor-results"
              className="divide-y divide-slate-200/70 dark:divide-[#262A34] rounded-xl border border-slate-200/80 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] px-4"
            >
              {[
                {
                  id: 'internet',
                  label: t(lang, 'doctorCheckInternet'),
                  ok: doctorReport.internet.ok,
                  detail: doctorReport.internet.ok
                    ? t(lang, 'doctorInternetOk', { ms: doctorReport.internet.latencyMs ?? 1 })
                    : t(lang, 'doctorInternetFail'),
                  hint: doctorReport.internet.ok ? null : t(lang, 'doctorInternetHint'),
                },
                {
                  id: 'api',
                  label: t(lang, 'doctorCheckApi'),
                  ok: doctorReport.api.ok,
                  detail: doctorReport.api.ok
                    ? t(lang, 'doctorApiOk', { ms: doctorReport.api.latencyMs ?? 1 })
                    : t(lang, 'doctorApiFail'),
                  hint: doctorReport.api.ok ? null : t(lang, 'doctorApiHint'),
                },
                {
                  id: 'core',
                  label: t(lang, 'doctorCheckCore'),
                  ok: doctorReport.core.ok,
                  detail: doctorReport.core.webPreview
                    ? t(lang, 'doctorCoreWeb')
                    : doctorReport.core.ok
                    ? t(lang, 'doctorCoreOk', {
                        version: doctorReport.core.version || 'sing-box',
                      })
                    : t(lang, 'doctorCoreFail'),
                  hint: doctorReport.core.ok ? null : t(lang, 'doctorCoreHint'),
                },
                {
                  id: 'nodes',
                  label: t(lang, 'doctorCheckNodes'),
                  ok: doctorReport.nodes.ok,
                  detail:
                    doctorReport.nodes.testedCount === 0
                      ? t(lang, doctorReport.nodes.webVerified ? 'doctorNodesWebEmpty' : 'doctorNodesEmpty')
                      : doctorReport.nodes.webVerified
                      ? doctorReport.nodes.ok && doctorReport.nodes.bestName
                        ? t(lang, 'doctorNodesWebOk', {
                            name: doctorReport.nodes.bestName,
                            ms: doctorReport.nodes.bestLatencyMs ?? 1,
                            ok: doctorReport.nodes.reachableCount,
                            total: doctorReport.nodes.testedCount,
                          })
                        : t(lang, 'doctorNodesWebEmpty')
                      : doctorReport.nodes.ok && doctorReport.nodes.bestName
                      ? t(lang, 'doctorNodesOk', {
                          name: doctorReport.nodes.bestName,
                          ms: doctorReport.nodes.bestLatencyMs ?? 1,
                          ok: doctorReport.nodes.reachableCount,
                          total: doctorReport.nodes.testedCount,
                        })
                      : t(lang, 'doctorNodesFail', { total: doctorReport.nodes.testedCount }),
                  hint: doctorReport.nodes.ok ? null : t(lang, 'doctorNodesHint'),
                },
              ].map((item) => (
                <div key={item.id} className="py-3 space-y-1">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2 min-w-0">
                      {item.ok ? (
                        <CheckCircle2
                          size={15}
                          aria-hidden="true"
                          className="shrink-0 text-emerald-500"
                        />
                      ) : (
                        <XCircle
                          size={15}
                          aria-hidden="true"
                          className="shrink-0 text-rose-500"
                        />
                      )}
                      <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                        {item.label}
                      </span>
                    </div>
                    <span
                      className={`text-[11px] font-medium tabular-nums shrink-0 ${
                        item.ok
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {item.detail}
                    </span>
                  </div>
                  {item.hint && (
                    <p className="ps-6 text-[11px] text-amber-700 dark:text-amber-300">
                      {item.hint}
                    </p>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Real Connected Devices */}
        <section className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Smartphone size={18} className="text-emerald-500" />
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                {t(lang, 'devicesTitle')}
              </h2>
            </div>
            <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400" dir="ltr">
              {devices.length} / {maxDevices || '—'}
            </span>
          </div>

          {deviceError && (
            <p
              role="alert"
              data-testid="device-remove-error"
              className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-700 dark:text-rose-300"
            >
              {deviceError}
            </p>
          )}

          {devices.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t(lang, 'noDevicesText')}
            </p>
          ) : (
            <div className="divide-y divide-slate-200/70 dark:divide-slate-800">
              {devices.map((dev) => {
                const isCurrentDevice = Boolean(currentDeviceId && dev.device_id === currentDeviceId);
                return (
                  <div
                    key={dev.device_id}
                    data-testid={isCurrentDevice ? 'current-device-row' : 'device-row'}
                    className="flex items-center justify-between gap-3 py-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="truncate text-xs font-semibold text-slate-900 dark:text-white">
                          {dev.device_name || dev.platform}
                        </span>
                        {isCurrentDevice && (
                          <span
                            data-testid="current-device-badge"
                            className="inline-flex shrink-0 items-center rounded-md border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300"
                          >
                            {t(lang, 'currentDeviceBadge')}
                          </span>
                        )}
                      </div>
                      <div
                        className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 font-mono"
                        dir="ltr"
                      >
                        {dev.platform} · {dev.device_id.slice(0, 12)}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={removingId === dev.device_id}
                      onClick={async () => {
                        setDeviceError(null);
                        setRemovingId(dev.device_id);
                        try {
                          await onRemoveDevice(dev.device_id);
                        } catch (err) {
                          const rawMsg = err instanceof Error ? err.message : String(err || '');
                          const cleanMsg = rawMsg.startsWith('AUTH_EXPIRED:')
                            ? rawMsg.slice('AUTH_EXPIRED:'.length).trim()
                            : rawMsg.trim();
                          const displayMsg = cleanMsg || t(lang, 'deviceRemoveFailed');
                          setDeviceError(displayMsg);
                          onLogEvent?.(displayMsg);
                        } finally {
                          setRemovingId(null);
                        }
                      }}
                      aria-label={t(lang, 'removeDeviceAria', {
                        name: dev.device_name || dev.device_id,
                      })}
                      className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 disabled:opacity-50"
                    >
                      <Trash2 size={14} />
                      <span>{t(lang, 'remove')}</span>
                    </button>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* Telegram Account Linking */}
        <section className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              <Shield size={18} className="shrink-0 text-emerald-500" />
              <div className="min-w-0">
                <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                  {t(lang, 'telegramLinkTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t(lang, 'telegramLinkDesc')}
                </p>
              </div>
            </div>

            <button
              type="button"
              disabled={linkLoading}
              onClick={handleGenerateLinkCode}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.97] disabled:opacity-60 px-3.5 py-2 text-xs font-semibold text-white transition"
            >
              <Link2 size={15} />
              <span>{linkLoading ? t(lang, 'loadingCode') : t(lang, 'getLinkCode')}</span>
            </button>
          </div>

          {linkError && (
            <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
              {linkError}
            </p>
          )}

          {linkCode && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3">
              <div className="space-y-1">
                <div className="text-xs text-slate-700 dark:text-slate-200">
                  {t(lang, 'sendCommandToBot')}
                </div>
                <div
                  className="font-mono text-sm font-bold text-emerald-700 dark:text-emerald-300"
                  dir="ltr"
                >
                  /link {linkCode}
                </div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopyCode}
                  className="inline-flex items-center gap-1 rounded-lg border border-emerald-500/40 bg-white/80 dark:bg-slate-900 px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 active:scale-[0.97] transition"
                >
                  {copied ? <Check size={14} /> : <Copy size={14} />}
                  <span>{copied ? t(lang, 'copied') : t(lang, 'copyCommand')}</span>
                </button>
                {cleanBot && (
                  <a
                    href={`https://t.me/${cleanBot}`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white active:scale-[0.97] transition"
                  >
                    <Send size={14} />
                    <span dir="ltr">@{cleanBot}</span>
                  </a>
                )}
              </div>
            </div>
          )}
        </section>

        {/* Volunteer Bridge ("همیار اتصال") & Offline Emergency Trigger */}
        <VolunteerBridgePanel
          lang={lang}
          onConnectedAsPeer={onConnectedAsPeer}
          onLogEvent={(_lvl, msg) => onLogEvent?.(msg)}
          onShowToast={onShowToast}
        />

        {onOpenOfflineBridge && (
          <section className="rounded-xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="text-xs font-bold text-slate-900 dark:text-white">
                {t(lang, 'emergencyModalTitle')}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {t(lang, 'emergencyModalDesc')}
              </div>
            </div>
            <button
              type="button"
              data-testid="settings-open-offline-bridge-btn"
              onClick={() => onOpenOfflineBridge('offline')}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-emerald-500/45 bg-emerald-500/10 hover:bg-emerald-500/20 px-3 py-2 text-xs font-semibold text-emerald-600 dark:text-emerald-300 transition-colors duration-75"
            >
              <Shield size={14} />
              <span>{t(lang, 'emergencyBridgeBtn')}</span>
            </button>
          </section>
        )}

        {/* Account & Session Logout */}
        <section className="rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-5">
          <div className="flex items-center justify-between gap-4">
            <div className="min-w-0">
              <h2 className="text-sm font-bold text-slate-900 dark:text-white">
                {t(lang, 'accountTitle')}
              </h2>
              <p className="mt-0.5 truncate text-xs text-slate-500 dark:text-slate-400">
                {username
                  ? t(lang, 'signedInAs', { username })
                  : t(lang, 'sessionSaved')}
              </p>
            </div>
            <button
              type="button"
              onClick={onLogout}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-xl border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 active:scale-[0.97] px-3.5 py-2 text-xs font-semibold text-rose-600 dark:text-rose-400 transition"
            >
              <LogOut size={15} />
              <span>{t(lang, 'signOut')}</span>
            </button>
          </div>
        </section>
      </div>
    </div>
  );
};
