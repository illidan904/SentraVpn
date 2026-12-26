import React, { useCallback, useEffect, useRef, useState } from 'react';
import type {
  ActiveGamingDnsState,
  ActiveServerSelection,
  BootstrapResponse,
  BootstrapSubscription,
  ConnectionModeId,
  ConnectionStatus,
  DonatedOutboundRecord,
  LatestAppInfo,
  LiveOutboundNode,
  LogEntry,
  NavTab,
  PersistedSession,
  PersonalConfigItem,
  RoutingMode,
  TelemetrySnapshot,
  ThemeMode,
} from './types/sentra';
import {
  type Language,
  applyDocumentLanguage,
  getInitialLanguage,
  localizeAuthError,
  t,
} from './i18n/translations';
import {
  APP_VERSION,
  selectFastestHealthyServer,
} from './utils/proxyParser';
import {
  type TrafficPoint,
  appendTrafficSample,
  pruneTrafficHistory,
} from './utils/trafficHistory';
import {
  EMPTY_SESSION_TIMER,
  type PersistedSessionTimer,
  clearPersistedSessionTimer,
  computeSessionDurationSeconds,
  loadPersistedSessionTimer,
  pauseSessionTimer,
  reconcileWithNativeUptime,
  savePersistedSessionTimer,
  startOrResumeSessionTimer,
  stopSessionTimer,
} from './utils/sessionTimer';
import {
  type BatteryOptimizationStatus,
  type NetworkConnectionSnapshot,
  type ReconnectReason,
  RECONNECT_DEBOUNCE_MS,
  buildNetworkFingerprint,
  classifyNodeConnectionError,
  detectSleepWakeJump,
  getInitialAutoReconnect,
  getInitialBatteryWarningDismissed,
  persistAutoReconnect,
  persistBatteryWarningDismissed,
  shouldShowBatteryOptimizationWarning,
  shouldTriggerAutoReconnect,
} from './utils/reconnectPolicy';
import {
  PING_OPT_INTERVAL_MS,
  didOutboundOrderChange,
  getInitialPingOptimizationEnabled,
  persistPingOptimizationEnabled,
  resolveOutboundLatency,
  shouldRunPeriodicPingOptimization,
  sortOutboundsByLatency,
} from './utils/pingOptimization';
import {
  BOOTSTRAP_POLL_INTERVAL_MS,
  STATE_PUSH_DEBOUNCE_MS,
  buildSyncStatePayload,
  mergePersonalConfigs,
  normalizeRemoteClientState,
  parseIsoTimestampMs,
  resolveSubscriptionQuotaMetrics,
  shouldApplyRemoteState,
} from './utils/clientSync';
import {
  formatStandardizedServerName,
  normalizeOutboundsDisplayNames,
} from './utils/serverGrouping';
import { computeJitteredIntervalMs } from './utils/endpointFallback';
import {
  type AppUpdateProgress,
  type GithubReleaseUpdate,
  ApiRequestError,
  addEcosystemOutboundToServer,
  checkGithubLatestRelease,
  connectVpnNative,
  detectClientPlatform,
  triggerSelfUpdate,
  disconnectVpnNative,
  donateOutboundToServer,
  fetchBootstrap,
  fetchMyDonations,
  fetchUnifiedBootstrap,
  getBatteryOptimizationStatusNative,
  isTauriRuntime,
  loadPersonalConfigs,
  logoutSession,
  openExternalUrl,
  refreshDynamicEndpoints,
  openBatteryOptimizationSettingsNative,
  pingServerNode,
  pushClientSyncState,
  reconnectVpnNative,
  redeemLicenseKey,
  removeUserDevice,
  reportNodeFailure,
  checkDesktopUpdaterManifest,
  requestTelegramLinkCode,
  resolveClientDeviceMetadata,
  restorePersistedSession,
  runConnectionDiagnostics,
  savePersonalConfigs,
  setActiveOutboundNative,
  setAutoReconnectNative,
  setConnectionModeNative,
  setKillSwitchNative,
  setRelayModeNative,
  setRoutingModeNative,
  setSplitTunnelingNative,
  setUseWarpNative,
  subscribeNativeTelemetry,
} from './services/api';
import { raceServerLatenciesNative } from './services/nativeCore';
import { SplashScreen } from './components/SplashScreen';
import { AuthView } from './components/AuthView';
import { Sidebar } from './components/Sidebar';
import { TopSubscriptionBar } from './components/TopSubscriptionBar';
import { UpdateBanner, resolveBannerUpdate } from './components/UpdateBanner';
import { resolveRuntimeAppVersion } from './utils/appVersion';
import { BatteryOptimizationBanner } from './components/BatteryOptimizationBanner';
import { HomeView } from './components/HomeView';
import { ProfilesView } from './components/ProfilesView';
import { GamingView } from './components/GamingView.jsx';
import { DonateOutboundView } from './components/DonateOutboundView';
import { SettingsView } from './components/SettingsView';
import { LogsView } from './components/LogsView';
import {
  disconnectGamingDns,
  getActiveGamingDns,
} from './services/gamingAnalyzer.js';
import { AddConfigModal } from './components/AddConfigModal';
import { DiagnosticsModal } from './components/DiagnosticsModal';
import { DonateModal } from './components/DonateModal';
import { UpgradeModal } from './components/UpgradeModal';
import { WebConnectPreviewModal } from './components/WebConnectPreviewModal';
import { OfflineBridgeModal, type OfflineBridgeTab } from './components/OfflineBridgeModal';
import { OfflineIndicator } from './components/OfflineIndicator';
import {
  DEFAULT_KILL_SWITCH_ENABLED,
  type ConnectionDiagnosticsReport,
} from './utils/smartConnect';
import {
  loadCachedActiveServer,
  loadCachedBootstrapFromCacheStorage,
  loadCachedBootstrapSnapshot,
  loadCachedDonationsSnapshot,
  loadCachedProfileV1,
  saveCachedActiveServer,
  saveCachedBootstrapSnapshot,
  saveCachedDonationsSnapshot,
  saveCachedProfileV1,
} from './utils/offlineCache';
import {
  API_BASE_URL,
  DEFAULT_CUSTOM_DNS,
  DEFAULT_TELEGRAM_BOT_USERNAME,
  THEME_STORAGE_KEY,
} from './constants';

const DISMISSED_UPDATE_VERSION_KEY = 'sentra_dismissed_update_v1';
const REDUCE_MOTION_STORAGE_KEY = 'sentra_reduce_motion';
const TRAFFIC_THROTTLE_MS = 250; // Max 4 FPS live chart/telemetry updates for low-end devices

function getInitialReduceMotion(): boolean {
  try {
    const saved = localStorage.getItem(REDUCE_MOTION_STORAGE_KEY);
    if (saved === '1' || saved === 'true') return true;
    if (saved === '0' || saved === 'false') return false;
  } catch {
    // ignore storage errors
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }
  return false;
}

function getInitialDismissedUpdateVersion(): string | null {
  try {
    const saved = localStorage.getItem(DISMISSED_UPDATE_VERSION_KEY);
    return saved && saved.trim() ? saved.trim() : null;
  } catch {
    return null;
  }
}

const EMPTY_TELEMETRY: TelemetrySnapshot = {
  download_speed_bps: 0,
  upload_speed_bps: 0,
  total_download_bytes: 0,
  total_upload_bytes: 0,
  ping_ms: null,
  uptime_seconds: 0,
};

function makeLogEntry(level: LogEntry['level'], message: string): LogEntry {
  const now = new Date();
  const timestamp = now.toTimeString().slice(0, 8);
  return {
    id: `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
    timestamp,
    level,
    message,
  };
}

function getInitialTheme(): ThemeMode {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
  }
  return 'dark';
}

function shouldSkipSplash(): boolean {
  if (typeof window === 'undefined') return false;
  const params = new URLSearchParams(window.location.search);
  return params.get('autostart') === '1';
}

function outboundToSelection(
  node: LiveOutboundNode,
  measuredPing: number | null | undefined
): ActiveServerSelection {
  return {
    kind: 'server',
    id: node.id,
    name: node.name,
    protocol: node.protocol,
    country_code: node.country_code,
    country_name: node.country_name,
    flag: node.flag || '🌐',
    server_address: node.server_address,
    server_port: node.server_port,
    latency_ms:
      measuredPing !== undefined
        ? measuredPing
        : node.latency_ms > 0
        ? node.latency_ms
        : null,
    uri: node.uri,
  };
}

export const App: React.FC = () => {
  const [lang, setLang] = useState<Language>(getInitialLanguage);
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [reduceMotion, setReduceMotion] = useState<boolean>(getInitialReduceMotion);
  const [splashDone, setSplashDone] = useState<boolean>(shouldSkipSplash);
  const [splashStatusKey, setSplashStatusKey] = useState<'splashChecking' | 'splashSyncing'>(
    'splashChecking'
  );
  const [session, setSession] = useState<PersistedSession | null>(null);
  const [currentDeviceId, setCurrentDeviceId] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const [bootstrap, setBootstrap] = useState<BootstrapResponse | null>(null);
  const [lastConfigCachedAt, setLastConfigCachedAt] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);

  const [runtimeAppVersion, setRuntimeAppVersion] = useState<string>(APP_VERSION);
  const [releaseUpdate, setReleaseUpdate] = useState<GithubReleaseUpdate | null>(null);
  const [guestLatestApp, setGuestLatestApp] = useState<LatestAppInfo | null>(null);
  const [updateProgress, setUpdateProgress] = useState<AppUpdateProgress | null>(null);
  const [isUpdatingApp, setIsUpdatingApp] = useState(false);
  const [dismissedUpdateVersion, setDismissedUpdateVersion] = useState<string | null>(
    getInitialDismissedUpdateVersion
  );

  const [activeTab, setActiveTab] = useState<NavTab>('home');
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>('disconnected');
  const [connectionError, setConnectionError] = useState<string | null>(null);
  const [selectedMode, setSelectedMode] = useState<ConnectionModeId>('web_browsing');

  const [routingMode, setRoutingMode] = useState<RoutingMode>('tunnel');
  const [splitTunneling, setSplitTunneling] = useState(true);
  const [killSwitch, setKillSwitch] = useState<boolean>(DEFAULT_KILL_SWITCH_ENABLED);
  const [autoReconnect, setAutoReconnect] = useState<boolean>(getInitialAutoReconnect);
  const [batteryOptStatus, setBatteryOptStatus] = useState<BatteryOptimizationStatus | null>(null);
  const [batteryWarningDismissed, setBatteryWarningDismissed] = useState<boolean>(
    getInitialBatteryWarningDismissed
  );
  const [useWarp, setUseWarp] = useState(false);
  const [customDns, setCustomDns] = useState(DEFAULT_CUSTOM_DNS);
  const [activeGamingDns, setActiveGamingDns] = useState<ActiveGamingDnsState | null>(null);

  const [personalConfigs, setPersonalConfigs] = useState<PersonalConfigItem[]>([]);
  const [activeServer, setActiveServer] = useState<ActiveServerSelection | null>(null);
  const [autoMode, setAutoMode] = useState(true);
  const [autoResolving, setAutoResolving] = useState(false);
  const [testingAll, setTestingAll] = useState(false);
  const [pingOptimizationEnabled, setPingOptimizationEnabled] = useState<boolean>(
    getInitialPingOptimizationEnabled
  );
  const [pingOptimizing, setPingOptimizing] = useState(false);
  const [lastPingOptimizedAt, setLastPingOptimizedAt] = useState<number | null>(null);
  const [livePings, setLivePings] = useState<Record<string, number | null>>({});
  const [pingingIds, setPingingIds] = useState<Record<string, boolean>>({});

  const [donations, setDonations] = useState<DonatedOutboundRecord[]>([]);
  const [loadingDonations, setLoadingDonations] = useState(false);

  const [telemetry, setTelemetry] = useState<TelemetrySnapshot>(EMPTY_TELEMETRY);
  const [sessionTimer, setSessionTimer] = useState<PersistedSessionTimer>(() =>
    loadPersistedSessionTimer()
  );
  const [sessionNowMs, setSessionNowMs] = useState<number>(() => Date.now());
  const [trafficHistory, setTrafficHistory] = useState<TrafficPoint[]>([]);
  const [trafficNowMs, setTrafficNowMs] = useState<number>(() => Date.now());
  const [logs, setLogs] = useState<LogEntry[]>([]);

  const [addConfigOpen, setAddConfigOpen] = useState(false);
  const [diagnosticsOpen, setDiagnosticsOpen] = useState(false);
  const [diagnosticsRunning, setDiagnosticsRunning] = useState(false);
  const [diagnosticsReport, setDiagnosticsReport] = useState<ConnectionDiagnosticsReport | null>(null);
  const [upgradeModalOpen, setUpgradeModalOpen] = useState(false);
  const [subscriptionRequired, setSubscriptionRequired] = useState(false);
  const [webConnectModalOpen, setWebConnectModalOpen] = useState(false);
  const [offlineBridgeOpen, setOfflineBridgeOpen] = useState(false);
  const [offlineBridgeTab, setOfflineBridgeTab] = useState<OfflineBridgeTab>('offline');
  const [relayMode, setRelayMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('sentra_relay_mode_v1') === '1';
    } catch {
      return false;
    }
  });
  const [donateModalConfig, setDonateModalConfig] = useState<PersonalConfigItem | null>(null);
  const [toast, setToast] = useState<{ kind: 'success' | 'error' | 'info'; text: string } | null>(null);
  const [failoverToast, setFailoverToast] = useState<string | null>(null);

  const toastTimerRef = useRef<number | null>(null);
  const failoverToastTimerRef = useRef<number | null>(null);
  const langRef = useRef<Language>(lang);
  langRef.current = lang;
  const autoReconnectRef = useRef<boolean>(autoReconnect);
  autoReconnectRef.current = autoReconnect;
  const sessionRef = useRef<PersistedSession | null>(session);
  sessionRef.current = session;
  const activeServerRef = useRef<ActiveServerSelection | null>(activeServer);
  activeServerRef.current = activeServer;
  const lastTrafficUpdateAtRef = useRef<number>(0);
  const userWantsConnectedRef = useRef<boolean>(false);
  const isReconnectingRef = useRef<boolean>(false);
  const pingOptimizationEnabledRef = useRef<boolean>(pingOptimizationEnabled);
  pingOptimizationEnabledRef.current = pingOptimizationEnabled;
  const pingOptimizingRef = useRef<boolean>(pingOptimizing);
  pingOptimizingRef.current = pingOptimizing;
  const testingAllRef = useRef<boolean>(testingAll);
  testingAllRef.current = testingAll;
  const autoResolvingRef = useRef<boolean>(autoResolving);
  autoResolvingRef.current = autoResolving;
  const autoModeRef = useRef<boolean>(autoMode);
  autoModeRef.current = autoMode;
  const connectionStatusRef = useRef<ConnectionStatus>(connectionStatus);
  connectionStatusRef.current = connectionStatus;
  const selectedModeRef = useRef<ConnectionModeId>(selectedMode);
  selectedModeRef.current = selectedMode;
  const lastPingOptimizedAtRef = useRef<number | null>(lastPingOptimizedAt);
  lastPingOptimizedAtRef.current = lastPingOptimizedAt;
  const livePingsRef = useRef<Record<string, number | null>>(livePings);
  livePingsRef.current = livePings;
  const outboundsRef = useRef<LiveOutboundNode[]>(bootstrap?.outbounds || []);
  outboundsRef.current = bootstrap?.outbounds || [];
  const lastOptimizedOrderIdsRef = useRef<string[]>([]);
  const reconnectAttemptsRef = useRef<number>(0);
  const reconnectDebounceRef = useRef<number | null>(null);
  const syncingInFlightRef = useRef<boolean>(false);
  const lastSyncCompletedAtRef = useRef<number>(0);
  const hydratingFromServerRef = useRef<boolean>(false);
  const hasHydratedCloudStateRef = useRef<boolean>(false);
  const lastRemoteStateUpdatedAtMsRef = useRef<number>(0);
  const syncStatePushTimerRef = useRef<number | null>(null);
  const personalConfigsRef = useRef<PersonalConfigItem[]>(personalConfigs);
  personalConfigsRef.current = personalConfigs;
  const activeTabRef = useRef<NavTab>(activeTab);
  activeTabRef.current = activeTab;
  const syncedPrefsRef = useRef({
    selected_mode: selectedMode,
    routing_mode: routingMode,
    split_tunneling: splitTunneling,
    kill_switch: killSwitch,
    auto_reconnect: autoReconnect,
    ping_optimization_enabled: pingOptimizationEnabled,
    use_warp: useWarp,
    custom_dns: customDns,
    selected_outbound_id: activeServer?.id ?? null,
    auto_mode: autoMode,
    lang,
    theme,
  });
  syncedPrefsRef.current = {
    selected_mode: selectedMode,
    routing_mode: routingMode,
    split_tunneling: splitTunneling,
    kill_switch: killSwitch,
    auto_reconnect: autoReconnect,
    ping_optimization_enabled: pingOptimizationEnabled,
    use_warp: useWarp,
    custom_dns: customDns,
    selected_outbound_id: activeServer?.id ?? null,
    auto_mode: autoMode,
    lang,
    theme,
  };

  const pushLog = useCallback((level: LogEntry['level'], message: string) => {
    const nextEntry = makeLogEntry(level, message);
    setLogs((prev) => (prev.length >= 50 ? [nextEntry] : [...prev, nextEntry]));
  }, []);

  const showToast = useCallback((kind: 'success' | 'error' | 'info', text: string) => {
    setToast({ kind, text });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 4200);
  }, []);

  // Apply language & LTR/RTL direction immediately and persist
  useEffect(() => {
    applyDocumentLanguage(lang);
  }, [lang]);

  // Apply Dark / Light theme class to <html>
  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // ignore
    }
  }, [theme]);

  // Dynamic Gaming Theme: switch `data-theme="gaming"` on Gaming Hub and restore `"classic"` elsewhere
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = session && activeTab === 'gaming' ? 'gaming' : 'classic';
    return () => {
      root.dataset.theme = 'classic';
    };
  }, [activeTab, session]);

  // Apply Lite Mode / Reduce Motion class to <html> and persist
  useEffect(() => {
    const root = document.documentElement;
    root.classList.toggle('reduce-motion', reduceMotion);
    try {
      localStorage.setItem(REDUCE_MOTION_STORAGE_KEY, reduceMotion ? '1' : '0');
    } catch {
      // ignore
    }
  }, [reduceMotion]);

  // Pause CSS animations automatically when the window or tab is hidden/minimized
  useEffect(() => {
    const syncVisibilityPause = () => {
      document.body.classList.toggle('app-paused', document.hidden);
    };
    syncVisibilityPause();
    document.addEventListener('visibilitychange', syncVisibilityPause);
    return () => {
      document.removeEventListener('visibilitychange', syncVisibilityPause);
      document.body.classList.remove('app-paused');
    };
  }, []);

  // Non-blocking background refresh of anti-censorship endpoints.json + silent desktop updater check
  useEffect(() => {
    let cancelled = false;
    void resolveRuntimeAppVersion()
      .then((installedVersion) => {
        if (cancelled) return installedVersion;
        if (installedVersion) {
          setRuntimeAppVersion(installedVersion);
        }
        return installedVersion || APP_VERSION;
      })
      .then((installedVersion) =>
        refreshDynamicEndpoints(false).finally(() => {
          if (cancelled) return;
          void Promise.allSettled([
            checkDesktopUpdaterManifest(installedVersion),
            checkGithubLatestRelease(installedVersion),
          ]).then(([manifestRes, releaseRes]) => {
            if (cancelled) return;
            const manifestUpdate = manifestRes.status === 'fulfilled' ? manifestRes.value : null;
            const releaseFallback = releaseRes.status === 'fulfilled' ? releaseRes.value : null;
            const resolved = manifestUpdate || releaseFallback;
            if (resolved) {
              setReleaseUpdate(resolved);
              pushLog('INFO', `Update available: ${resolved.version} (${resolved.url})`);
            }
          });
        })
      );
    return () => {
      cancelled = true;
    };
  }, [pushLog]);

  // Listen for native Rust tunnel watchdog auto-failover notifications on desktop
  useEffect(() => {
    if (!isTauriRuntime()) return;
    let disposed = false;
    let unlisten: (() => void) | null = null;
    const tauriGlobal = (
      window as unknown as {
        __TAURI__?: {
          event?: {
            listen?: (
              event: string,
              cb: (ev: { payload?: { message_fa?: string; message_en?: string; target_tag?: string } }) => void
            ) => Promise<() => void>;
          };
        };
      }
    ).__TAURI__;
    const listenFn = tauriGlobal?.event?.listen;
    if (typeof listenFn === 'function') {
      void listenFn('sentra-failover-toast', (ev) => {
        if (disposed) return;
        const text =
          langRef.current === 'fa'
            ? ev.payload?.message_fa || 'اتصال به صورت خودکار به سرور پایدارتر منتقل شد'
            : ev.payload?.message_en || 'Connection automatically switched to a more stable server';
        setFailoverToast(text);
        pushLog('INFO', `Auto-failover completed: ${ev.payload?.target_tag || 'stable-node'}`);
        if (failoverToastTimerRef.current) window.clearTimeout(failoverToastTimerRef.current);
        failoverToastTimerRef.current = window.setTimeout(() => setFailoverToast(null), 5200);
      })
        .then((fn) => {
          if (disposed) {
            fn();
          } else {
            unlisten = fn;
          }
        })
        .catch(() => {});
    }
    return () => {
      disposed = true;
      if (unlisten) unlisten();
      if (failoverToastTimerRef.current) window.clearTimeout(failoverToastTimerRef.current);
    };
  }, [pushLog]);

  const handleRunConnectionDiagnostics = useCallback(async () => {
    setDiagnosticsRunning(true);
    try {
      const report = await runConnectionDiagnostics();
      setDiagnosticsReport(report);
      pushLog(
        report.all_healthy ? 'INFO' : 'WARN',
        `Diagnostics completed (${report.all_healthy ? 'healthy' : 'attention needed'}).`
      );
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : String(err));
    } finally {
      setDiagnosticsRunning(false);
    }
  }, [pushLog, showToast]);

  const toggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const syncWithServer = useCallback(
    async (activeSession: PersistedSession, options?: { silent?: boolean; forceRefresh?: boolean }) => {
      const silent = Boolean(options?.silent);
      const forceRefresh = !silent || Boolean(options?.forceRefresh);
      if (syncingInFlightRef.current && silent) return;
      syncingInFlightRef.current = true;
      if (!silent) {
        setSyncing(true);
        setSyncError(null);
        pushLog('SYNC', `Requesting live subscription and outbounds from ${API_BASE_URL}...`);
      }
      try {
        const rawData = await fetchBootstrap(activeSession.subscription_token, {
          forceRefresh,
        });
        const data: BootstrapResponse = {
          ...rawData,
          outbounds: normalizeOutboundsDisplayNames(rawData.outbounds || []),
        };
        lastSyncCompletedAtRef.current = Date.now();
        setBootstrap(data);
        const cachedEnv = saveCachedBootstrapSnapshot(activeSession.subscription_token, data);
        if (cachedEnv) {
          setLastConfigCachedAt(cachedEnv.cachedAt);
        }
        if (data.outbounds.length > 0) {
          saveCachedProfileV1({ outbounds: data.outbounds });
        }
        setSyncError(null);
        const subStatus = String(data.subscription?.status || '').toLowerCase();
        const subPlanTier = String(data.subscription?.plan_tier || '').toLowerCase();
        const subExpiresMs = data.subscription?.expires_at
          ? Date.parse(String(data.subscription.expires_at))
          : NaN;
        const isExpired = Number.isFinite(subExpiresMs) && subExpiresMs < Date.now();
        const isPaid = subPlanTier === 'pro' || subPlanTier === 'flow_plus';
        if (subStatus !== 'active' || !isPaid || isExpired) {
          setSubscriptionRequired(true);
        } else {
          setSubscriptionRequired(false);
        }

        // Reflect live account/subscription updates (e.g. Telegram upgrades, plan_tier changes, or account linking)
        setSession((prev) => {
          if (!prev || prev.subscription_token !== activeSession.subscription_token) return prev;
          const nextUsername = data.user?.username || data.user?.first_name || prev.username;
          const nextTier = data.subscription?.tier || prev.tier;
          const nextPlanTier = data.subscription?.plan_tier ?? prev.plan_tier;
          const nextConnectCode = data.subscription?.connect_code ?? prev.connect_code;
          const nextExpires = data.subscription?.expires_at ?? prev.expires_at;
          if (
            nextUsername === prev.username &&
            nextTier === prev.tier &&
            nextPlanTier === prev.plan_tier &&
            nextConnectCode === prev.connect_code &&
            nextExpires === prev.expires_at
          ) {
            return prev;
          }
          return {
            ...prev,
            username: nextUsername,
            tier: nextTier,
            plan_tier: nextPlanTier,
            connect_code: nextConnectCode,
            expires_at: nextExpires,
          };
        });

        // Hydrate cross-device synced personal configs & preferences from database
        const remoteState = normalizeRemoteClientState(data.client_state);
        let syncedSelectedServer: ActiveServerSelection | null = null;
        if (remoteState) {
          const isFirstHydration = !hasHydratedCloudStateRef.current;
          if (
            remoteState.updated_at &&
            shouldApplyRemoteState(lastRemoteStateUpdatedAtMsRef.current, remoteState.updated_at)
          ) {
            hydratingFromServerRef.current = true;
            lastRemoteStateUpdatedAtMsRef.current = parseIsoTimestampMs(remoteState.updated_at);

            const mergedConfigs = mergePersonalConfigs(
              personalConfigsRef.current,
              remoteState.personal_configs,
              !isFirstHydration || remoteState.personal_configs.length > 0
            );
            personalConfigsRef.current = mergedConfigs;
            setPersonalConfigs(mergedConfigs);
            void savePersonalConfigs(mergedConfigs);

            const p = remoteState.preferences;
            const gamingModeInfo = data.modes.find((m) => m.id === 'gaming');
            if (p.selected_mode) {
              const safeMode: ConnectionModeId =
                p.selected_mode === 'gaming' && gamingModeInfo?.status === 'coming_soon'
                  ? 'web_browsing'
                  : p.selected_mode;
              setSelectedMode(safeMode);
              void setConnectionModeNative(safeMode).catch(() => {});
            }
            if (p.routing_mode) {
              setRoutingMode(p.routing_mode);
              void setRoutingModeNative(p.routing_mode).catch(() => {});
            }
            if (typeof p.split_tunneling === 'boolean') {
              setSplitTunneling(p.split_tunneling);
              void setSplitTunnelingNative(p.split_tunneling).catch(() => {});
            }
            if (typeof p.kill_switch === 'boolean') {
              setKillSwitch(p.kill_switch);
              void setKillSwitchNative(p.kill_switch).catch(() => {});
            }
            if (typeof p.auto_reconnect === 'boolean') {
              setAutoReconnect(p.auto_reconnect);
            }
            if (typeof p.ping_optimization_enabled === 'boolean') {
              setPingOptimizationEnabled(p.ping_optimization_enabled);
            }
            if (typeof p.use_warp === 'boolean') {
              const effectiveWarp =
                p.selected_mode === 'static_ip' || p.selected_mode === 'gaming'
                  ? false
                  : p.use_warp;
              setUseWarp(effectiveWarp);
              void setUseWarpNative(effectiveWarp).catch(() => {});
            }
            if (p.custom_dns) {
              setCustomDns(p.custom_dns);
            }
            if (typeof p.auto_mode === 'boolean') {
              setAutoMode(p.auto_mode);
            }
            if (p.lang) {
              setLang(p.lang);
            }
            if (p.theme) {
              setTheme(p.theme);
            }
            if (p.selected_outbound_id) {
              const matchedServer = data.outbounds.find((o) => o.id === p.selected_outbound_id);
              if (matchedServer) {
                syncedSelectedServer = outboundToSelection(matchedServer, undefined);
                void setActiveOutboundNative(matchedServer.id, null);
              } else {
                const matchedPersonal = mergedConfigs.find((c) => c.id === p.selected_outbound_id);
                if (matchedPersonal) {
                  syncedSelectedServer = {
                    kind: 'personal',
                    id: matchedPersonal.id,
                    name: matchedPersonal.name,
                    protocol: matchedPersonal.protocol,
                    country_code: matchedPersonal.country_code,
                    country_name:
                      matchedPersonal.country_code === 'XX'
                        ? t(langRef.current, 'personalCountry')
                        : matchedPersonal.country_code,
                    flag: matchedPersonal.flag,
                    server_address: matchedPersonal.server_address,
                    server_port: matchedPersonal.server_port,
                    latency_ms: matchedPersonal.latency_ms,
                    uri: matchedPersonal.uri,
                  };
                  void setActiveOutboundNative(null, matchedPersonal.uri);
                }
              }
            }

            window.setTimeout(() => {
              hydratingFromServerRef.current = false;
            }, 60);
          } else if (
            isFirstHydration &&
            !remoteState.updated_at &&
            personalConfigsRef.current.length > 0
          ) {
            const payload = buildSyncStatePayload(
              personalConfigsRef.current,
              syncedPrefsRef.current
            );
            void pushClientSyncState(activeSession.subscription_token, payload)
              .then((saved) => {
                const savedMs = parseIsoTimestampMs(saved.updated_at);
                if (savedMs > 0) lastRemoteStateUpdatedAtMsRef.current = savedMs;
              })
              .catch(() => {});
          }
          hasHydratedCloudStateRef.current = true;
        }

        if (!silent) {
          pushLog(
            'SYNC',
            `Synced ${data.outbounds.length} active outbounds (${data.subscription.tier}).`
          );
        }

        setActiveServer((current) => {
          if (syncedSelectedServer) {
            return syncedSelectedServer;
          }
          if (current) {
            if (current.kind === 'server') {
              const refreshed = data.outbounds.find((o) => o.id === current.id);
              if (refreshed) {
                return outboundToSelection(
                  refreshed,
                  refreshed.latency_ms > 0 ? refreshed.latency_ms : current.latency_ms
                );
              }
            }
            return current;
          }
          const fastestBaseline = selectFastestHealthyServer(data.outbounds, {});
          const fallback = fastestBaseline?.node || data.outbounds[0];
          if (!fallback) return null;
          void setActiveOutboundNative(fallback.id, null);
          return outboundToSelection(fallback, undefined);
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Sync failed';
        const isSubRequired =
          (err instanceof ApiRequestError && err.code === 'SUBSCRIPTION_REQUIRED') ||
          msg.includes('SUBSCRIPTION_REQUIRED');
        if (isSubRequired) {
          pushLog('WARN', 'Active paid subscription required to use SentraVPN app.');
          setSubscriptionRequired(true);
          setSyncError(null);
        } else if (msg.startsWith('AUTH_EXPIRED:')) {
          const clean = msg.replace('AUTH_EXPIRED:', '').trim();
          pushLog('ERROR', `Session expired: ${clean}`);
          userWantsConnectedRef.current = false;
          hasHydratedCloudStateRef.current = false;
          lastRemoteStateUpdatedAtMsRef.current = 0;
          setSubscriptionRequired(false);
          await logoutSession();
          setSession(null);
          setBootstrap(null);
          setAuthNotice(localizeAuthError(err, langRef.current, 'sessionExpiredNotice'));
        } else if (!silent) {
          if (typeof navigator !== 'undefined' && !navigator.onLine) {
            pushLog('INFO', 'Offline mode active — running with locally cached configuration.');
          } else {
            setSyncError(msg);
            pushLog('WARN', `Live sync unavailable: ${msg}`);
          }
        }
      } finally {
        syncingInFlightRef.current = false;
        if (!silent) {
          setSyncing(false);
        }
      }
    },
    [pushLog]
  );

  const loadDonations = useCallback(
    async (activeSession: PersistedSession) => {
      setLoadingDonations(true);
      try {
        const list = await fetchMyDonations(activeSession.subscription_token);
        setDonations(list);
        saveCachedDonationsSnapshot(activeSession.subscription_token, list);
      } catch (err) {
        if (typeof navigator === 'undefined' || navigator.onLine) {
          pushLog(
            'WARN',
            `Failed to load donations: ${err instanceof Error ? err.message : String(err)}`
          );
        }
      } finally {
        setLoadingDonations(false);
      }
    },
    [pushLog]
  );

  // Persist active server selection locally so offline startups restore it immediately
  useEffect(() => {
    if (session?.subscription_token) {
      saveCachedActiveServer(session.subscription_token, activeServer);
    }
  }, [session?.subscription_token, activeServer]);

  // Log when the Service Worker finishes precaching static assets for offline use
  useEffect(() => {
    const onOfflineReady = () => {
      pushLog('INFO', 'Service Worker ready — static assets cached for instant offline boot.');
    };
    window.addEventListener('sentra:sw-offline-ready', onOfflineReady);
    return () => {
      window.removeEventListener('sentra:sw-offline-ready', onOfflineReady);
    };
  }, [pushLog]);

  useEffect(() => {
    let active = true;
    void resolveClientDeviceMetadata()
      .then((meta) => {
        if (active && meta?.device_id) {
          setCurrentDeviceId(meta.device_id);
        }
      })
      .catch(() => undefined);
    void getActiveGamingDns()
      .then((state) => {
        if (active && state) {
          setActiveGamingDns(state);
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, []);

  // Startup bootstrap: hydrate instantly from last known local config cache (0ms offline boot), then sync in background
  useEffect(() => {
    let cancelled = false;
    const skipSplash = shouldSkipSplash();

    const init = async () => {
      const [restored, savedPersonal] = await Promise.all([
        restorePersistedSession(),
        loadPersonalConfigs(),
      ]);

      if (cancelled) return;
      setPersonalConfigs(savedPersonal);

      if (restored) {
        setSession(restored);

        // 1. Check local cached configuration synchronously first (then CacheStorage fallback)
        let cachedBootstrap = loadCachedBootstrapSnapshot(restored.subscription_token);
        if (!cachedBootstrap) {
          cachedBootstrap = await loadCachedBootstrapFromCacheStorage(restored.subscription_token);
        }
        const cachedDonations = loadCachedDonationsSnapshot(restored.subscription_token);
        const cachedSelection = loadCachedActiveServer(restored.subscription_token);

        if (cancelled) return;

        if (cachedDonations) {
          setDonations(cachedDonations);
        }

        if (cachedBootstrap) {
          const data: BootstrapResponse = {
            ...cachedBootstrap.data,
            outbounds: normalizeOutboundsDisplayNames(cachedBootstrap.data.outbounds || []),
          };
          setBootstrap(data);
          setLastConfigCachedAt(cachedBootstrap.cachedAt);

          const cachedRemoteState = normalizeRemoteClientState(data.client_state);
          if (cachedRemoteState) {
            hydratingFromServerRef.current = true;
            if (cachedRemoteState.updated_at) {
              lastRemoteStateUpdatedAtMsRef.current = parseIsoTimestampMs(
                cachedRemoteState.updated_at
              );
            }
            const merged = mergePersonalConfigs(
              savedPersonal,
              cachedRemoteState.personal_configs,
              cachedRemoteState.personal_configs.length > 0
            );
            personalConfigsRef.current = merged;
            setPersonalConfigs(merged);
            const p = cachedRemoteState.preferences;
            const cachedGamingInfo = data.modes.find((m) => m.id === 'gaming');
            if (p.selected_mode) {
              const safeMode: ConnectionModeId =
                p.selected_mode === 'gaming' && cachedGamingInfo?.status === 'coming_soon'
                  ? 'web_browsing'
                  : p.selected_mode;
              setSelectedMode(safeMode);
            }
            if (p.routing_mode) setRoutingMode(p.routing_mode);
            if (typeof p.split_tunneling === 'boolean') setSplitTunneling(p.split_tunneling);
            if (typeof p.kill_switch === 'boolean') setKillSwitch(p.kill_switch);
            if (typeof p.auto_reconnect === 'boolean') setAutoReconnect(p.auto_reconnect);
            if (typeof p.ping_optimization_enabled === 'boolean') {
              setPingOptimizationEnabled(p.ping_optimization_enabled);
            }
            if (typeof p.use_warp === 'boolean') {
              setUseWarp(
                p.selected_mode === 'static_ip' || p.selected_mode === 'gaming'
                  ? false
                  : p.use_warp
              );
            }
            if (p.custom_dns) setCustomDns(p.custom_dns);
            if (typeof p.auto_mode === 'boolean') setAutoMode(p.auto_mode);
            window.setTimeout(() => {
              hydratingFromServerRef.current = false;
            }, 60);
          }

          if (cachedSelection) {
            if (cachedSelection.kind === 'server') {
              const matched = data.outbounds.find((o) => o.id === cachedSelection.id);
              setActiveServer(
                matched
                  ? outboundToSelection(matched, cachedSelection.latency_ms)
                  : {
                      ...cachedSelection,
                      name: formatStandardizedServerName(
                        cachedSelection.country_code,
                        cachedSelection.country_name,
                        0
                      ),
                    }
              );
            } else {
              setActiveServer(cachedSelection);
            }
          } else {
            const fastest = selectFastestHealthyServer(data.outbounds, {});
            const fallback = fastest?.node || data.outbounds[0];
            if (fallback) {
              setActiveServer(outboundToSelection(fallback, undefined));
            }
          }

          // Instant initialization! Do not block UI on splash or network latency
          setSplashDone(true);

          if (typeof navigator !== 'undefined' && navigator.onLine) {
            pushLog('SYNC', 'Initialized instantly from cached config; refreshing in background...');
            void syncWithServer(restored, { silent: true });
            void loadDonations(restored);
          } else {
            pushLog('INFO', 'Initialized instantly in offline mode from locally cached configuration.');
          }
          return;
        }

        // Fallback to `sentra_cached_profile_v1` if scoped bootstrap cache is absent (e.g. cold boot with Worker unreachable)
        const cachedProfileV1 = loadCachedProfileV1();
        if (cachedProfileV1 && cachedProfileV1.outbounds.length > 0) {
          const normalizedNodes = normalizeOutboundsDisplayNames(cachedProfileV1.outbounds);
          const syntheticBootstrap: BootstrapResponse = {
            success: true,
            server_time: cachedProfileV1.cachedAt,
            bot_username: DEFAULT_TELEGRAM_BOT_USERNAME,
            user: {
              id: 0,
              user_uuid: 'cached-offline',
              username: restored.username || 'Sentra User',
              first_name: restored.username || 'Sentra User',
              telegram_id: null,
              role: 'user',
              status: 'active',
            },
            subscription: {
              tier: restored.tier || 'اشتراک جامع SentraVPN',
              plan_tier: restored.plan_tier || 'pro',
              connect_code: restored.connect_code ?? null,
              token: restored.subscription_token,
              status: 'active',
              upload_bytes: 0,
              download_bytes: 0,
              used_bytes: 0,
              traffic_limit_bytes: 0,
              remaining_bytes: 0,
              web_browsing_used_mb: 0,
              download_used_mb: 0,
              static_ip_used_mb: 0,
              active_devices_count: 1,
              max_concurrent_devices: 3,
              remaining_days: 30,
              expires_at: restored.expires_at || new Date(Date.now() + 30 * 86400_000).toISOString(),
            },
            devices: [],
            modes: [],
            outbounds: normalizedNodes,
          };
          setBootstrap(syntheticBootstrap);
          setLastConfigCachedAt(cachedProfileV1.cachedAt);
          const fastest = selectFastestHealthyServer(normalizedNodes, {});
          const fallbackNode = fastest?.node || normalizedNodes[0];
          if (fallbackNode) {
            setActiveServer(outboundToSelection(fallbackNode, undefined));
          }
          setSplashDone(true);
          if (typeof navigator !== 'undefined' && navigator.onLine) {
            pushLog('SYNC', 'Hydrated immediately from sentra_cached_profile_v1; syncing live server in background...');
            void syncWithServer(restored, { silent: true });
            void loadDonations(restored);
          } else {
            pushLog('INFO', 'Offline mode active — booted from sentra_cached_profile_v1.');
          }
          return;
        }

        // First-ever launch (no cached config yet)
        if (typeof navigator !== 'undefined' && !navigator.onLine) {
          pushLog('WARN', 'Started offline with no prior cached configuration.');
          setSplashDone(true);
          return;
        }

        const minSplashDelay = skipSplash
          ? Promise.resolve()
          : new Promise<void>((resolve) => window.setTimeout(resolve, 900));
        setSplashStatusKey('splashSyncing');
        await Promise.all([syncWithServer(restored), minSplashDelay]);
        if (!cancelled) {
          void loadDonations(restored);
        }
      } else {
        if (typeof navigator === 'undefined' || navigator.onLine) {
          void fetchUnifiedBootstrap(null, null, detectClientPlatform())
            .then((guestRes) => {
              if (cancelled) return;
              if (guestRes.data.latest_app) {
                setGuestLatestApp(guestRes.data.latest_app);
              }
              const healthy = guestRes.data.healthy_count ?? guestRes.data.servers?.online_nodes ?? 0;
              pushLog(
                'SYNC',
                guestRes.notModified
                  ? `Guest bootstrap cache validated (304 Not Modified · ${healthy} healthy nodes).`
                  : `Guest bootstrap synced (${healthy} healthy nodes · rev ${guestRes.data.nodes_rev || 'n/a'}).`
              );
            })
            .catch(() => {
              // Non-blocking pre-login sync
            });
        }
        const minSplashDelay =
          skipSplash || (typeof navigator !== 'undefined' && !navigator.onLine)
            ? Promise.resolve()
            : new Promise<void>((resolve) => window.setTimeout(resolve, 700));
        await minSplashDelay;
      }

      if (!cancelled) {
        setSplashDone(true);
      }
    };

    void init();
    return () => {
      cancelled = true;
    };
  }, [syncWithServer, loadDonations, pushLog]);

  // Optimized background database sync (8-hour automatic interval, max 3 auto requests/day/user;
  // manual refresh button & network-recovery reconnect remain immediate)
  const sessionToken = session?.subscription_token ?? null;
  useEffect(() => {
    if (!sessionToken) return;

    const triggerSilentSync = (force = false) => {
      const current = sessionRef.current;
      if (!current || !navigator.onLine) return;
      if (!force && Date.now() - lastSyncCompletedAtRef.current < BOOTSTRAP_POLL_INTERVAL_MS * 0.78) {
        return;
      }
      void syncWithServer(current, { silent: true });
      if (activeTabRef.current === 'donate') {
        void loadDonations(current);
      }
    };

    let pollTimerId: number | null = null;
    let disposed = false;

    const scheduleNextPoll = () => {
      if (disposed) return;
      const nextDelayMs = computeJitteredIntervalMs(BOOTSTRAP_POLL_INTERVAL_MS, 0.2);
      pollTimerId = window.setTimeout(() => {
        if (disposed) return;
        if (document.visibilityState === 'visible') {
          triggerSilentSync(false);
        }
        scheduleNextPoll();
      }, nextDelayMs);
    };
    scheduleNextPoll();

    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        triggerSilentSync(false);
      }
    };
    const onFocus = () => triggerSilentSync(false);
    const onOnline = () => triggerSilentSync(true);

    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('focus', onFocus);
    window.addEventListener('online', onOnline);

    return () => {
      disposed = true;
      if (pollTimerId !== null) {
        window.clearTimeout(pollTimerId);
      }
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('focus', onFocus);
      window.removeEventListener('online', onOnline);
    };
  }, [sessionToken, syncWithServer, loadDonations]);

  // Debounced cloud sync whenever personal configs or preferences change
  const activeServerIdForSync = activeServer?.id ?? null;
  useEffect(() => {
    if (!sessionToken || !hasHydratedCloudStateRef.current || hydratingFromServerRef.current) {
      return;
    }

    if (syncStatePushTimerRef.current) {
      window.clearTimeout(syncStatePushTimerRef.current);
    }

    syncStatePushTimerRef.current = window.setTimeout(() => {
      syncStatePushTimerRef.current = null;
      const current = sessionRef.current;
      if (!current || hydratingFromServerRef.current) return;

      const payload = buildSyncStatePayload(personalConfigs, {
        selected_mode: selectedMode,
        routing_mode: routingMode,
        split_tunneling: splitTunneling,
        kill_switch: killSwitch,
        auto_reconnect: autoReconnect,
        ping_optimization_enabled: pingOptimizationEnabled,
        use_warp: useWarp,
        custom_dns: customDns,
        selected_outbound_id: activeServerIdForSync,
        auto_mode: autoMode,
        lang,
        theme,
      });

      void pushClientSyncState(current.subscription_token, payload)
        .then((saved) => {
          const savedMs = parseIsoTimestampMs(saved.updated_at);
          if (savedMs > 0) {
            lastRemoteStateUpdatedAtMsRef.current = savedMs;
          }
        })
        .catch(() => {
          // Will retry on next change or next sync cycle
        });
    }, STATE_PUSH_DEBOUNCE_MS);

    return () => {
      if (syncStatePushTimerRef.current) {
        window.clearTimeout(syncStatePushTimerRef.current);
        syncStatePushTimerRef.current = null;
      }
    };
  }, [
    sessionToken,
    personalConfigs,
    selectedMode,
    routingMode,
    splitTunneling,
    killSwitch,
    autoReconnect,
    pingOptimizationEnabled,
    useWarp,
    customDns,
    activeServerIdForSync,
    autoMode,
    lang,
    theme,
  ]);

  // Persist & synchronize Auto-Reconnect preference with native Rust/Android engines
  useEffect(() => {
    persistAutoReconnect(autoReconnect);
    void setAutoReconnectNative(autoReconnect).catch(() => {
      // ignore outside Tauri runtime
    });
  }, [autoReconnect]);

  // Check Android battery optimization on startup and whenever user returns from system Settings
  const refreshBatteryOptimizationStatus = useCallback(async () => {
    const status = await getBatteryOptimizationStatusNative();
    setBatteryOptStatus(status);
    if (status.isAndroid && !status.isOptimized) {
      setBatteryWarningDismissed(false);
      persistBatteryWarningDismissed(false);
    }
  }, []);

  useEffect(() => {
    void refreshBatteryOptimizationStatus();
    const handleResumeCheck = () => {
      if (document.visibilityState === 'visible') {
        void refreshBatteryOptimizationStatus();
      }
    };
    const handleFocusCheck = () => {
      void refreshBatteryOptimizationStatus();
    };
    document.addEventListener('visibilitychange', handleResumeCheck);
    window.addEventListener('focus', handleFocusCheck);
    return () => {
      document.removeEventListener('visibilitychange', handleResumeCheck);
      window.removeEventListener('focus', handleFocusCheck);
    };
  }, [refreshBatteryOptimizationStatus]);

  const handleOpenBatteryOptimizationSettings = useCallback(() => {
    void openBatteryOptimizationSettingsNative()
      .then((opened) => {
        if (opened) {
          pushLog('INFO', '[Battery] Opened Android battery optimization settings.');
        } else {
          showToast('error', t(langRef.current, 'batteryOptOpenFailed'));
        }
      })
      .catch(() => {
        showToast('error', t(langRef.current, 'batteryOptOpenFailed'));
      });
  }, [pushLog, showToast]);

  const handleDismissBatteryWarning = useCallback(() => {
    setBatteryWarningDismissed(true);
    persistBatteryWarningDismissed(true);
  }, []);

  // Monitor network switches (online / NetworkInformation change) and sleep/wake jumps
  useEffect(() => {
    type NavigatorWithConnection = Navigator & {
      connection?: NetworkConnectionSnapshot & {
        addEventListener?: (type: string, listener: () => void) => void;
        removeEventListener?: (type: string, listener: () => void) => void;
      };
    };

    const nav = navigator as NavigatorWithConnection;
    const conn = nav.connection;
    let lastFingerprint = buildNetworkFingerprint(conn, navigator.onLine);
    let lastTickMs = Date.now();

    const scheduleReconnect = (reason: ReconnectReason) => {
      const canReconnect = shouldTriggerAutoReconnect({
        autoReconnectEnabled: autoReconnectRef.current,
        userWantsConnected: userWantsConnectedRef.current,
        isOnline: navigator.onLine,
        isAuthenticated: Boolean(sessionRef.current),
        isReconnecting: isReconnectingRef.current,
        attemptsUsed: reconnectAttemptsRef.current,
      });
      if (!canReconnect) return;

      if (reconnectDebounceRef.current) {
        window.clearTimeout(reconnectDebounceRef.current);
      }

      reconnectDebounceRef.current = window.setTimeout(() => {
        reconnectDebounceRef.current = null;
        const stillCanReconnect = shouldTriggerAutoReconnect({
          autoReconnectEnabled: autoReconnectRef.current,
          userWantsConnected: userWantsConnectedRef.current,
          isOnline: navigator.onLine,
          isAuthenticated: Boolean(sessionRef.current),
          isReconnecting: isReconnectingRef.current,
          attemptsUsed: reconnectAttemptsRef.current,
        });
        if (!stillCanReconnect) return;

        isReconnectingRef.current = true;
        reconnectAttemptsRef.current += 1;
        setConnectionStatus('connecting');
        setConnectionError(null);
        setSessionTimer((prev) => pauseSessionTimer(prev, Date.now()));
        const noticeKey =
          reason === 'device_wake' ? 'reconnectingWake' : 'reconnectingNetwork';
        pushLog('INFO', `[AutoReconnect] ${t(langRef.current, noticeKey)}`);

        if (!isTauriRuntime()) {
          isReconnectingRef.current = false;
          return;
        }

        void reconnectVpnNative(reason)
          .then(() => {
            if (!userWantsConnectedRef.current) return;
            reconnectAttemptsRef.current = 0;
            const now = Date.now();
            setSessionNowMs(now);
            setSessionTimer((prev) => startOrResumeSessionTimer(prev, now));
            setConnectionStatus('connected');
            setConnectionError(null);
            showToast('success', t(langRef.current, 'reconnectedToast'));
          })
          .catch((err) => {
            if (!userWantsConnectedRef.current) return;
            const msg =
              err instanceof Error ? err.message : t(langRef.current, 'reconnectFailedToast');
            const currentNode = activeServerRef.current;
            const errCode = classifyNodeConnectionError(err);
            if (currentNode?.kind === 'server' && errCode) {
              void reportNodeFailure(currentNode.id, errCode, {
                latencyMs: currentNode.latency_ms ?? undefined,
              });
            }
            setConnectionStatus('error');
            setConnectionError(msg);
            pushLog('WARN', `[AutoReconnect] ${msg}`);
            showToast('error', t(langRef.current, 'reconnectFailedToast'));
          })
          .finally(() => {
            isReconnectingRef.current = false;
          });
      }, RECONNECT_DEBOUNCE_MS);
    };

    const handleOnline = () => {
      lastFingerprint = buildNetworkFingerprint(conn, true);
      scheduleReconnect('network_switch');
    };

    const handleConnectionChange = () => {
      const nextFp = buildNetworkFingerprint(conn, navigator.onLine);
      if (nextFp !== lastFingerprint) {
        lastFingerprint = nextFp;
        if (navigator.onLine) {
          scheduleReconnect('network_switch');
        }
      }
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState !== 'visible') return;
      const now = Date.now();
      const jumped = detectSleepWakeJump(lastTickMs, now);
      lastTickMs = now;
      if (jumped) {
        scheduleReconnect('device_wake');
      }
    };

    const wakeInterval = window.setInterval(() => {
      const now = Date.now();
      const jumped = detectSleepWakeJump(lastTickMs, now);
      lastTickMs = now;
      if (jumped) {
        scheduleReconnect('device_wake');
      }
    }, 5_000);

    window.addEventListener('online', handleOnline);
    document.addEventListener('visibilitychange', handleVisibilityChange);
    conn?.addEventListener?.('change', handleConnectionChange);

    return () => {
      window.removeEventListener('online', handleOnline);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      conn?.removeEventListener?.('change', handleConnectionChange);
      window.clearInterval(wakeInterval);
      if (reconnectDebounceRef.current) {
        window.clearTimeout(reconnectDebounceRef.current);
        reconnectDebounceRef.current = null;
      }
    };
  }, [pushLog, showToast]);

  // Subscribe to native Tauri telemetry, logs, and System Tray / Android Notification status
  useEffect(() => {
    let cleanup: (() => void) | null = null;
    void subscribeNativeTelemetry(
      (snap) => {
        const now = Date.now();
        const isHidden = typeof document !== 'undefined' && document.hidden;
        if (isHidden) {
          setTelemetry((prev) => ({
            ...prev,
            total_download_bytes: Math.max(prev.total_download_bytes, snap.total_download_bytes),
            total_upload_bytes: Math.max(prev.total_upload_bytes, snap.total_upload_bytes),
            uptime_seconds: snap.uptime_seconds || prev.uptime_seconds,
          }));
          if (snap.uptime_seconds > 0) {
            setSessionTimer((prev) => reconcileWithNativeUptime(prev, snap.uptime_seconds, now));
          }
          return;
        }
        if (now - lastTrafficUpdateAtRef.current < TRAFFIC_THROTTLE_MS) {
          return;
        }
        lastTrafficUpdateAtRef.current = now;
        setTelemetry(snap);
        if (snap.uptime_seconds > 0) {
          setSessionNowMs(now);
          setSessionTimer((prev) => reconcileWithNativeUptime(prev, snap.uptime_seconds, now));
        }
        setTrafficNowMs(now);
        setTrafficHistory((prev) =>
          appendTrafficSample(prev, snap.download_speed_bps, snap.upload_speed_bps, now)
        );
      },
      (line) => pushLog('INFO', line),
      (status, errorMsg) => {
        const now = Date.now();
        setConnectionStatus(status);
        if (status === 'connected') {
          reconnectAttemptsRef.current = 0;
          setSessionNowMs(now);
          setSessionTimer((prev) => startOrResumeSessionTimer(prev, now));
        }
        if (status === 'disconnected') {
          setTelemetry(EMPTY_TELEMETRY);
          if (userWantsConnectedRef.current && autoReconnectRef.current) {
            setSessionTimer((prev) => pauseSessionTimer(prev, now));
          } else {
            setSessionTimer((prev) => stopSessionTimer(prev, now));
          }
        }
        if (errorMsg) {
          setConnectionError(errorMsg);
          if (status === 'error') {
            const currentNode = activeServerRef.current;
            const errCode = classifyNodeConnectionError(errorMsg);
            if (currentNode?.kind === 'server' && errCode) {
              void reportNodeFailure(currentNode.id, errCode, {
                latencyMs: currentNode.latency_ms ?? undefined,
              });
            }
          }
        } else if (status === 'connected' || status === 'disconnected') {
          setConnectionError(null);
        }
      },
      (syncPayload) => {
        if (syncPayload && typeof syncPayload.used_bytes === 'number') {
          setBootstrap((prev) => {
            if (!prev?.subscription) return prev;
            const resolved = resolveSubscriptionQuotaMetrics({
              used_bytes: syncPayload.used_bytes,
              quota_bytes: syncPayload.quota_bytes,
              remaining_bytes: syncPayload.remaining_bytes,
              quota_exceeded: syncPayload.quota_exceeded,
              fallback_used_bytes: prev.subscription.used_bytes,
              fallback_quota_bytes:
                prev.subscription.quota_bytes ?? prev.subscription.traffic_limit_bytes,
              fallback_remaining_bytes: prev.subscription.remaining_bytes,
              fallback_quota_exceeded: prev.subscription.quota_exceeded,
            });
            return {
              ...prev,
              subscription: {
                ...prev.subscription,
                ...resolved,
              },
            };
          });
        }
        if (syncPayload?.quota_exceeded) {
          userWantsConnectedRef.current = false;
          setConnectionStatus('disconnected');
          const quotaMsg =
            syncPayload.message ||
            (langRef.current === 'fa'
              ? 'حجم اشتراک شما به پایان رسیده است. برای ادامه استفاده از بخش ربات یا پنل اقدام به تمدید کنید.'
              : 'Your subscription traffic quota has been exhausted. Please renew to continue.');
          setConnectionError(quotaMsg);
          showToast('error', quotaMsg);
          pushLog('WARN', `[Quota] ${quotaMsg}`);
        }
        if (sessionRef.current) {
          void syncWithServer(sessionRef.current, { silent: true });
        }
      }
    ).then((unsub) => {
      cleanup = unsub;
    });
    return () => {
      if (cleanup) cleanup();
    };
  }, [pushLog, showToast, syncWithServer]);

  // Persist Session Time state to localStorage on every transition
  useEffect(() => {
    savePersistedSessionTimer(sessionTimer);
  }, [sessionTimer]);

  // Tick Session Time counter in real time every second while an active segment is running
  const isSessionTimerRunning =
    sessionTimer.isActive && sessionTimer.activeSegmentStartedAtMs !== null;
  useEffect(() => {
    if (!isSessionTimerRunning) return;
    setSessionNowMs(Date.now());
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      setSessionNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [isSessionTimerRunning]);

  // Smoothly advance and prune the 60-second rolling traffic window every second (paused when hidden)
  const hasTrafficHistory = trafficHistory.length > 0;
  useEffect(() => {
    if (connectionStatus !== 'connected' && !hasTrafficHistory) return;
    const timer = window.setInterval(() => {
      if (document.hidden) return;
      const now = Date.now();
      setTrafficNowMs(now);
      setTrafficHistory((prev) => pruneTrafficHistory(prev, now));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [connectionStatus, hasTrafficHistory]);

  // Reset traffic chart history when switching to a different server so histories never mix
  const activeServerId = activeServer?.id ?? null;
  const prevServerIdRef = useRef<string | null>(activeServerId);
  useEffect(() => {
    if (prevServerIdRef.current && prevServerIdRef.current !== activeServerId) {
      setTrafficHistory([]);
    }
    prevServerIdRef.current = activeServerId;
  }, [activeServerId]);

  const handleAuthenticated = async (newSession: PersistedSession) => {
    setAuthNotice(null);
    setSubscriptionRequired(false);
    hasHydratedCloudStateRef.current = false;
    lastRemoteStateUpdatedAtMsRef.current = 0;
    if (syncStatePushTimerRef.current) {
      window.clearTimeout(syncStatePushTimerRef.current);
      syncStatePushTimerRef.current = null;
    }
    setSession(newSession);
    pushLog('INFO', `Signed in as ${newSession.username || 'user'}. Session persisted.`);
    await syncWithServer(newSession);
    void loadDonations(newSession);
  };

  const handleLogout = async () => {
    userWantsConnectedRef.current = false;
    reconnectAttemptsRef.current = 0;
    hasHydratedCloudStateRef.current = false;
    lastRemoteStateUpdatedAtMsRef.current = 0;
    if (syncStatePushTimerRef.current) {
      window.clearTimeout(syncStatePushTimerRef.current);
      syncStatePushTimerRef.current = null;
    }
    if (reconnectDebounceRef.current) {
      window.clearTimeout(reconnectDebounceRef.current);
      reconnectDebounceRef.current = null;
    }
    if (connectionStatus === 'connected' || connectionStatus === 'connecting') {
      try {
        await disconnectVpnNative();
      } catch {
        // ignore disconnect errors during logout
      }
    }
    await disconnectGamingDns().catch(() => {});
    setActiveGamingDns(null);
    await logoutSession();
    setSubscriptionRequired(false);
    setSession(null);
    setBootstrap(null);
    setDonations([]);
    setActiveServer(null);
    setAutoMode(true);
    setConnectionStatus('disconnected');
    setTelemetry(EMPTY_TELEMETRY);
    setSessionTimer(EMPTY_SESSION_TIMER);
    clearPersistedSessionTimer();
    setTrafficHistory([]);
    setLastPingOptimizedAt(null);
    setPingOptimizing(false);
    lastOptimizedOrderIdsRef.current = [];
    setActiveTab('home');
    pushLog('INFO', 'Signed out and cleared local session.');
  };

  const handleSelectMode = async (mode: ConnectionModeId) => {
    const modeMeta = bootstrap?.modes?.find((m) => m.id === mode);
    if (modeMeta?.status === 'coming_soon' || (!modeMeta && mode === 'gaming')) {
      showToast('info', t(lang, 'gamingComingSoonToast'));
      return;
    }

    setSelectedMode(mode);
    if (mode === 'static_ip') {
      setRoutingMode('tunnel');
      setKillSwitch(true);
      setUseWarp(false);
    } else if (mode === 'gaming') {
      setRoutingMode('tunnel');
      setUseWarp(false);
    }
    try {
      await setConnectionModeNative(mode);
      pushLog('INFO', `Connection mode switched to ${mode}.`);
    } catch (err) {
      showToast('error', err instanceof Error ? err.message : t(lang, 'modeChangeFailed'));
    }
  };

  const handlePingNode = useCallback(
    async (id: string, host: string, port: number): Promise<number | null> => {
      if (!isTauriRuntime()) {
        const matchedServer = outboundsRef.current.find((o) => o.id === id);
        if (matchedServer) {
          const verifiedMs =
            typeof matchedServer.latency_ms === 'number' &&
            Number.isFinite(matchedServer.latency_ms) &&
            matchedServer.latency_ms > 0
              ? Math.round(matchedServer.latency_ms)
              : null;
          if (verifiedMs !== null) {
            setLivePings((prev) => ({ ...prev, [id]: verifiedMs }));
            setActiveServer((curr) =>
              curr && curr.id === id ? { ...curr, latency_ms: verifiedMs } : curr
            );
          }
          pushLog(
            'INFO',
            verifiedMs !== null
              ? `Core-verified latency = ${verifiedMs} ms`
              : 'Core-verified latency unavailable for this node in web preview.'
          );
          return verifiedMs;
        }
        const matchedPersonal = personalConfigsRef.current.find((c) => c.id === id);
        return matchedPersonal?.latency_ms ?? null;
      }

      setPingingIds((prev) => ({ ...prev, [id]: true }));
      try {
        const ms = await pingServerNode(host, port);
        setLivePings((prev) => ({ ...prev, [id]: ms }));
        setActiveServer((curr) => (curr && curr.id === id ? { ...curr, latency_ms: ms } : curr));
        pushLog('INFO', `Ping result = ${ms ? `${ms} ms` : 'Timeout'}`);
        return ms;
      } finally {
        setPingingIds((prev) => ({ ...prev, [id]: false }));
      }
    },
    [pushLog]
  );

  const handlePingAllOutbounds = useCallback(async () => {
    const serverList = bootstrap?.outbounds || [];
    const personalList = personalConfigs.filter((c) => !c.is_subscription);
    if (serverList.length === 0 && personalList.length === 0) return;

    if (!isTauriRuntime()) {
      const nextPings: Record<string, number | null> = { ...livePingsRef.current };
      let verifiedCount = 0;
      for (const node of serverList) {
        if (
          typeof node.latency_ms === 'number' &&
          Number.isFinite(node.latency_ms) &&
          node.latency_ms > 0
        ) {
          nextPings[node.id] = Math.round(node.latency_ms);
          verifiedCount += 1;
        }
      }
      livePingsRef.current = nextPings;
      setLivePings(nextPings);
      const currActive = activeServerRef.current;
      if (currActive && typeof nextPings[currActive.id] === 'number') {
        const verifiedMs = nextPings[currActive.id] as number;
        setActiveServer((curr) =>
          curr && curr.id === currActive.id ? { ...curr, latency_ms: verifiedMs } : curr
        );
      }
      if (serverList.length > 0 && pingOptimizationEnabledRef.current) {
        const now = Date.now();
        lastPingOptimizedAtRef.current = now;
        setLastPingOptimizedAt(now);
      }
      pushLog(
        'INFO',
        `Web mode: refreshed Core-verified latency for ${verifiedCount}/${serverList.length} servers.`
      );
      showToast('info', t(langRef.current, 'webPingToast'));
      return;
    }

    setTestingAll(true);
    pushLog(
      'INFO',
      `Testing latency concurrently for ${serverList.length + personalList.length} endpoints...`
    );
    try {
      await Promise.all([
        ...serverList.map((node) =>
          handlePingNode(node.id, node.server_address, node.server_port)
        ),
        ...personalList.map((cfg) =>
          handlePingNode(cfg.id, cfg.server_address, cfg.server_port)
        ),
      ]);
    } finally {
      setTestingAll(false);
      if (serverList.length > 0 && pingOptimizationEnabledRef.current) {
        const now = Date.now();
        lastPingOptimizedAtRef.current = now;
        setLastPingOptimizedAt(now);
      }
    }
  }, [bootstrap, personalConfigs, handlePingNode, pushLog, showToast]);

  // Persist Ping Optimization toggle across sessions
  useEffect(() => {
    persistPingOptimizationEnabled(pingOptimizationEnabled);
  }, [pingOptimizationEnabled]);

  const runPingOptimizationPass = useCallback(async () => {
    const nodes = outboundsRef.current;
    if (nodes.length === 0 || pingOptimizingRef.current) return;
    // Never generate background probe traffic while actively connected in Gaming mode (prevents ping spikes/jitter)
    if (
      connectionStatusRef.current === 'connected' &&
      selectedModeRef.current === 'gaming'
    ) {
      return;
    }

    pingOptimizingRef.current = true;
    setPingOptimizing(true);
    try {
      const mergedPings: Record<string, number | null> = { ...livePingsRef.current };

      if (isTauriRuntime()) {
        const probeTargets = nodes
          .filter((node) => node.is_online !== false)
          .map((node) => ({
            id: node.id,
            host: node.server_address,
            port: node.server_port,
          }));
        const raced = await raceServerLatenciesNative(probeTargets, 1800);

        // Abort committing if user signed out mid-sweep
        if (!sessionRef.current) return;

        for (const item of raced) {
          mergedPings[item.id] = item.latencyMs;
        }

        livePingsRef.current = mergedPings;
        setLivePings(mergedPings);

        const currentActive = activeServerRef.current;
        if (currentActive && currentActive.id in mergedPings) {
          const latestMs = mergedPings[currentActive.id];
          setActiveServer((curr) =>
            curr && curr.id === currentActive.id ? { ...curr, latency_ms: latestMs } : curr
          );
        }
      } else {
        if (!sessionRef.current) return;
        for (const node of nodes) {
          if (
            typeof node.latency_ms === 'number' &&
            Number.isFinite(node.latency_ms) &&
            node.latency_ms > 0
          ) {
            mergedPings[node.id] = Math.round(node.latency_ms);
          }
        }
      }

      const now = Date.now();
      lastPingOptimizedAtRef.current = now;
      setLastPingOptimizedAt(now);

      if (pingOptimizationEnabledRef.current) {
        const currentOutbounds = outboundsRef.current;
        const previousOrder =
          lastOptimizedOrderIdsRef.current.length > 0
            ? lastOptimizedOrderIdsRef.current.map((id) => ({ id }))
            : currentOutbounds;
        const sorted = sortOutboundsByLatency(currentOutbounds, mergedPings);
        const nextIds = sorted.map((n) => n.id);
        const changed = didOutboundOrderChange(previousOrder, sorted);
        lastOptimizedOrderIdsRef.current = nextIds;

        // If Auto Select is active and tunnel is idle, keep its target synced to the fastest healthy node
        if (autoModeRef.current && connectionStatusRef.current === 'disconnected') {
          const fastest = selectFastestHealthyServer(currentOutbounds, mergedPings);
          if (fastest) {
            const nextSelection = outboundToSelection(fastest.node, fastest.latencyMs);
            setActiveServer(nextSelection);
            void setActiveOutboundNative(fastest.node.id, null);
          }
        }

        if (changed) {
          const topNode = sorted[0];
          const topLatency = topNode ? resolveOutboundLatency(topNode, mergedPings).latencyMs : null;
          pushLog(
            'INFO',
            topNode && topLatency !== null
              ? `Ping Optimization re-sorted ${sorted.length} outbounds (fastest: ${topNode.name} · ${topLatency} ms).`
              : `Ping Optimization re-sorted ${sorted.length} outbounds.`
          );
        }
      }
    } finally {
      pingOptimizingRef.current = false;
      setPingOptimizing(false);
    }
  }, [pushLog]);

  const outboundsCount = bootstrap?.outbounds.length ?? 0;

  // Periodic automated Ping Optimization loop (probes + re-sorts every 30s while visible)
  useEffect(() => {
    if (!session || !pingOptimizationEnabled || outboundsCount === 0) return;

    const evaluateAndRun = () => {
      const isVisible =
        typeof document === 'undefined' ? true : document.visibilityState !== 'hidden';
      if (
        shouldRunPeriodicPingOptimization({
          enabled: pingOptimizationEnabledRef.current,
          outboundsCount: outboundsRef.current.length,
          isTestingAll: testingAllRef.current,
          isAutoResolving: autoResolvingRef.current,
          isOptimizing: pingOptimizingRef.current,
          isDocumentVisible: isVisible,
          lastRunAtMs: lastPingOptimizedAtRef.current,
          nowMs: Date.now(),
          intervalMs: PING_OPT_INTERVAL_MS,
        })
      ) {
        void runPingOptimizationPass();
      }
    };

    // Run immediately on opening Profiles or initial enablement when stale/never run
    if (activeTab === 'profiles' || lastPingOptimizedAtRef.current === null) {
      evaluateAndRun();
    }

    const scheduler = window.setInterval(evaluateAndRun, 5000);
    const onVisibility = () => {
      if (document.visibilityState === 'visible') {
        evaluateAndRun();
      }
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      window.clearInterval(scheduler);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [session, pingOptimizationEnabled, outboundsCount, activeTab, runPingOptimizationPass]);

  const handleTogglePingOptimization = useCallback(
    (enabled: boolean) => {
      setPingOptimizationEnabled(enabled);
      pingOptimizationEnabledRef.current = enabled;
      pushLog('INFO', `Automated Ping Optimization ${enabled ? 'enabled' : 'paused'}.`);
    },
    [pushLog]
  );

  const handleSelectAutoFastest = useCallback(async (): Promise<ActiveServerSelection | null> => {
    const list = (bootstrap?.outbounds || []).filter((o) => o.is_online !== false);
    setAutoMode(true);
    if (list.length === 0) {
      showToast('error', t(langRef.current, 'noServersTitle'));
      return null;
    }

    if (!isTauriRuntime()) {
      const fastest = selectFastestHealthyServer(list, livePingsRef.current);
      if (!fastest) {
        showToast('error', t(langRef.current, 'noHealthyServerFound'));
        return null;
      }
      const selection = outboundToSelection(fastest.node, fastest.latencyMs);
      setActiveServer(selection);
      pushLog(
        'INFO',
        `Auto Select picked Core-verified fastest server ${fastest.node.name} (${fastest.latencyMs} ms).`
      );
      showToast(
        'success',
        t(langRef.current, 'autoSelectedToast', {
          name: fastest.node.name,
          ms: fastest.latencyMs,
        })
      );
      return selection;
    }

    setAutoResolving(true);
    pushLog('INFO', `Auto Select testing ${list.length} active servers...`);
    try {
      const entries = await Promise.all(
        list.map(async (node) => {
          const ms = await handlePingNode(node.id, node.server_address, node.server_port);
          return [node.id, ms] as const;
        })
      );
      const measuredMap: Record<string, number | null> = {};
      for (const [id, ms] of entries) {
        measuredMap[id] = ms;
      }

      const fastest = selectFastestHealthyServer(list, measuredMap);
      if (!fastest) {
        showToast('error', t(langRef.current, 'noHealthyServerFound'));
        pushLog('WARN', 'Auto Select found no reachable server.');
        return null;
      }

      const selection = outboundToSelection(fastest.node, fastest.latencyMs);
      setActiveServer(selection);
      await setActiveOutboundNative(fastest.node.id, null);
      pushLog(
        'INFO',
        `Auto Select picked ${fastest.node.name} (${fastest.latencyMs} ms).`
      );
      showToast(
        'success',
        t(langRef.current, 'autoSelectedToast', {
          name: fastest.node.name,
          ms: fastest.latencyMs,
        })
      );
      return selection;
    } finally {
      setAutoResolving(false);
    }
  }, [bootstrap, handlePingNode, pushLog, showToast]);

  const handleToggleConnect = async () => {
    setConnectionError(null);
    if (connectionStatus === 'connected' || connectionStatus === 'connecting') {
      userWantsConnectedRef.current = false;
      reconnectAttemptsRef.current = 0;
      if (reconnectDebounceRef.current) {
        window.clearTimeout(reconnectDebounceRef.current);
        reconnectDebounceRef.current = null;
      }
      try {
        await disconnectVpnNative();
      } finally {
        const now = Date.now();
        setConnectionStatus('disconnected');
        setTelemetry(EMPTY_TELEMETRY);
        setSessionNowMs(now);
        setSessionTimer((prev) => stopSessionTimer(prev, now));
        pushLog('INFO', 'VPN disconnected cleanly.');
      }
      return;
    }

    let targetServer = activeServer;
    if (autoMode && (bootstrap?.outbounds.length || 0) > 0) {
      const hasMeasuredPing = Boolean(targetServer && targetServer.id in livePings);
      if (!targetServer || !hasMeasuredPing) {
        const picked = await handleSelectAutoFastest();
        if (picked) {
          targetServer = picked;
        }
      }
    }

    if (!isTauriRuntime()) {
      pushLog('INFO', 'Web mode connection preview opened.');
      setWebConnectModalOpen(true);
      return;
    }

    if (!targetServer) {
      setConnectionError(t(lang, 'selectServerFirst'));
      return;
    }

    userWantsConnectedRef.current = true;
    reconnectAttemptsRef.current = 0;
    setConnectionStatus('connecting');
    pushLog('INFO', `Connecting to ${targetServer.name}...`);
    try {
      const hydratedConnectCode =
        bootstrap?.subscription?.connect_code ?? session?.connect_code ?? null;
      await connectVpnNative(hydratedConnectCode);
      setActiveGamingDns(null);
      const now = Date.now();
      setSessionNowMs(now);
      setSessionTimer((prev) => startOrResumeSessionTimer(prev, now));
      setConnectionStatus('connected');
      pushLog('INFO', `Connected securely to ${targetServer.name}.`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : t(lang, 'connectFailed');
      const errCode = classifyNodeConnectionError(err);
      if (targetServer.kind === 'server' && errCode) {
        void reportNodeFailure(targetServer.id, errCode, {
          latencyMs: targetServer.latency_ms ?? undefined,
        });
      }
      userWantsConnectedRef.current = false;
      setConnectionStatus('error');
      setConnectionError(msg);
      pushLog('ERROR', msg);
    }
  };

  const handleSelectServerOutbound = (node: LiveOutboundNode) => {
    setAutoMode(false);
    const selection = outboundToSelection(
      node,
      node.id in livePings ? livePings[node.id] : undefined
    );
    setActiveServer(selection);
    void setActiveOutboundNative(node.id, null);
    pushLog('INFO', `Active server set to ${node.name}.`);
    showToast('success', t(lang, 'serverSelectedToast', { name: node.name }));
  };

  const handleSelectPersonalConfig = (cfg: PersonalConfigItem) => {
    setAutoMode(false);
    const selection: ActiveServerSelection = {
      kind: 'personal',
      id: cfg.id,
      name: cfg.name,
      protocol: cfg.protocol,
      country_code: cfg.country_code,
      country_name:
        cfg.country_code === 'XX' ? t(lang, 'personalCountry') : cfg.country_code,
      flag: cfg.flag,
      server_address: cfg.server_address,
      server_port: cfg.server_port,
      latency_ms: cfg.id in livePings ? livePings[cfg.id] : cfg.latency_ms,
      uri: cfg.uri,
    };
    setActiveServer(selection);
    void setActiveOutboundNative(null, cfg.uri);
    pushLog('INFO', `Active profile set to ${cfg.name}.`);
    showToast('success', t(lang, 'serverSelectedToast', { name: cfg.name }));
  };

  const handleAddPersonalConfig = (
    item: PersonalConfigItem,
    options?: { publishToEcosystem?: boolean }
  ) => {
    setPersonalConfigs((prev) => {
      const next = [item, ...prev];
      void savePersonalConfigs(next);
      return next;
    });
    handleSelectPersonalConfig(item);
    setActiveTab('profiles');
    showToast('success', t(lang, 'configAddedToast', { name: item.name }));

    if (options?.publishToEcosystem !== false && session && !item.is_subscription) {
      void addEcosystemOutboundToServer(session.subscription_token, {
        uri: item.uri,
        name: item.name,
      })
        .then((res) => {
          pushLog('SYNC', `Outbound "${item.name}" activated across the Sentra ecosystem.`);
          if (res.message) {
            showToast('success', res.message);
          }
          void syncWithServer(session, { silent: true });
          void loadDonations(session);
        })
        .catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          pushLog('WARN', `Ecosystem activation skipped for "${item.name}": ${msg}`);
        });
    }
  };

  const handleDeletePersonalConfig = (id: string) => {
    setPersonalConfigs((prev) => {
      const next = prev.filter((c) => c.id !== id);
      void savePersonalConfigs(next);
      return next;
    });
    if (activeServer?.kind === 'personal' && activeServer.id === id) {
      setActiveServer(null);
    }
    showToast('success', t(lang, 'configDeletedToast'));
  };

  const handleDonateSubmit = async (payload: {
    uri: string;
    name?: string;
    note?: string;
  }): Promise<{ message?: string }> => {
    if (!session) throw new Error(t(lang, 'signInRequired'));
    const res = await donateOutboundToServer(session.subscription_token, payload);
    pushLog('SYNC', `Donated outbound "${payload.name || 'custom'}" activated in ecosystem.`);
    showToast('success', res.message || t(lang, 'donationSubmittedDefault'));
    void loadDonations(session);
    void syncWithServer(session, { silent: true });
    return res;
  };

  const handleRemoveDevice = async (deviceId: string) => {
    if (!session) return;
    const resolvedCurrentId =
      currentDeviceId || (await resolveClientDeviceMetadata().catch(() => null))?.device_id || null;
    const isRemovingCurrent = Boolean(resolvedCurrentId && deviceId === resolvedCurrentId);
    const prevBootstrap = bootstrap;

    if (!isRemovingCurrent && prevBootstrap) {
      const filteredDevices = prevBootstrap.devices.filter((d) => d.device_id !== deviceId);
      const optimisticNext: BootstrapResponse = {
        ...prevBootstrap,
        devices: filteredDevices,
        subscription: {
          ...prevBootstrap.subscription,
          active_devices_count: filteredDevices.length,
        },
      };
      setBootstrap(optimisticNext);
      saveCachedBootstrapSnapshot(session.subscription_token, optimisticNext);
    }

    try {
      const activeCode =
        prevBootstrap?.subscription?.connect_code ?? session.connect_code ?? null;
      const res = await removeUserDevice(session.subscription_token, deviceId, {
        subscriptionCode: activeCode,
        authToken: session.auth_token || session.subscription_token,
      });

      if (isRemovingCurrent) {
        pushLog('INFO', `Removed current device ${deviceId}. Signing out cleanly.`);
        await handleLogout();
        showToast('info', t(lang, 'currentDeviceRemovedToast'));
        return;
      }

      if (prevBootstrap) {
        const nextDevices = Array.isArray(res.devices)
          ? res.devices
          : prevBootstrap.devices.filter((d) => d.device_id !== deviceId);
        const nextCount =
          typeof res.active_count === 'number' ? res.active_count : nextDevices.length;
        const confirmedNext: BootstrapResponse = {
          ...prevBootstrap,
          devices: nextDevices,
          subscription: {
            ...prevBootstrap.subscription,
            active_devices_count: nextCount,
            ...(typeof res.max_concurrent_devices === 'number'
              ? { max_concurrent_devices: res.max_concurrent_devices }
              : {}),
          },
        };
        setBootstrap(confirmedNext);
        saveCachedBootstrapSnapshot(session.subscription_token, confirmedNext);
      }

      pushLog('INFO', `Removed device ${deviceId}.`);
      showToast('success', t(lang, 'deviceRemovedToast'));
      if (!Array.isArray(res.devices)) {
        await syncWithServer(session);
      }
    } catch (err) {
      if (!isRemovingCurrent && prevBootstrap) {
        setBootstrap(prevBootstrap);
        saveCachedBootstrapSnapshot(session.subscription_token, prevBootstrap);
      }
      const displayMsg = localizeAuthError(err, lang, 'deviceRemoveFailed');
      pushLog('ERROR', `Remove device failed (${deviceId}): ${displayMsg}`);
      showToast('error', displayMsg);
    }
  };

  const handleRequestTelegramLink = async (): Promise<string> => {
    if (!session) throw new Error(t(lang, 'signInRequired'));
    const code = await requestTelegramLinkCode(session.subscription_token);
    pushLog('INFO', 'Telegram link code issued.');
    return code;
  };

  const handleRedeemLicense = async (licenseKey: string): Promise<{ message?: string }> => {
    if (!session) throw new Error(t(lang, 'signInRequired'));
    const res = await redeemLicenseKey(session.subscription_token, licenseKey);
    pushLog('SYNC', `License redeemed (${res.plan_label || res.plan_tier || 'upgraded'}).`);
    showToast('success', res.message || t(lang, 'licenseSuccessDefault'));
    await syncWithServer(session);
    return res;
  };

  const openOfflineBridgeModal = useCallback((initialTab: OfflineBridgeTab = 'offline') => {
    setOfflineBridgeTab(initialTab);
    setOfflineBridgeOpen(true);
  }, []);

  const handleToggleRelayMode = useCallback((enabled: boolean) => {
    setRelayMode(enabled);
    try {
      localStorage.setItem('sentra_relay_mode_v1', enabled ? '1' : '0');
    } catch {
      // ignore storage errors
    }
    void setRelayModeNative(enabled).catch(() => {});
  }, []);

  const handleExternalBridgeConnected = useCallback(
    (label: string) => {
      const now = Date.now();
      setConnectionError(null);
      setConnectionStatus('connected');
      setSessionNowMs(now);
      setSessionTimer((prev) => startOrResumeSessionTimer(prev, now));
      setActiveServer({
        kind: 'server',
        id: 'bridge',
        name: label,
        protocol: 'bridge',
        country_code: 'IR',
        country_name: label,
        flag: '🛡️',
        server_address: '127.0.0.1',
        server_port: 0,
        latency_ms: null,
      });
      pushLog('INFO', `Connected via resilient bridge: ${label}`);
      showToast('success', label);
    },
    [pushLog, showToast]
  );

  if (!splashDone) {
    return <SplashScreen statusText={t(lang, splashStatusKey)} />;
  }

  if (!session) {
    return (
      <>
        <AuthView
          lang={lang}
          onChangeLanguage={setLang}
          theme={theme}
          onToggleTheme={toggleTheme}
          onAuthenticated={handleAuthenticated}
          initialNotice={authNotice}
          botUsername={bootstrap?.bot_username || DEFAULT_TELEGRAM_BOT_USERNAME}
          onOpenOfflineBridge={openOfflineBridgeModal}
        />
        <OfflineBridgeModal
          lang={lang}
          open={offlineBridgeOpen}
          initialTab={offlineBridgeTab}
          relayMode={relayMode}
          onChangeRelayMode={handleToggleRelayMode}
          onClose={() => setOfflineBridgeOpen(false)}
          onConnected={handleExternalBridgeConnected}
          onLogEvent={pushLog}
        />
        <OfflineIndicator lang={lang} />
      </>
    );
  }

  if (subscriptionRequired) {
    const cleanBot = (bootstrap?.bot_username || DEFAULT_TELEGRAM_BOT_USERNAME || 'sentraconnect_bot')
      .replace(/^@/, '')
      .trim() || 'sentraconnect_bot';
    const telegramBotUrl = `https://t.me/${encodeURIComponent(cleanBot)}`;
    const isRtl = lang === 'fa';
    return (
      <div
        data-testid="subscription-required-lock"
        className="flex min-h-screen w-full items-center justify-center bg-slate-50 dark:bg-[#0B0C0F] px-4 py-10 text-slate-900 dark:text-slate-100"
      >
        <div className="w-full max-w-md rounded-2xl border border-amber-500/35 bg-white dark:bg-[#14161B] p-6 sm:p-7 text-center space-y-5 shadow-xl">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/12 text-amber-500">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div className="space-y-2">
            <h1 className="text-lg font-bold text-slate-900 dark:text-white">
              {isRtl
                ? 'اشتراک شما فعال نیست / به پایان رسیده'
                : 'Subscription Inactive or Expired'}
            </h1>
            <p className="text-xs leading-6 text-slate-600 dark:text-slate-400">
              {isRtl
                ? `استفاده از اپلیکیشن SentraVPN نیازمند اشتراک فعال است. برای تمدید یا فعال‌سازی اشتراک جامع به ربات تلگرام @${cleanBot} مراجعه کنید و سپس دکمه بررسی مجدد را بزنید.`
                : `An active paid subscription is required to use the SentraVPN app. Renew your subscription via @${cleanBot} on Telegram, then refresh.`}
            </p>
          </div>
          <div className="space-y-2.5">
            <button
              type="button"
              data-testid="subscription-lock-renew-btn"
              onClick={() => void openExternalUrl(telegramBotUrl)}
              className="flex w-full min-h-[44px] items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-white transition"
            >
              <span>{isRtl ? `تمدید اشتراک در @${cleanBot}` : `Renew on @${cleanBot}`}</span>
            </button>
            <button
              type="button"
              data-testid="subscription-lock-refresh-btn"
              disabled={syncing}
              onClick={() => void syncWithServer(session)}
              className="flex w-full min-h-[44px] items-center justify-center gap-2 rounded-xl border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#1C1F26] hover:border-emerald-500/50 disabled:opacity-60 px-4 py-2.5 text-sm font-medium text-slate-800 dark:text-slate-200 transition"
            >
              <span>
                {syncing
                  ? isRtl
                    ? 'در حال بررسی...'
                    : 'Checking...'
                  : isRtl
                  ? 'بررسی مجدد اشتراک'
                  : 'Refresh Subscription'}
              </span>
            </button>
            <button
              type="button"
              data-testid="subscription-lock-logout-btn"
              onClick={() => void handleLogout()}
              className="flex w-full min-h-[40px] items-center justify-center rounded-xl text-xs font-medium text-slate-500 hover:text-rose-500 dark:text-slate-400 dark:hover:text-rose-400 transition"
            >
              <span>{isRtl ? 'خروج از حساب کاربری' : 'Sign Out'}</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  const outbounds = bootstrap?.outbounds || [];
  const totalProfilesCount = outbounds.length + personalConfigs.length;
  const effectiveSubscription: BootstrapSubscription =
    bootstrap?.subscription || {
      tier: session.tier || 'اشتراک جامع SentraVPN',
      plan_tier: session.plan_tier || 'pro',
      connect_code: session.connect_code ?? null,
      token: session.subscription_token,
      status: 'active',
      upload_bytes: 0,
      download_bytes: 0,
      used_bytes: session.used_bytes ?? 0,
      traffic_limit_bytes:
        session.traffic_limit_bytes && session.traffic_limit_bytes > 0
          ? session.traffic_limit_bytes
          : 50 * 1024 * 1024 * 1024,
      remaining_bytes:
        session.traffic_limit_bytes && session.traffic_limit_bytes > 0
          ? Math.max(0, session.traffic_limit_bytes - (session.used_bytes ?? 0))
          : 50 * 1024 * 1024 * 1024,
      used_gb: session.used_gb,
      total_gb: session.total_gb,
      web_browsing_used_mb: 0,
      download_used_mb: 0,
      static_ip_used_mb: 0,
      active_devices_count: 1,
      max_concurrent_devices: 3,
      remaining_days: 30,
      expires_at: session.expires_at || new Date(Date.now() + 30 * 86400_000).toISOString(),
    };

  return (
    <div className="sentra-app-shell flex h-screen w-full overflow-hidden bg-slate-50 dark:bg-[#0B0C0F] text-slate-900 dark:text-slate-100">
      <Sidebar
        lang={lang}
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        theme={theme}
        onToggleTheme={toggleTheme}
        onLogout={handleLogout}
        username={bootstrap?.user.username || session.username || ''}
        outboundsCount={totalProfilesCount}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TopSubscriptionBar
          lang={lang}
          subscription={effectiveSubscription}
          modes={bootstrap?.modes || []}
          syncing={syncing}
          onSync={() => void syncWithServer(session)}
          onOpenAddConfig={() => setAddConfigOpen(true)}
        />

        {(() => {
          const activeLatestApp = bootstrap?.latest_app || guestLatestApp;
          const resolvedBanner = resolveBannerUpdate(
            releaseUpdate,
            activeLatestApp,
            runtimeAppVersion
          );
          if (!resolvedBanner || dismissedUpdateVersion === resolvedBanner.version) {
            return null;
          }
          return (
            <UpdateBanner
              lang={lang}
              update={releaseUpdate}
              latestApp={activeLatestApp}
              currentVersion={runtimeAppVersion}
              progress={updateProgress}
              isUpdating={isUpdatingApp}
              onDownload={(url) => {
                if (isUpdatingApp) return;
                setIsUpdatingApp(true);
                setUpdateProgress({ platform: 'auto', stage: 'starting', percent: 0 });
                pushLog('INFO', `Initiating self-update from: ${url}`);
                void triggerSelfUpdate(url, (prog) => {
                  setUpdateProgress(prog);
                })
                  .then((res) => {
                    pushLog('INFO', `Update flow completed (${res.mode}).`);
                  })
                  .catch((err) => {
                    pushLog('ERROR', `Update error: ${String(err)}`);
                  })
                  .finally(() => {
                    setIsUpdatingApp(false);
                  });
              }}
              onDismiss={(ver) => {
                setDismissedUpdateVersion(ver);
                try {
                  localStorage.setItem(DISMISSED_UPDATE_VERSION_KEY, ver);
                } catch {
                  // ignore storage errors
                }
              }}
            />
          );
        })()}

        <BatteryOptimizationBanner
          lang={lang}
          visible={shouldShowBatteryOptimizationWarning({
            status: batteryOptStatus,
            autoReconnectEnabled: autoReconnect,
            dismissed: batteryWarningDismissed,
          })}
          onOpenSettings={handleOpenBatteryOptimizationSettings}
          onDismiss={handleDismissBatteryWarning}
        />

        {syncError && (
          <div
            role="status"
            className="flex items-center justify-between gap-3 border-b border-amber-500/30 bg-amber-500/10 px-4 md:px-6 py-2 text-xs text-amber-800 dark:text-amber-200"
          >
            <span className="truncate">{syncError}</span>
            <button
              type="button"
              onClick={() => void syncWithServer(session)}
              className="shrink-0 font-semibold underline"
            >
              {t(lang, 'retry')}
            </button>
          </div>
        )}

        <main className="relative flex flex-1 flex-col overflow-hidden">
          {activeTab === 'home' && (
            <HomeView
              lang={lang}
              username={bootstrap?.user.username || bootstrap?.user.first_name || session.username || ''}
              subscription={effectiveSubscription}
              connectCode={effectiveSubscription.connect_code ?? session.connect_code ?? null}
              connectionStatus={connectionStatus}
              connectionError={connectionError}
              selectedMode={selectedMode}
              modes={bootstrap?.modes || []}
              activeServer={activeServer}
              autoMode={autoMode}
              autoResolving={autoResolving}
              telemetry={telemetry}
              sessionSeconds={computeSessionDurationSeconds(sessionTimer, sessionNowMs)}
              isSessionTimerRunning={isSessionTimerRunning}
              trafficHistory={trafficHistory}
              trafficNowMs={trafficNowMs}
              pingingActive={Boolean(activeServer && pingingIds[activeServer.id])}
              activeServerTested={Boolean(activeServer && activeServer.id in livePings)}
              onToggleConnect={() => void handleToggleConnect()}
              onSelectMode={(m) => void handleSelectMode(m)}
              onOpenProfiles={() => setActiveTab('profiles')}
              onOpenUpgrade={() => setUpgradeModalOpen(true)}
              onOpenGaming={() => setActiveTab('gaming')}
              onOpenDiagnostics={() => setDiagnosticsOpen(true)}
              routingMode={routingMode}
              onChangeRoutingMode={(m) => {
                setRoutingMode(m);
                void setRoutingModeNative(m).catch((e) =>
                  showToast('error', e instanceof Error ? e.message : String(e))
                );
              }}
              killSwitch={killSwitch}
              onToggleKillSwitch={(v) => {
                setKillSwitch(v);
                void setKillSwitchNative(v);
              }}
              onOpenOfflineBridge={openOfflineBridgeModal}
              onShowToast={showToast}
              wgGamingEnabled={Boolean(bootstrap?.wg_gaming_enabled)}
              activeGamingDns={activeGamingDns}
              onPingActiveServer={() => {
                if (activeServer) {
                  void handlePingNode(
                    activeServer.id,
                    activeServer.server_address,
                    activeServer.server_port
                  );
                }
              }}
              onLogEvent={pushLog}
            />
          )}

          {activeTab === 'profiles' && (
            <ProfilesView
              lang={lang}
              outbounds={outbounds}
              personalConfigs={personalConfigs}
              activeServer={activeServer}
              autoMode={autoMode}
              autoResolving={autoResolving}
              testingAll={testingAll}
              livePings={livePings}
              pingingIds={pingingIds}
              syncing={syncing}
              onSync={() => void syncWithServer(session)}
              onOpenAddConfig={() => setAddConfigOpen(true)}
              onSelectAutoFastest={() => void handleSelectAutoFastest()}
              onSelectServerOutbound={handleSelectServerOutbound}
              onSelectPersonalConfig={handleSelectPersonalConfig}
              onPingServerOutbound={(node) =>
                void handlePingNode(node.id, node.server_address, node.server_port)
              }
              onPingPersonalConfig={(cfg) =>
                void handlePingNode(cfg.id, cfg.server_address, cfg.server_port)
              }
              onPingAllOutbounds={() => void handlePingAllOutbounds()}
              onDeletePersonalConfig={handleDeletePersonalConfig}
              onOpenDonateModal={(cfg) => setDonateModalConfig(cfg)}
              pingOptimizationEnabled={pingOptimizationEnabled}
              pingOptimizing={pingOptimizing}
              lastPingOptimizedAt={lastPingOptimizedAt}
              onTogglePingOptimization={handleTogglePingOptimization}
            />
          )}

          {activeTab === 'gaming' && (
            <GamingView
              lang={lang}
              session={session}
              subscription={bootstrap?.subscription || null}
              gamingAccess={bootstrap?.gaming_access || null}
              wgGamingEnabled={Boolean(bootstrap?.wg_gaming_enabled)}
              botUsername={bootstrap?.bot_username || DEFAULT_TELEGRAM_BOT_USERNAME}
              outbounds={outbounds}
              personalConfigs={personalConfigs}
              activeGamingDns={activeGamingDns}
              bypassIranSites={splitTunneling}
              onChangeActiveGamingDns={setActiveGamingDns}
              onGamingAccessUpdated={(nextAccess) => {
                setBootstrap((prev) =>
                  prev
                    ? {
                        ...prev,
                        gaming_access: nextAccess,
                        subscription: {
                          ...prev.subscription,
                          plan_type: nextAccess.plan_type,
                          gaming_trial_started_at: nextAccess.gaming_trial_started_at,
                          gaming_dns_expires_at: nextAccess.gaming_dns_expires_at,
                        },
                      }
                    : prev
                );
              }}
              onShowToast={showToast}
              onPushLog={pushLog}
            />
          )}

          {activeTab === 'donate' && (
            <DonateOutboundView
              lang={lang}
              personalConfigs={personalConfigs}
              donations={donations}
              loadingDonations={loadingDonations}
              onRefreshDonations={() => void loadDonations(session)}
              onSubmitDonation={handleDonateSubmit}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              lang={lang}
              onChangeLanguage={setLang}
              theme={theme}
              onToggleTheme={toggleTheme}
              reduceMotion={reduceMotion}
              onToggleReduceMotion={setReduceMotion}
              routingMode={routingMode}
              selectedMode={selectedMode}
              splitTunneling={splitTunneling}
              killSwitch={killSwitch}
              autoReconnect={autoReconnect}
              batteryOptStatus={batteryOptStatus}
              useWarp={useWarp}
              customDns={customDns}
              devices={bootstrap?.devices || []}
              currentDeviceId={currentDeviceId}
              outbounds={outbounds}
              maxDevices={bootstrap?.subscription.max_concurrent_devices || 0}
              botUsername={bootstrap?.bot_username || DEFAULT_TELEGRAM_BOT_USERNAME}
              username={bootstrap?.user.username || session.username || ''}
              onLogout={handleLogout}
              onChangeRoutingMode={(m) => {
                setRoutingMode(m);
                void setRoutingModeNative(m).catch((e) =>
                  showToast('error', e instanceof Error ? e.message : String(e))
                );
              }}
              onToggleSplitTunneling={(v) => {
                setSplitTunneling(v);
                void setSplitTunnelingNative(v);
              }}
              onToggleKillSwitch={(v) => {
                setKillSwitch(v);
                void setKillSwitchNative(v);
              }}
              onToggleAutoReconnect={(v) => {
                setAutoReconnect(v);
                pushLog(
                  'INFO',
                  `Auto-Reconnect on network switch & wake ${v ? 'enabled' : 'disabled'}.`
                );
              }}
              onOpenBatteryOptimizationSettings={handleOpenBatteryOptimizationSettings}
              onToggleWarp={(v) => {
                setUseWarp(v);
                void setUseWarpNative(v);
              }}
              onChangeCustomDns={setCustomDns}
              onRemoveDevice={handleRemoveDevice}
              onRequestTelegramLinkCode={handleRequestTelegramLink}
              relayMode={relayMode}
              onToggleRelayMode={handleToggleRelayMode}
              onOpenOfflineBridge={openOfflineBridgeModal}
              onConnectedAsPeer={handleExternalBridgeConnected}
              onShowToast={showToast}
              onLogEvent={(msg) => pushLog('INFO', msg)}
            />
          )}

          {activeTab === 'logs' && (
            <LogsView lang={lang} logs={logs} onClearLogs={() => setLogs([])} />
          )}
        </main>
      </div>

      {/* Modals */}
      <AddConfigModal
        lang={lang}
        open={addConfigOpen}
        onClose={() => setAddConfigOpen(false)}
        onAddConfig={handleAddPersonalConfig}
      />

      <DonateModal
        lang={lang}
        config={donateModalConfig}
        onClose={() => setDonateModalConfig(null)}
        onConfirmDonate={handleDonateSubmit}
      />

      <UpgradeModal
        lang={lang}
        open={upgradeModalOpen}
        botUsername={bootstrap?.bot_username || DEFAULT_TELEGRAM_BOT_USERNAME}
        currentPlanLabel={bootstrap?.subscription?.tier}
        onClose={() => setUpgradeModalOpen(false)}
        onRedeemLicense={handleRedeemLicense}
      />

      <WebConnectPreviewModal
        lang={lang}
        open={webConnectModalOpen}
        connectCode={bootstrap?.subscription?.connect_code ?? session?.connect_code ?? null}
        planTier={bootstrap?.subscription?.plan_tier ?? session?.plan_tier ?? null}
        activeServer={activeServer}
        outbounds={outbounds}
        onClose={() => setWebConnectModalOpen(false)}
      />

      <DiagnosticsModal
        lang={lang}
        open={diagnosticsOpen}
        running={diagnosticsRunning}
        report={diagnosticsReport}
        onClose={() => setDiagnosticsOpen(false)}
        onRun={() => void handleRunConnectionDiagnostics()}
      />

      <OfflineBridgeModal
        lang={lang}
        open={offlineBridgeOpen}
        initialTab={offlineBridgeTab}
        relayMode={relayMode}
        onChangeRelayMode={handleToggleRelayMode}
        onClose={() => setOfflineBridgeOpen(false)}
        onConnected={handleExternalBridgeConnected}
        onLogEvent={pushLog}
      />

      <OfflineIndicator lang={lang} cachedAt={lastConfigCachedAt} />

      {/* Subtle Auto-Failover Toast */}
      {failoverToast && (
        <div
          role="status"
          data-testid="failover-toast"
          className="fixed bottom-16 md:bottom-6 start-4 md:start-6 z-50 max-w-sm rounded-xl border border-emerald-500/35 bg-[#14161B] px-4 py-2.5 text-xs font-medium text-emerald-200"
        >
          {failoverToast}
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div
          role="status"
          className={`fixed top-16 md:top-auto md:bottom-6 end-4 md:end-6 z-50 max-w-sm rounded-xl border px-4 py-3 text-xs font-semibold transition-opacity duration-200 ${
            toast.kind === 'error'
              ? 'border-rose-500/40 bg-[#1B1215] text-rose-100'
              : toast.kind === 'info'
              ? 'border-amber-500/45 bg-[#14161B] text-amber-100'
              : 'border-emerald-500/40 bg-[#14161B] text-emerald-100'
          }`}
        >
          {toast.text}
        </div>
      )}
    </div>
  );
};
export default App;
