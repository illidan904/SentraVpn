import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Blocks,
  Car,
  Check,
  Clock,
  Compass,
  Copy,
  Crosshair,
  ExternalLink,
  Flame,
  Gamepad2,
  Globe,
  Loader2,
  Lock,
  Pin,
  Power,
  QrCode,
  RefreshCw,
  Search,
  Shield,
  ShieldCheck,
  Skull,
  Sparkles,
  Swords,
  Trophy,
  X,
  Zap,
} from 'lucide-react';
import { GAMING_DNS_PROVIDERS } from '../data/gamingDns';
import {
  GAME_SERVER_REGIONS,
  detectGamingPlatform,
  getCatalogGamesForPlatform,
  getDefaultGameIdForPlatform,
  getDefaultPinnedGameIdsForPlatform,
  getGameProfileById,
  getOptimizationBadgeInfo,
  normalizeGamingPlatform,
} from '../data/gameProfiles.js';
import {
  buildAdaptiveUnknownIspProfile,
  getIranIspById,
  resolveCanonicalGamingDnsId,
} from '../../../shared/iranIsps.js';
import {
  analyzeGamingConnection,
  benchmarkWireguardGamingNodes,
  buildGameAwareDnsCandidatePool,
  connectGamingDns,
  connectWireguardGamingNode,
  detectIpv6Support,
  disconnectGamingDns,
  disconnectWireguardGamingNode,
  probeDualHopLatency,
  probeGameServerRegions,
  resolveEffectiveSecondaryDns,
  runAdaptiveConnectionProbe,
  scanInstalledGames,
  submitGamingDnsTelemetry,
} from '../services/gamingAnalyzer.js';
import { useNetworkRoaming } from '../hooks/useNetworkRoaming';
import { buildHybridGamingSingboxConfig } from '../utils/hybridGamingConfig.js';
import {
  buildWireguardConfText,
  computePingSparklineStats,
  evaluateClientGamingAccess,
  formatTrialCountdown,
  resolveCarrierWgMtu,
} from '../utils/wireguardGamingConfig';
import { buildQrSvgPath, generateQrMatrix } from '../utils/qrSvg';
import {
  activateGamingSession,
  detectClientPlatform,
  fetchWireguardGamingNodes,
  isTauriRuntime,
} from '../services/api';
import { t } from '../i18n/translations';

const TARGET_REGION_STORAGE_KEY = 'sentra_gaming_target_region_v1';

const LOCKED_WG_REGIONS = [
  { code: 'BH', nameEn: 'Bahrain Gaming', nameFa: 'وایرگارد بحرین', regionEn: 'Middle East', regionFa: 'خاورمیانه' },
  { code: 'AE', nameEn: 'Dubai Gaming', nameFa: 'وایرگارد دبی', regionEn: 'UAE Direct', regionFa: 'امارات مستقیم' },
  { code: 'DE', nameEn: 'Frankfurt Gaming', nameFa: 'وایرگارد فرانکفورت', regionEn: 'EU Central', regionFa: 'اروپای مرکزی' },
  { code: 'TR', nameEn: 'Istanbul Gaming', nameFa: 'وایرگارد استانبول', regionEn: 'Turkey Low-Hop', regionFa: 'ترکیه کم‌تاخیر' },
];

const GAME_ICON_MAP = {
  crosshair: Crosshair,
  swords: Swords,
  shield: Shield,
  flame: Flame,
  trophy: Trophy,
  car: Car,
  blocks: Blocks,
  compass: Compass,
  sparkles: Sparkles,
  skull: Skull,
  zap: Zap,
  globe: Globe,
};

function getPinnedStorageKey(platform) {
  return platform === 'android' ? 'sentra_pinned_games_android_v1' : 'sentra_pinned_games_v1';
}

function loadPinnedGameIds(platform, catalogGames) {
  const defaults = getDefaultPinnedGameIdsForPlatform(platform);
  if (typeof localStorage === 'undefined') return defaults;
  try {
    const raw = localStorage.getItem(getPinnedStorageKey(platform));
    if (!raw) return defaults;
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      const valid = parsed.filter(
        (id) => typeof id === 'string' && catalogGames.some((g) => g.id === id)
      );
      return valid.length > 0 ? valid : defaults;
    }
  } catch {
    // ignore storage errors
  }
  return defaults;
}

function savePinnedGameIds(platform, ids) {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(getPinnedStorageKey(platform), JSON.stringify(ids));
  } catch {
    // ignore storage errors
  }
}

function getInitialTargetRegion() {
  if (typeof localStorage === 'undefined') return 'auto';
  try {
    const val = localStorage.getItem(TARGET_REGION_STORAGE_KEY) || 'auto';
    return GAME_SERVER_REGIONS.some((r) => r.id === val) ? val : 'auto';
  } catch {
    return 'auto';
  }
}

function sanitizeTelegramBotUsername(raw) {
  const clean = String(raw || 'sentraconnect_bot')
    .replace(/^@+/, '')
    .replace(/[^a-zA-Z0-9_]/g, '')
    .slice(0, 64);
  return clean || 'sentraconnect_bot';
}

function getLatencyColorClass(ms) {
  if (typeof ms !== 'number') return 'text-slate-400 dark:text-slate-500';
  if (ms <= 90) return 'text-emerald-600 dark:text-emerald-400';
  if (ms <= 165) return 'text-amber-600 dark:text-amber-400';
  return 'text-rose-600 dark:text-rose-400';
}

/**
 * Selects a fast, prioritized internal DNS candidate subset tailored to the game's
 * optimization mode (`dns_ping_boost` vs `anti_sanction_dns`) and detected Iranian ISP.
 */
function buildSilentDnsCandidatePool(gameProfile, activeIspProfile, ispInfo) {
  const normalizedIspInfo = ispInfo
    ? {
        ...ispInfo,
        recommendations: Array.isArray(ispInfo.recommendations)
          ? ispInfo.recommendations.map((item) => ({
              ...item,
              dns_id: item?.dns_id ? resolveCanonicalGamingDnsId(item.dns_id) : item?.dns_id,
            }))
          : [],
        recommendedDns: Array.isArray(ispInfo.recommendedDns)
          ? ispInfo.recommendedDns.map((id) => resolveCanonicalGamingDnsId(id))
          : [],
        recommended_dns_ids: Array.isArray(ispInfo.recommended_dns_ids)
          ? ispInfo.recommended_dns_ids.map((id) => resolveCanonicalGamingDnsId(id))
          : [],
      }
    : null;

  const normalizedIspProfile = activeIspProfile
    ? {
        ...activeIspProfile,
        recommendedDns: Array.isArray(activeIspProfile.recommendedDns)
          ? activeIspProfile.recommendedDns.map((id) => resolveCanonicalGamingDnsId(id))
          : [],
      }
    : null;

  return buildGameAwareDnsCandidatePool(
    gameProfile,
    normalizedIspProfile,
    normalizedIspInfo,
    GAMING_DNS_PROVIDERS,
    { includeUdpOnly: isTauriRuntime(), limit: 24 }
  );
}

/**
 * @param {{
 *   lang: import('../i18n/translations').Language;
 *   platformOverride?: 'desktop' | 'android';
 *   session?: import('../types/sentra').PersistedSession | null;
 *   subscription?: import('../types/sentra').BootstrapResponse['subscription'] | null;
 *   gamingAccess?: import('../types/sentra').GamingAccessInfo | null;
 *   wgGamingEnabled?: boolean;
 *   botUsername?: string;
 *   outbounds?: import('../types/sentra').LiveOutboundNode[];
 *   personalConfigs?: import('../types/sentra').PersonalConfigItem[];
 *   activeGamingDns?: import('../types/sentra').ActiveGamingDnsState | null;
 *   bypassIranSites?: boolean;
 *   onChangeActiveGamingDns?: (next: import('../types/sentra').ActiveGamingDnsState | null) => void;
 *   onGamingAccessUpdated?: (next: import('../types/sentra').GamingAccessInfo) => void;
 *   onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
 *   onPushLog?: (level: 'INFO' | 'WARN' | 'ERROR' | 'SYNC', message: string) => void;
 * }} props
 */
export const GamingView = ({
  lang,
  platformOverride,
  session = null,
  subscription = null,
  gamingAccess = null,
  wgGamingEnabled = false,
  botUsername = 'sentraconnect_bot',
  outbounds = [],
  personalConfigs = [],
  activeGamingDns = null,
  bypassIranSites = true,
  onChangeActiveGamingDns,
  onGamingAccessUpdated,
  onShowToast,
  onPushLog,
}) => {
  const isTauri = isTauriRuntime();
  const gamingPlatform = useMemo(
    () =>
      normalizeGamingPlatform(
        platformOverride || detectClientPlatform() || detectGamingPlatform()
      ),
    [platformOverride]
  );
  const isAndroid = gamingPlatform === 'android';
  const platformCatalogGames = useMemo(
    () => getCatalogGamesForPlatform(gamingPlatform),
    [gamingPlatform]
  );

  const [selectedGameId, setSelectedGameId] = useState(() => {
    const activeId = activeGamingDns?.game_id;
    if (activeId && platformCatalogGames.some((g) => g.id === activeId)) {
      return activeId;
    }
    return getDefaultGameIdForPlatform(gamingPlatform);
  });
  const [viewMode, setViewMode] = useState(() =>
    isTauri && !isAndroid ? 'my_games' : 'all_games'
  );
  const [optimizationFilter, setOptimizationFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedRegion, setSelectedRegion] = useState(getInitialTargetRegion);

  // Desktop auto-detected installed games & platform-scoped pinned games
  const [installedGamesMap, setInstalledGamesMap] = useState({});
  const [scanningInstalled, setScanningInstalled] = useState(false);
  const [pinnedGameIds, setPinnedGameIds] = useState(() =>
    loadPinnedGameIds(gamingPlatform, platformCatalogGames)
  );

  // Access & 24h Trial Live Clock
  const [localGamingAccess, setLocalGamingAccess] = useState(gamingAccess);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  // Silent optimization state per game (never exposes raw DNS list)
  const [optimizingGameId, setOptimizingGameId] = useState(null);
  const [gamePings, setGamePings] = useState({});
  const [activeMetrics, setActiveMetrics] = useState(null);
  const [lastBestDnsResult, setLastBestDnsResult] = useState(null);
  const [lastFallbackDnsResult, setLastFallbackDnsResult] = useState(null);
  const [disconnectingDns, setDisconnectingDns] = useState(false);

  // Adaptive unknown ISP live probe readout
  const [adaptiveProbe, setAdaptiveProbe] = useState(null);

  // Region RTT & Live Sparkline / Dual-Hop Session Monitor
  const [regionPings, setRegionPings] = useState({});
  const [fastestRegionCode, setFastestRegionCode] = useState(null);
  const [ipv6Supported, setIpv6Supported] = useState(false);
  const [dualHopSample, setDualHopSample] = useState(null);
  const [pingHistory, setPingHistory] = useState([]);

  // WireGuard Gaming Tunnel state (strictly locked when wgGamingEnabled is false)
  const [wgLockedByServer, setWgLockedByServer] = useState(!wgGamingEnabled);
  const [wgBenchmarking, setWgBenchmarking] = useState(false);
  const [wgBenchmarks, setWgBenchmarks] = useState([]);
  const [wgApplyingNodeId, setWgApplyingNodeId] = useState(null);
  const [activeWgTunnel, setActiveWgTunnel] = useState(null);
  const [qrModalData, setQrModalData] = useState(null);

  const optimizeAbortRef = useRef(null);
  const wgAbortRef = useRef(null);

  useEffect(() => {
    setLocalGamingAccess(gamingAccess);
  }, [gamingAccess]);

  useEffect(() => {
    setWgLockedByServer(!wgGamingEnabled);
  }, [wgGamingEnabled]);

  const entitlement = useMemo(
    () =>
      evaluateClientGamingAccess(
        {
          plan_tier: subscription?.plan_tier,
          plan_type: subscription?.plan_type,
          tier: subscription?.tier,
          status: subscription?.status,
          expires_at: subscription?.expires_at,
          gaming_trial_started_at: subscription?.gaming_trial_started_at,
          gaming_dns_expires_at: subscription?.gaming_dns_expires_at,
          gaming_access: localGamingAccess,
        },
        nowSec
      ),
    [subscription, localGamingAccess, nowSec]
  );

  // Live countdown ticker while 24h trial is active
  useEffect(() => {
    if (!entitlement.isTrialActive) return;
    const timer = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [entitlement.isTrialActive]);

  const selectedGame = useMemo(
    () => getGameProfileById(selectedGameId, gamingPlatform),
    [selectedGameId, gamingPlatform]
  );
  const selectedGameBadge = useMemo(
    () => getOptimizationBadgeInfo(selectedGame?.optimizationType, lang),
    [selectedGame?.optimizationType, lang]
  );

  // Strictly automatic ISP detection + roaming refresh (no manual ISP selector)
  const { ispInfo, ispLoading } = useNetworkRoaming({
    gameId: selectedGameId,
    onIspChanged: (nextIsp, _prev, reason) => {
      const nextLabel = nextIsp?.nameEn || nextIsp?.isp_name || nextIsp?.id || t(lang, 'gamingAdaptiveBadge');
      onPushLog?.('INFO', `[Roaming:${reason}] ISP detected -> ${nextLabel}`);
      onShowToast?.('info', t(lang, 'gamingRoamingUpdated', { isp: nextLabel }));
    },
  });

  const activeIspProfile = useMemo(() => {
    if (adaptiveProbe?.profile && ispInfo?.is_adaptive_fallback) {
      return adaptiveProbe.profile;
    }
    if (ispInfo?.id) {
      return (
        getIranIspById(ispInfo.id) ||
        buildAdaptiveUnknownIspProfile({
          asn: ispInfo.asn ?? null,
          asOrganization: ispInfo.isp_name ?? null,
        })
      );
    }
    return buildAdaptiveUnknownIspProfile();
  }, [ispInfo, adaptiveProbe]);

  const isAdaptiveFallback = Boolean(
    ispInfo?.is_adaptive_fallback || activeIspProfile?.id === 'adaptive_unknown'
  );

  // Automatically probe baseline RTT/loss/TLS behavior when on an adaptive unknown ISP
  useEffect(() => {
    if (!isAdaptiveFallback) return;
    let cancelled = false;
    void runAdaptiveConnectionProbe({
      asn: ispInfo?.asn ?? null,
      asOrganization: ispInfo?.isp_name ?? null,
    }).then((result) => {
      if (!cancelled) {
        setAdaptiveProbe(result);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [isAdaptiveFallback, ispInfo?.asn, ispInfo?.isp_name]);

  // Detect IPv6 dual-stack connectivity silently on mount
  useEffect(() => {
    let cancelled = false;
    void detectIpv6Support().then((v6) => {
      if (!cancelled) {
        setIpv6Supported(Boolean(v6?.supported));
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Desktop only: auto-detect installed PC games via native Rust `scan_installed_games`
  const runInstalledGamesScan = useCallback(async () => {
    if (!isTauri || isAndroid) return;
    setScanningInstalled(true);
    try {
      const detected = await scanInstalledGames();
      const map = {};
      for (const item of detected) {
        if (item?.id) {
          map[item.id] = item;
        }
      }
      setInstalledGamesMap(map);
      if (detected.length > 0) {
        onPushLog?.('INFO', `[Gaming] Auto-detected ${detected.length} installed game(s).`);
      }
    } finally {
      setScanningInstalled(false);
    }
  }, [isTauri, isAndroid, onPushLog]);

  useEffect(() => {
    void runInstalledGamesScan();
  }, [runInstalledGamesScan]);

  // Probe regional game servers on mount to populate initial baseline optimal ping
  useEffect(() => {
    let cancelled = false;
    void probeGameServerRegions(selectedGame).then((res) => {
      if (cancelled) return;
      setRegionPings(res.pings || {});
      setFastestRegionCode(res.bestRegion || null);
      if (typeof res.bestPingMs === 'number') {
        setGamePings((prev) => ({
          ...prev,
          [selectedGame.id]: prev[selectedGame.id] ?? res.bestPingMs,
        }));
      }
    });
    return () => {
      cancelled = true;
    };
  }, [selectedGame]);

  const hasActiveGamingSession = Boolean(activeGamingDns || activeWgTunnel);

  useEffect(() => {
    if (!hasActiveGamingSession) {
      setPingHistory([]);
      setDualHopSample(null);
    }
  }, [hasActiveGamingSession]);

  // Live 15-sample ping sparkline while a Gaming session is active
  useEffect(() => {
    if (!hasActiveGamingSession) return;
    let cancelled = false;
    const activeGameProfile = getGameProfileById(
      activeGamingDns?.game_id || selectedGameId,
      gamingPlatform
    );
    const runProbe = async () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      const sample = await probeDualHopLatency(activeGameProfile);
      if (!cancelled) {
        setDualHopSample(sample);
        if (typeof sample.gameEndpointMs === 'number') {
          setGamePings((prev) => ({
            ...prev,
            [activeGameProfile.id]: sample.gameEndpointMs,
          }));
        }
        setPingHistory((prev) => [
          ...prev.slice(-14),
          typeof sample.gameEndpointMs === 'number' ? sample.gameEndpointMs : null,
        ]);
      }
    };
    void runProbe();
    const timer = window.setInterval(() => {
      void runProbe();
    }, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [hasActiveGamingSession, activeGamingDns?.game_id, selectedGameId, gamingPlatform]);

  // Restore Desktop OS DNS cleanly on window unload (on Android, VpnService runs in background)
  useEffect(() => {
    if (!isTauri || isAndroid || !activeGamingDns) return;
    const handleUnload = () => {
      void disconnectGamingDns();
    };
    window.addEventListener('beforeunload', handleUnload);
    return () => window.removeEventListener('beforeunload', handleUnload);
  }, [isTauri, isAndroid, activeGamingDns]);

  useEffect(() => {
    return () => {
      optimizeAbortRef.current?.abort();
      wgAbortRef.current?.abort();
    };
  }, []);

  const sparklineStats = useMemo(
    () =>
      computePingSparklineStats(pingHistory, {
        maxSamples: 15,
        width: 220,
        height: 40,
        padding: 4,
      }),
    [pingHistory]
  );

  const qrSvgData = useMemo(() => {
    if (!qrModalData?.confText) return null;
    const matrix = generateQrMatrix(qrModalData.confText);
    return buildQrSvgPath(matrix, 2);
  }, [qrModalData]);

  const safeBotUsername = useMemo(
    () => sanitizeTelegramBotUsername(botUsername),
    [botUsername]
  );
  const telegramBuyGamingDnsUrl = `https://t.me/${safeBotUsername}?start=buy_gaming_dns`;

  const handleTogglePin = useCallback(
    (gameId, event) => {
      event?.stopPropagation?.();
      setPinnedGameIds((prev) => {
        const exists = prev.includes(gameId);
        const next = exists ? prev.filter((id) => id !== gameId) : [gameId, ...prev];
        savePinnedGameIds(gamingPlatform, next);
        return next;
      });
    },
    [gamingPlatform]
  );

  const handleSelectRegion = useCallback((nextRegion) => {
    setSelectedRegion(nextRegion);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(TARGET_REGION_STORAGE_KEY, nextRegion);
      } catch {
        // ignore
      }
    }
  }, []);

  const verifyGamingSessionEntitlement = useCallback(async () => {
    if (entitlement.isTrialExpired) {
      onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
      return false;
    }
    if (!session?.token) {
      return true;
    }
    const res = await activateGamingSession(session);
    if (res.gaming_access) {
      setLocalGamingAccess(res.gaming_access);
      onGamingAccessUpdated?.(res.gaming_access);
      setNowSec(Math.floor(Date.now() / 1000));
    }
    if (!res.ok) {
      if (res.error === 'GAMING_TRIAL_EXPIRED') {
        onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
        return false;
      }
      if (res.message) {
        onShowToast?.('error', res.message);
      }
      return false;
    }
    return true;
  }, [entitlement.isTrialExpired, session, lang, onGamingAccessUpdated, onShowToast]);

  /**
   * One-Click Game Optimization:
   * Clicking any game card silently runs regional endpoint probing, adaptive unknown ISP
   * probing (when needed), and internal DNS benchmarking, then automatically applies the
   * lowest-ping, lowest-loss route without exposing raw DNS tables.
   */
  const handleOptimizeGame = useCallback(
    async (game) => {
      if (entitlement.isTrialExpired) {
        onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
        return;
      }

      if (optimizeAbortRef.current) {
        optimizeAbortRef.current.abort();
      }
      const controller = new AbortController();
      optimizeAbortRef.current = controller;

      setSelectedGameId(game.id);
      setOptimizingGameId(game.id);
      onPushLog?.('INFO', `[Gaming] Optimizing route for ${game.shortName}...`);

      try {
        const permitted = await verifyGamingSessionEntitlement();
        if (!permitted || controller.signal.aborted) return;

        const candidatePool = buildSilentDnsCandidatePool(game, activeIspProfile, ispInfo);

        const [regionRes, dnsBench, adaptiveRes] = await Promise.all([
          probeGameServerRegions(game),
          analyzeGamingConnection(game, candidatePool, {
            signal: controller.signal,
            ipv6Supported,
            concurrency: 15,
            timeoutMs: 1400,
          }),
          isAdaptiveFallback
            ? runAdaptiveConnectionProbe({
                asn: ispInfo?.asn ?? null,
                asOrganization: ispInfo?.isp_name ?? null,
              })
            : Promise.resolve(null),
        ]);

        if (controller.signal.aborted) return;

        setRegionPings(regionRes.pings || {});
        setFastestRegionCode(regionRes.bestRegion || null);
        if (adaptiveRes) {
          setAdaptiveProbe(adaptiveRes);
        }

        const winner = dnsBench.bestProvider;
        const fallback = dnsBench.fallbackSecondaryProvider;
        setLastBestDnsResult(winner);
        setLastFallbackDnsResult(fallback);

        const chosenProvider =
          winner?.provider ||
          candidatePool[0] ||
          GAMING_DNS_PROVIDERS[0];

        const resolvedSecondary = resolveEffectiveSecondaryDns(
          chosenProvider,
          dnsBench.sortedResults || []
        );

        const activeState = await connectGamingDns({
          provider: chosenProvider,
          secondaryDnsOverride: resolvedSecondary.secondaryDns,
          gameProfile: game,
          lang,
        });

        const optimalPing =
          typeof winner?.gamePingMs === 'number'
            ? winner.gamePingMs
            : typeof regionRes.bestPingMs === 'number'
            ? regionRes.bestPingMs
            : null;

        if (typeof optimalPing === 'number') {
          setGamePings((prev) => ({ ...prev, [game.id]: optimalPing }));
        }

        setActiveMetrics({
          gameId: game.id,
          gameName: game.name[lang] || game.shortName,
          pingMs: optimalPing,
          jitterMs: winner?.jitterMs ?? adaptiveRes?.jitterMs ?? 0,
          packetLossPct: winner?.packetLossPct ?? adaptiveRes?.packetLossPct ?? 0,
          bestRegion: regionRes.bestRegion || null,
          mtu: adaptiveRes?.safeMtu || activeIspProfile?.mtu || 1360,
        });

        onChangeActiveGamingDns?.(activeState);
        onPushLog?.(
          'INFO',
          `[Gaming] ${game.shortName} optimized (${optimalPing ? `${optimalPing}ms` : 'ready'})`
        );
        onShowToast?.(
          'success',
          t(lang, 'gamingConnectedToast', { name: game.shortName })
        );

        const telemetryIsp = activeIspProfile?.nameEn || ispInfo?.isp_name;
        if (telemetryIsp && winner && typeof winner.gamePingMs === 'number') {
          void submitGamingDnsTelemetry({
            ispName: telemetryIsp,
            gameId: game.id,
            dnsId: winner.provider.id,
            pingMs: winner.gamePingMs,
          });
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        onPushLog?.('ERROR', `[Gaming] Optimize failed: ${msg}`);
        onShowToast?.('error', msg);
      } finally {
        if (optimizeAbortRef.current === controller) {
          optimizeAbortRef.current = null;
        }
        setOptimizingGameId(null);
      }
    },
    [
      entitlement.isTrialExpired,
      verifyGamingSessionEntitlement,
      activeIspProfile,
      ispInfo,
      ipv6Supported,
      isAdaptiveFallback,
      lang,
      onChangeActiveGamingDns,
      onPushLog,
      onShowToast,
    ]
  );

  const handleDisconnectGamingDns = useCallback(async () => {
    setDisconnectingDns(true);
    try {
      await disconnectGamingDns();
      onChangeActiveGamingDns?.(null);
      setActiveMetrics(null);
      onPushLog?.('INFO', '[Gaming] Default ISP DNS restored & cache flushed.');
      onShowToast?.('info', t(lang, 'gamingDisconnectedToast'));
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setDisconnectingDns(false);
    }
  }, [lang, onChangeActiveGamingDns, onPushLog, onShowToast]);

  const handleCopyHybridConfig = useCallback(async () => {
    const chosenPrimary =
      activeGamingDns?.primary_dns ||
      lastBestDnsResult?.provider?.primary ||
      GAMING_DNS_PROVIDERS[0].primary;
    const chosenSecondary =
      activeGamingDns?.secondary_dns ||
      lastFallbackDnsResult?.provider?.primary ||
      lastBestDnsResult?.provider?.secondary ||
      GAMING_DNS_PROVIDERS[0].secondary;

    try {
      const isDnsOnlyGame = selectedGame?.optimizationType === 'dns_ping_boost';
      const compiled = buildHybridGamingSingboxConfig({
        primaryDns: chosenPrimary,
        secondaryDns: chosenSecondary,
        ipv6Primary: ipv6Supported ? lastBestDnsResult?.provider?.ipv6Primary || null : null,
        bypassIranSites,
        dnsOnly: isDnsOnlyGame,
        gameProfile: selectedGame,
        outbounds: isDnsOnlyGame ? [] : outbounds,
        personalConfigs: isDnsOnlyGame ? [] : personalConfigs,
        ispProfile: activeIspProfile,
        platform: gamingPlatform,
      });
      await navigator.clipboard.writeText(JSON.stringify(compiled.config, null, 2));
      onShowToast?.('success', t(lang, 'gamingHybridCopiedToast'));
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    }
  }, [
    activeGamingDns,
    lastBestDnsResult,
    lastFallbackDnsResult,
    ipv6Supported,
    bypassIranSites,
    selectedGame,
    outbounds,
    personalConfigs,
    activeIspProfile,
    gamingPlatform,
    lang,
    onShowToast,
  ]);

  // WireGuard Gaming Tunnel handlers (strictly blocked while locked by admin)
  const handleBenchmarkWireguard = useCallback(async () => {
    if (wgLockedByServer) return;
    if (entitlement.isTrialExpired) {
      onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
      return;
    }
    wgAbortRef.current?.abort();
    const controller = new AbortController();
    wgAbortRef.current = controller;

    setWgBenchmarking(true);
    try {
      const apiRes = await fetchWireguardGamingNodes(session, {
        gameId: selectedGameId,
        ispId: activeIspProfile?.id || undefined,
      });
      if (!apiRes.wg_gaming_enabled || apiRes.error === 'WG_GAMING_LOCKED') {
        setWgLockedByServer(true);
        setWgBenchmarks([]);
        return;
      }
      if (!apiRes.ok) {
        if (apiRes.error === 'GAMING_TRIAL_EXPIRED') {
          onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
        } else if (apiRes.message) {
          onShowToast?.('error', apiRes.message);
        }
        return;
      }
      if (!apiRes.nodes || apiRes.nodes.length === 0) {
        setWgBenchmarks([]);
        onShowToast?.('info', t(lang, 'gamingWgNoNodes'));
        return;
      }
      const effectiveRegion =
        selectedRegion === 'auto' ? fastestRegionCode || 'auto' : selectedRegion;
      const bench = await benchmarkWireguardGamingNodes(apiRes.nodes, {
        gameId: selectedGameId,
        targetRegion: effectiveRegion,
        ispProfile: activeIspProfile,
        signal: controller.signal,
      });
      if (!controller.signal.aborted) {
        setWgBenchmarks(bench.ranked);
      }
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      if (wgAbortRef.current === controller) wgAbortRef.current = null;
      setWgBenchmarking(false);
    }
  }, [
    wgLockedByServer,
    entitlement.isTrialExpired,
    session,
    selectedGameId,
    selectedRegion,
    fastestRegionCode,
    activeIspProfile,
    lang,
    onShowToast,
  ]);

  const handleConnectWireguardNode = useCallback(
    async (node) => {
      if (wgLockedByServer) return;
      if (entitlement.isTrialExpired) {
        onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
        return;
      }
      setWgApplyingNodeId(node.id);
      try {
        const permitted = await verifyGamingSessionEntitlement();
        if (!permitted) return;

        const chosenPrimary =
          activeGamingDns?.primary_dns ||
          lastBestDnsResult?.provider?.primary ||
          GAMING_DNS_PROVIDERS[0].primary;
        const chosenSecondary =
          activeGamingDns?.secondary_dns ||
          lastFallbackDnsResult?.provider?.primary ||
          GAMING_DNS_PROVIDERS[0].secondary;

        const res = await connectWireguardGamingNode({
          node,
          gameProfile: selectedGame,
          ispProfile: activeIspProfile,
          primaryDns: chosenPrimary,
          secondaryDns: chosenSecondary,
          bypassIranSites,
          platform: gamingPlatform,
        });
        setActiveWgTunnel(res.activeState);
        onShowToast?.(
          'success',
          t(lang, 'gamingWgConnectedToast', { name: node.name, mtu: res.activeState.mtu })
        );
      } catch (err) {
        onShowToast?.('error', err instanceof Error ? err.message : String(err));
      } finally {
        setWgApplyingNodeId(null);
      }
    },
    [
      wgLockedByServer,
      entitlement.isTrialExpired,
      verifyGamingSessionEntitlement,
      activeGamingDns,
      lastBestDnsResult,
      lastFallbackDnsResult,
      selectedGame,
      activeIspProfile,
      bypassIranSites,
      gamingPlatform,
      lang,
      onShowToast,
    ]
  );

  const handleDisconnectWireguard = useCallback(async () => {
    try {
      await disconnectWireguardGamingNode();
      setActiveWgTunnel(null);
      onShowToast?.('info', t(lang, 'gamingWgDisconnectedToast'));
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    }
  }, [lang, onShowToast]);

  const handleCopyWgConf = useCallback(
    async (node) => {
      const chosenPrimary =
        activeGamingDns?.primary_dns ||
        lastBestDnsResult?.provider?.primary ||
        GAMING_DNS_PROVIDERS[0].primary;
      const confText = buildWireguardConfText(node, {
        ispProfile: activeIspProfile,
        primaryDns: chosenPrimary,
      });
      try {
        await navigator.clipboard.writeText(confText);
        onShowToast?.('success', t(lang, 'gamingWgConfCopiedToast'));
      } catch {
        onShowToast?.('error', 'Clipboard unavailable');
      }
    },
    [activeGamingDns, lastBestDnsResult, activeIspProfile, lang, onShowToast]
  );

  const handleOpenWgQrModal = useCallback(
    (node) => {
      const chosenPrimary =
        activeGamingDns?.primary_dns ||
        lastBestDnsResult?.provider?.primary ||
        GAMING_DNS_PROVIDERS[0].primary;
      const confText = buildWireguardConfText(node, {
        ispProfile: activeIspProfile,
        primaryDns: chosenPrimary,
      });
      setQrModalData({
        node,
        confText,
        mtu: resolveCarrierWgMtu(node.recommended_mtu ?? node.mtu, activeIspProfile),
      });
    },
    [activeGamingDns, lastBestDnsResult, activeIspProfile]
  );

  // Build visible platform-scoped games list:
  // - Android: strictly mobile games (PUBG Mobile & COD Mobile first), optional optimization filter
  // - Desktop: PC games with installed games first on Desktop, pinned games first on Web
  const visibleGames = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const installedIds = new Set(Object.keys(installedGamesMap));
    const pinnedSet = new Set(pinnedGameIds);

    let list = platformCatalogGames;

    if (isAndroid) {
      if (optimizationFilter !== 'all') {
        list = list.filter((g) => g.optimizationType === optimizationFilter);
      }
    } else if (viewMode === 'my_games' && !q && installedIds.size > 0) {
      const mySubset = platformCatalogGames.filter(
        (g) => installedIds.has(g.id) || pinnedSet.has(g.id)
      );
      if (mySubset.length > 0) {
        list = mySubset;
      }
    }

    if (q) {
      list = list.filter(
        (g) =>
          g.shortName.toLowerCase().includes(q) ||
          g.name.en.toLowerCase().includes(q) ||
          g.name.fa.toLowerCase().includes(q) ||
          g.category.toLowerCase().includes(q) ||
          g.launcher.toLowerCase().includes(q)
      );
    }

    return [...list].sort((a, b) => {
      const aActive = activeGamingDns?.game_id === a.id ? 2 : 0;
      const bActive = activeGamingDns?.game_id === b.id ? 2 : 0;
      if (aActive !== bActive) return bActive - aActive;

      if (isAndroid) {
        const aPrio = typeof a.mobilePriority === 'number' ? a.mobilePriority : 999;
        const bPrio = typeof b.mobilePriority === 'number' ? b.mobilePriority : 999;
        if (aPrio !== bPrio) return aPrio - bPrio;
        return a.shortName.localeCompare(b.shortName);
      }

      const aInst = installedIds.has(a.id) ? 1 : 0;
      const bInst = installedIds.has(b.id) ? 1 : 0;
      if (aInst !== bInst) return bInst - aInst;
      const aPin = pinnedSet.has(a.id) ? 1 : 0;
      const bPin = pinnedSet.has(b.id) ? 1 : 0;
      if (aPin !== bPin) return bPin - aPin;
      return a.shortName.localeCompare(b.shortName);
    });
  }, [
    platformCatalogGames,
    isAndroid,
    optimizationFilter,
    searchQuery,
    viewMode,
    installedGamesMap,
    pinnedGameIds,
    activeGamingDns?.game_id,
  ]);

  const detectedIspDisplay = activeIspProfile
    ? lang === 'fa'
      ? activeIspProfile.nameFa
      : activeIspProfile.nameEn
    : t(lang, 'gamingAdaptiveBadge');

  const detectedMtu = adaptiveProbe?.safeMtu || activeIspProfile?.mtu || 1360;
  const tlsFragmentActive = Boolean(
    adaptiveProbe
      ? adaptiveProbe.tlsFragmentRecommended
      : activeIspProfile?.tuning?.tlsFragment
  );

  const accessStatusText = useMemo(() => {
    if (entitlement.isProOrFlow) return t(lang, 'gamingPlanProBadge');
    if (entitlement.isPaidGamingDns) {
      const daysLeft = Math.max(1, Math.ceil(entitlement.gamingDnsRemainingSeconds / 86400));
      return t(lang, 'gamingPlanDnsBadge', { days: daysLeft });
    }
    if (entitlement.isTrialActive) {
      return t(lang, 'gamingTrialBadge', {
        time: formatTrialCountdown(entitlement.trialRemainingSeconds, lang),
      });
    }
    if (entitlement.isTrialExpired) return t(lang, 'gamingTrialExpiredTitle');
    return t(lang, 'gamingTrialReadyBadge');
  }, [entitlement, lang]);

  const installedCount = Object.keys(installedGamesMap).length;
  const trialExpired = entitlement.isTrialExpired;

  return (
    <div
      data-testid="gaming-view"
      className="animate-sentra-view flex-1 overflow-y-auto px-4 py-5 pb-24 md:px-7 md:py-6 md:pb-10"
    >
      <div className="mx-auto max-w-5xl space-y-6">
        {/* Top Header + Automatic ISP Intelligence Telemetry Strip (Zero Manual ISP Dropdown) */}
        <header className="flex flex-col gap-3 border-b border-[#262A34] pb-5">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <Gamepad2 size={19} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
                <h1 className="text-lg font-bold tracking-tight text-slate-100">
                  {t(lang, 'gamingTitle')}
                </h1>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                {isAndroid ? t(lang, 'gamingMobileSubtitle') : t(lang, 'gamingSubtitle')}
              </p>
            </div>

            <div
              data-testid="gaming-access-badge"
              className={`inline-flex items-center gap-1.5 text-xs font-medium tabular-nums ${
                entitlement.isProOrFlow || entitlement.isPaidGamingDns
                  ? 'text-emerald-400'
                  : entitlement.isTrialExpired
                  ? 'text-rose-400'
                  : 'text-amber-400'
              }`}
            >
              {entitlement.isTrialExpired ? (
                <Lock size={14} strokeWidth={1.5} className="shrink-0" />
              ) : entitlement.isProOrFlow || entitlement.isPaidGamingDns ? (
                <ShieldCheck size={14} strokeWidth={1.5} className="shrink-0" />
              ) : (
                <Clock size={14} strokeWidth={1.5} className="shrink-0" />
              )}
              <span>{accessStatusText}</span>
            </div>
          </div>

          {/* Unboxed Automatic Network & ISP Readout */}
          <div
            data-testid="gaming-isp-badge"
            className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-400"
          >
            <Globe size={14} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
            <span>{t(lang, 'gamingDetectedIsp')}:</span>
            <strong className="font-semibold text-slate-100">
              {ispLoading ? '...' : detectedIspDisplay}
            </strong>
            {ispInfo?.asn ? (
              <>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-400" dir="ltr">
                  AS{ispInfo.asn}
                </span>
              </>
            ) : null}
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="font-mono text-[11px] tabular-nums text-slate-300" dir="ltr">
              {t(lang, 'gamingAdaptiveMtuLabel', { mtu: detectedMtu })}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className={tlsFragmentActive ? 'text-amber-400' : 'text-emerald-400'}>
              {tlsFragmentActive
                ? t(lang, 'gamingAdaptiveTlsOn')
                : t(lang, 'gamingAdaptiveTlsDirect')}
            </span>
            {adaptiveProbe && typeof adaptiveProbe.avgLatencyMs === 'number' && (
              <>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-300" dir="ltr">
                  {adaptiveProbe.avgLatencyMs} ms
                </span>
              </>
            )}
          </div>
        </header>

        {/* 24h Trial Expired Upgrade Notice */}
        {trialExpired && (
          <div
            data-testid="gaming-trial-expired-card"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/40 bg-[#14161B] px-4 py-3.5"
          >
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-amber-400">
                <Lock size={15} strokeWidth={1.5} className="shrink-0" />
                <span>{t(lang, 'gamingTrialExpiredTitle')}</span>
                <span aria-hidden="true" className="text-slate-600">·</span>
                <span className="font-mono text-[11px] tabular-nums text-slate-300">
                  {t(lang, 'gamingUpgradePriceLabel')}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-slate-400">
                {t(lang, 'gamingTrialExpiredDesc')}
              </p>
            </div>
            <a
              href={telegramBuyGamingDnsUrl}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="gaming-upgrade-telegram-link"
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors duration-100"
            >
              <span>{t(lang, 'gamingUpgradeCta')}</span>
              <ExternalLink size={13} strokeWidth={1.5} />
            </a>
          </div>
        )}

        {/* Active Optimized Game Session Bar + Compact Live Sparkline */}
        {hasActiveGamingSession && (
          <section
            data-testid="gaming-active-banner"
            className="rounded-xl border border-emerald-500/40 bg-[#14161B] p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-emerald-400">
                  <ShieldCheck size={16} strokeWidth={1.5} className="shrink-0" />
                  <span>
                    {activeWgTunnel
                      ? `${t(lang, 'gamingWgActiveLabel')}: ${activeWgTunnel.node_name}`
                      : `${t(lang, 'gamingActiveSessionTitle')} · ${
                          activeGamingDns?.game_name || activeMetrics?.gameName || selectedGame.shortName
                        }`}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400 tabular-nums">
                  <span>
                    {t(lang, 'gamingSparklineAvg')}:{' '}
                    <strong className="font-mono text-slate-100" dir="ltr">
                      {typeof sparklineStats.avgMs === 'number'
                        ? `${sparklineStats.avgMs} ms`
                        : typeof activeMetrics?.pingMs === 'number'
                        ? `${activeMetrics.pingMs} ms`
                        : '—'}
                    </strong>
                  </span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span>
                    {t(lang, 'gamingSparklineJitter')}:{' '}
                    <strong className="font-mono text-slate-100" dir="ltr">
                      {typeof sparklineStats.jitterMs === 'number'
                        ? `${sparklineStats.jitterMs} ms`
                        : `${activeMetrics?.jitterMs ?? 0} ms`}
                    </strong>
                  </span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span>
                    {t(lang, 'gamingSparklineLoss')}:{' '}
                    <strong className="font-mono text-slate-100" dir="ltr">
                      {typeof sparklineStats.lossPct === 'number'
                        ? `${sparklineStats.lossPct}%`
                        : `${activeMetrics?.packetLossPct ?? 0}%`}
                    </strong>
                  </span>
                  {(fastestRegionCode || activeMetrics?.bestRegion) && (
                    <>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono text-[11px] text-slate-300" dir="ltr">
                        {fastestRegionCode || activeMetrics?.bestRegion}
                      </span>
                    </>
                  )}
                  {(activeGamingDns?.optimization_type === 'dns_ping_boost' ||
                    activeGamingDns?.apply_mode === 'android_dns_only') && (
                    <>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-[11px] font-medium text-cyan-400">
                        {t(lang, 'gamingDnsOnlyActiveHint')}
                      </span>
                    </>
                  )}
                  {activeGamingDns?.primary_dns && (
                    <>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono text-[11px] text-slate-300" dir="ltr">
                        DNS {activeGamingDns.primary_dns}
                        {activeGamingDns.secondary_dns ? ` / ${activeGamingDns.secondary_dns}` : ''}
                      </span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => void handleCopyHybridConfig()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#262A34] bg-[#1C1F26] px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-slate-500 transition-colors"
                >
                  <Copy size={13} strokeWidth={1.5} />
                  <span>
                    {selectedGame?.optimizationType === 'dns_ping_boost'
                      ? t(lang, 'gamingDnsOnlyShortBtn')
                      : t(lang, 'gamingHybridShortBtn')}
                  </span>
                </button>
                {activeWgTunnel && (
                  <button
                    type="button"
                    data-testid="gaming-wg-disconnect-btn"
                    onClick={() => void handleDisconnectWireguard()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/20 transition-colors"
                  >
                    <Power size={13} strokeWidth={1.5} />
                    <span>{t(lang, 'gamingWgDisconnectBtn')}</span>
                  </button>
                )}
                {activeGamingDns && (
                  <button
                    type="button"
                    data-testid="gaming-disconnect-btn"
                    disabled={disconnectingDns}
                    onClick={() => void handleDisconnectGamingDns()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-semibold text-rose-400 hover:bg-rose-500/20 transition-colors disabled:opacity-50"
                  >
                    <Power size={13} strokeWidth={1.5} />
                    <span>{t(lang, 'gamingDisconnectBtn')}</span>
                  </button>
                )}
              </div>
            </div>

            {/* Compact Live Latency Sparkline */}
            <div
              data-testid="gaming-sparkline-card"
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-t border-[#262A34] pt-3"
            >
              <div className="flex items-center gap-2 text-[11px] text-slate-400">
                <Activity size={13} strokeWidth={1.5} className="text-emerald-400 shrink-0" />
                <span>{t(lang, 'gamingSparklineTitle')}</span>
                {dualHopSample && typeof dualHopSample.localEdgeMs === 'number' && (
                  <>
                    <span aria-hidden="true" className="text-slate-600">·</span>
                    <span className="font-mono tabular-nums text-slate-300" dir="ltr">
                      ISP {dualHopSample.localEdgeMs}ms
                    </span>
                  </>
                )}
              </div>
              <svg
                data-testid="gaming-ping-sparkline"
                viewBox="0 0 220 40"
                className="h-10 w-full sm:w-56 rounded border border-[#262A34] bg-[#0B0C0F]"
                role="img"
                aria-label={t(lang, 'gamingSparklineTitle')}
              >
                <line
                  x1="4"
                  y1="20"
                  x2="216"
                  y2="20"
                  stroke="#262A34"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                />
                {sparklineStats.polyline && (
                  <polyline
                    fill="none"
                    stroke="#10B981"
                    strokeWidth="1.75"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                    points={sparklineStats.polyline}
                  />
                )}
              </svg>
            </div>
          </section>
        )}

        {/* One-Tap Best Gaming DNS Bar (Highlighted on Android for Both Anti-Sanction & DNS Ping Boost) */}
        <section
          data-testid="gaming-quick-apply-bar"
          className="rounded-xl border border-[#262A34] bg-[#14161B] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3.5"
        >
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm font-bold text-slate-100">
                {selectedGame.name[lang] || selectedGame.shortName}
              </span>
              <span
                data-testid="gaming-selected-optimization-badge"
                className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                  selectedGameBadge.tone === 'cyan'
                    ? 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                    : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                }`}
              >
                {selectedGameBadge.label}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              {selectedGameBadge.shortHint}
            </p>
            {Object.keys(regionPings).length > 0 && (
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[11px] text-slate-400 tabular-nums">
                {GAME_SERVER_REGIONS.filter((r) => r.id !== 'auto').map((reg) => {
                  const ms = regionPings[reg.id];
                  if (typeof ms !== 'number') return null;
                  const isBest = fastestRegionCode === reg.id;
                  return (
                    <span
                      key={reg.id}
                      className={isBest ? 'font-semibold text-emerald-400' : 'text-slate-400'}
                    >
                      {reg.shortLabel[lang]}:{' '}
                      <span className="font-mono" dir="ltr">
                        {ms}ms
                      </span>
                    </span>
                  );
                })}
              </div>
            )}
          </div>

          <button
            type="button"
            data-testid="gaming-apply-best-dns-btn"
            disabled={Boolean(optimizingGameId) || trialExpired}
            onClick={() => void handleOptimizeGame(selectedGame)}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2.5 text-xs font-semibold text-white transition-colors"
          >
            {optimizingGameId === selectedGame.id ? (
              <Loader2 size={15} strokeWidth={1.75} className="animate-spin" />
            ) : (
              <Zap size={15} strokeWidth={1.75} />
            )}
            <span>
              {optimizingGameId === selectedGame.id
                ? t(lang, 'gamingApplyingBestDnsBtn')
                : t(lang, 'gamingApplyBestDnsBtn')}
            </span>
          </button>
        </section>

        {/* Games Library Controls: Platform-Scoped Tabs + Search + Desktop Rescan */}
        <section className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            {isAndroid ? (
              <div className="flex flex-wrap items-center gap-1 rounded-lg border border-[#262A34] bg-[#14161B] p-1 self-start">
                <button
                  type="button"
                  data-testid="gaming-filter-all-mobile"
                  onClick={() => setOptimizationFilter('all')}
                  className={`rounded-md px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                    optimizationFilter === 'all'
                      ? 'bg-[#1C1F26] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t(lang, 'gamingFilterAllTypes')} ({platformCatalogGames.length})
                </button>
                <button
                  type="button"
                  data-testid="gaming-filter-anti-sanction"
                  onClick={() => setOptimizationFilter('anti_sanction_dns')}
                  className={`rounded-md px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                    optimizationFilter === 'anti_sanction_dns'
                      ? 'bg-[#1C1F26] text-emerald-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t(lang, 'gamingFilterAntiSanctionType')}
                </button>
                <button
                  type="button"
                  data-testid="gaming-filter-dns-boost"
                  onClick={() => setOptimizationFilter('dns_ping_boost')}
                  className={`rounded-md px-2.5 py-1.5 text-xs font-semibold transition-colors ${
                    optimizationFilter === 'dns_ping_boost'
                      ? 'bg-[#1C1F26] text-cyan-300'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t(lang, 'gamingFilterDnsBoostType')}
                </button>
              </div>
            ) : (
              <div className="flex items-center gap-1 rounded-lg border border-[#262A34] bg-[#14161B] p-1 self-start">
                <button
                  type="button"
                  data-testid="gaming-tab-my-games"
                  onClick={() => setViewMode('my_games')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                    viewMode === 'my_games'
                      ? 'bg-[#1C1F26] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t(lang, 'gamingMyGamesTab')}
                  {installedCount > 0 ? ` (${installedCount})` : ''}
                </button>
                <button
                  type="button"
                  data-testid="gaming-tab-all-games"
                  onClick={() => setViewMode('all_games')}
                  className={`rounded-md px-3 py-1.5 text-xs font-semibold transition-colors ${
                    viewMode === 'all_games'
                      ? 'bg-[#1C1F26] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t(lang, 'gamingCatalogTab')} ({platformCatalogGames.length})
                </button>
              </div>
            )}

            <div className="flex items-center gap-2 flex-1 sm:max-w-sm">
              <div className="relative flex-1">
                <Search
                  size={14}
                  strokeWidth={1.5}
                  className="pointer-events-none absolute top-1/2 start-3 -translate-y-1/2 text-slate-500"
                />
                <input
                  type="search"
                  data-testid="gaming-games-search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={
                    isAndroid
                      ? t(lang, 'gamingMobileSearchPlaceholder')
                      : t(lang, 'gamingSearchGamesPlaceholder')
                  }
                  className="w-full rounded-lg border border-[#262A34] bg-[#14161B] ps-9 pe-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              {isTauri && !isAndroid && (
                <button
                  type="button"
                  onClick={() => void runInstalledGamesScan()}
                  disabled={scanningInstalled}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[#262A34] bg-[#14161B] px-3 py-2 text-xs font-medium text-slate-300 hover:bg-[#1C1F26] disabled:opacity-50"
                >
                  <RefreshCw
                    size={13}
                    strokeWidth={1.5}
                    className={scanningInstalled ? 'animate-spin text-emerald-400' : ''}
                  />
                  <span className="hidden sm:inline">
                    {scanningInstalled
                      ? t(lang, 'gamingScanningInstalledBtn')
                      : t(lang, 'gamingRescanInstalledBtn')}
                  </span>
                </button>
              )}
            </div>
          </div>

          {/* Minimalist Game Cards Grid (Icon + Game Name + Live Optimal Ping) */}
          {visibleGames.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#262A34] bg-[#14161B] px-6 py-10 text-center text-xs text-slate-400">
              {t(lang, 'gamingNoGamesMatch')}
            </div>
          ) : (
            <div
              data-testid="gaming-games-grid"
              className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3"
            >
              {visibleGames.map((game) => {
                const IconComp = GAME_ICON_MAP[game.iconKey] || Gamepad2;
                const isInstalled = !isAndroid && Boolean(installedGamesMap[game.id]);
                const isPinned = pinnedGameIds.includes(game.id);
                const isOptimizing = optimizingGameId === game.id;
                const isActive = activeGamingDns?.game_id === game.id;
                const livePing = gamePings[game.id];
                const optBadge = getOptimizationBadgeInfo(game.optimizationType, lang);

                return (
                  <div
                    key={game.id}
                    data-testid="gaming-game-card"
                    data-game-id={game.id}
                    data-optimization-type={game.optimizationType}
                    onClick={() => void handleOptimizeGame(game)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        void handleOptimizeGame(game);
                      }
                    }}
                    className={`group flex items-center justify-between gap-3 rounded-xl border p-3.5 text-start cursor-pointer transition-colors duration-100 ${
                      isActive
                        ? 'border-emerald-500 bg-[#14161B]'
                        : 'border-[#262A34] bg-[#14161B] hover:border-slate-600 hover:bg-[#1C1F26]'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span
                        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                          isActive
                            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400'
                            : 'border-[#262A34] bg-[#0B0C0F] text-slate-300 group-hover:text-emerald-400'
                        }`}
                      >
                        {isOptimizing ? (
                          <Loader2 size={17} strokeWidth={1.5} className="animate-spin text-emerald-400" />
                        ) : (
                          <IconComp size={17} strokeWidth={1.5} />
                        )}
                      </span>

                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="truncate text-sm font-semibold text-slate-100">
                            {game.name[lang] || game.shortName}
                          </span>
                          {isActive && (
                            <Check size={14} strokeWidth={2} className="shrink-0 text-emerald-400" />
                          )}
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                          <span
                            data-testid="gaming-optimization-badge"
                            className={`inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-semibold leading-none ${
                              optBadge.tone === 'cyan'
                                ? 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                                : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
                            }`}
                          >
                            {optBadge.label}
                          </span>
                          {!isAndroid && (
                            <span className="truncate text-slate-400">{game.launcher}</span>
                          )}
                          {isInstalled && (
                            <>
                              <span aria-hidden="true" className="text-slate-600">·</span>
                              <span className="text-emerald-400">{t(lang, 'gamingInstalledTag')}</span>
                            </>
                          )}
                          {!isAndroid && !isInstalled && isPinned && viewMode === 'all_games' && (
                            <>
                              <span aria-hidden="true" className="text-slate-600">·</span>
                              <span className="text-amber-400">{t(lang, 'gamingPinnedTag')}</span>
                            </>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <div className="text-end">
                        {isOptimizing ? (
                          <span className="text-[11px] font-medium text-emerald-400">
                            {t(lang, 'gamingOptimizingLabel')}
                          </span>
                        ) : typeof livePing === 'number' ? (
                          <span
                            dir="ltr"
                            className={`font-mono text-xs font-semibold tabular-nums ${getLatencyColorClass(
                              livePing
                            )}`}
                          >
                            {livePing} ms
                          </span>
                        ) : (
                          <span className="text-[11px] text-slate-500 group-hover:text-slate-300">
                            {t(lang, 'gamingClickToOptimize')}
                          </span>
                        )}
                      </div>

                      <button
                        type="button"
                        onClick={(e) => handleTogglePin(game.id, e)}
                        aria-label={
                          isPinned
                            ? t(lang, 'gamingUnpinGameAria', { name: game.shortName })
                            : t(lang, 'gamingPinGameAria', { name: game.shortName })
                        }
                        className={`inline-flex h-7 w-7 items-center justify-center rounded-md border transition-colors ${
                          isPinned
                            ? 'border-amber-500/35 bg-amber-500/10 text-amber-400'
                            : 'border-transparent text-slate-500 hover:border-[#262A34] hover:text-slate-200'
                        }`}
                      >
                        <Pin size={13} strokeWidth={1.5} />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {/* WireGuard Gaming Tunnel Section (Strictly Locked by Default Until Admin Toggles ON) */}
        <section className="border-t border-[#262A34] pt-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 min-w-0">
              {wgLockedByServer ? (
                <Lock size={16} strokeWidth={1.5} className="shrink-0 text-amber-400" />
              ) : (
                <Zap size={16} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
              )}
              <div className="min-w-0">
                <h2 className="text-sm font-bold text-slate-100">
                  {t(lang, 'gamingWgTabTitle')}
                </h2>
                <p className="text-xs text-slate-400">
                  {wgLockedByServer
                    ? t(lang, 'gamingWgLockedCardsDesc')
                    : t(lang, 'gamingWgUnlockedDesc')}
                </p>
              </div>
            </div>

            {wgLockedByServer ? (
              <span
                data-testid="gaming-wg-locked-badge"
                className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400"
              >
                <Lock size={13} strokeWidth={1.5} />
                <span>{t(lang, 'gamingWgLockedBadge')}</span>
              </span>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 rounded-lg border border-[#262A34] bg-[#14161B] p-0.5">
                  {GAME_SERVER_REGIONS.map((reg) => {
                    const active = selectedRegion === reg.id;
                    const ms = reg.id !== 'auto' ? regionPings[reg.id] : null;
                    return (
                      <button
                        key={reg.id}
                        type="button"
                        onClick={() => handleSelectRegion(reg.id)}
                        className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                          active
                            ? 'bg-[#1C1F26] text-emerald-400'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {reg.shortLabel[lang]}
                        {typeof ms === 'number' ? ` ${ms}ms` : ''}
                      </button>
                    );
                  })}
                </div>
                <button
                  type="button"
                  data-testid="gaming-wg-benchmark-btn"
                  disabled={wgBenchmarking || trialExpired}
                  onClick={() => void handleBenchmarkWireguard()}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
                >
                  {wgBenchmarking ? (
                    <Loader2 size={14} strokeWidth={1.5} className="animate-spin" />
                  ) : (
                    <Zap size={14} strokeWidth={1.5} />
                  )}
                  <span>
                    {wgBenchmarking
                      ? t(lang, 'gamingWgBenchmarkingBtn')
                      : t(lang, 'gamingWgBenchmarkBtn')}
                  </span>
                </button>
              </div>
            )}
          </div>

          {wgLockedByServer ? (
            <div
              data-testid="gaming-wg-locked"
              className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3"
            >
              {LOCKED_WG_REGIONS.map((item) => (
                <div
                  key={item.code}
                  className="flex items-center justify-between gap-3 rounded-xl border border-[#262A34] bg-[#14161B] px-3.5 py-3 opacity-75"
                >
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-slate-200">
                      {lang === 'fa' ? item.nameFa : item.nameEn}
                    </div>
                    <div className="mt-0.5 text-[11px] text-slate-500">
                      {lang === 'fa' ? item.regionFa : item.regionEn}
                    </div>
                  </div>
                  <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-medium text-slate-400">
                    <Lock size={12} strokeWidth={1.5} />
                    <span>{t(lang, 'gamingWgLockedAction')}</span>
                  </span>
                </div>
              ))}
            </div>
          ) : wgBenchmarks.length > 0 ? (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {wgBenchmarks.map((entry) => {
                const { node } = entry;
                const isConnectedNode = activeWgTunnel?.node_id === node.id;
                const isApplying = wgApplyingNodeId === node.id;
                return (
                  <div
                    key={node.id}
                    className={`flex items-center justify-between gap-3 rounded-xl border p-3.5 ${
                      isConnectedNode
                        ? 'border-emerald-500 bg-[#14161B]'
                        : 'border-[#262A34] bg-[#14161B]'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                        <span className="truncate">{node.name}</span>
                        <span className="font-mono text-[11px] text-slate-400" dir="ltr">
                          {node.region}
                        </span>
                      </div>
                      <div className="mt-1 flex items-center gap-2 font-mono text-[11px] tabular-nums text-slate-400" dir="ltr">
                        <span className={getLatencyColorClass(entry.latencyMs)}>
                          {typeof entry.latencyMs === 'number' ? `${entry.latencyMs} ms` : '—'}
                        </span>
                        <span>·</span>
                        <span>MTU {entry.recommendedMtu}</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        onClick={() => void handleCopyWgConf(node)}
                        className="rounded-lg border border-[#262A34] bg-[#1C1F26] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-slate-500"
                      >
                        <Copy size={13} strokeWidth={1.5} />
                      </button>
                      <button
                        type="button"
                        onClick={() => handleOpenWgQrModal(node)}
                        className="rounded-lg border border-[#262A34] bg-[#1C1F26] px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-slate-500"
                      >
                        <QrCode size={13} strokeWidth={1.5} />
                      </button>
                      <button
                        type="button"
                        disabled={isApplying}
                        onClick={() => void handleConnectWireguardNode(node)}
                        className="rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-white"
                      >
                        {isApplying ? '...' : isConnectedNode ? t(lang, 'statusConnected') : t(lang, 'connect')}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          ) : null}
        </section>

        {/* WireGuard QR Modal */}
        {qrModalData && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
            <div className="w-full max-w-sm rounded-xl border border-[#262A34] bg-[#14161B] p-5 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-bold text-slate-100">
                  {t(lang, 'gamingWgQrModalTitle')}
                </h3>
                <button
                  type="button"
                  onClick={() => setQrModalData(null)}
                  className="rounded-lg p-1 text-slate-400 hover:bg-[#1C1F26] hover:text-slate-100"
                >
                  <X size={16} strokeWidth={1.5} />
                </button>
              </div>
              {qrSvgData && (
                <div className="flex justify-center rounded-lg bg-white p-3">
                  <svg
                    width={qrSvgData.size}
                    height={qrSvgData.size}
                    viewBox={`0 0 ${qrSvgData.size} ${qrSvgData.size}`}
                    className="h-48 w-48"
                  >
                    <path d={qrSvgData.path} fill="#0B0C0F" />
                  </svg>
                </div>
              )}
              <div className="flex items-center justify-between text-xs text-slate-400 font-mono" dir="ltr">
                <span>{qrModalData.node.name}</span>
                <span>MTU {qrModalData.mtu}</span>
              </div>
              <button
                type="button"
                onClick={() => void handleCopyWgConf(qrModalData.node)}
                className="flex w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 py-2 text-xs font-semibold text-white"
              >
                <Copy size={14} strokeWidth={1.5} />
                <span>{t(lang, 'gamingWgCopyConfBtn')}</span>
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
