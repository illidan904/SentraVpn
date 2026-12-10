import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Cpu,
  ExternalLink,
  Gamepad2,
  Globe,
  Lock,
  MapPin,
  Play,
  Plus,
  Power,
  QrCode,
  Search,
  Shield,
  ShieldCheck,
  Square,
  Trash2,
  Wifi,
  X,
  Zap,
} from 'lucide-react';
import {
  GAMING_DNS_PROVIDERS,
  addCustomGamingDns,
  loadCustomGamingDns,
  removeCustomGamingDns,
} from '../data/gamingDns';
import {
  GAME_PROFILES,
  GAME_SERVER_REGIONS,
  getGameProfileById,
} from '../data/gameProfiles.js';
import {
  IRAN_ISP_PROFILES,
  getIranIspById,
  resolveCanonicalGamingDnsId,
} from '../../../shared/iranIsps.js';
import {
  analyzeGamingConnection,
  benchmarkWireguardGamingNodes,
  connectGamingDns,
  connectWireguardGamingNode,
  detectIpv6Support,
  disconnectGamingDns,
  disconnectWireguardGamingNode,
  probeDualHopLatency,
  probeGameServerRegions,
  resolveEffectiveSecondaryDns,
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
  fetchWireguardGamingNodes,
  isTauriRuntime,
} from '../services/api';
import { t } from '../i18n/translations';

const HYBRID_MODE_STORAGE_KEY = 'sentra_gaming_hybrid_mode_v1';
const ISP_OVERRIDE_STORAGE_KEY = 'sentra_gaming_isp_override_v1';
const TARGET_REGION_STORAGE_KEY = 'sentra_gaming_target_region_v1';

function getInitialHybridMode() {
  if (typeof localStorage === 'undefined') return false;
  try {
    return localStorage.getItem(HYBRID_MODE_STORAGE_KEY) === '1';
  } catch {
    return false;
  }
}

function getInitialIspOverride() {
  if (typeof localStorage === 'undefined') return 'auto';
  try {
    return localStorage.getItem(ISP_OVERRIDE_STORAGE_KEY) || 'auto';
  } catch {
    return 'auto';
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

function formatDnsStatusLabel(lang, status) {
  switch (status) {
    case 'passed':
      return t(lang, 'gamingStatusPassed');
    case 'blocked':
      return t(lang, 'gamingStatusBlocked');
    case 'timeout':
      return t(lang, 'gamingStatusTimeout');
    case 'udp_only':
      return t(lang, 'gamingStatusUdpOnly');
    default:
      return t(lang, 'gamingStatusPending');
  }
}

function statusBadgeStyle(status) {
  switch (status) {
    case 'passed':
      return 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300';
    case 'blocked':
      return 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300';
    case 'timeout':
      return 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300';
    case 'udp_only':
      return 'border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-300';
    default:
      return 'border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300';
  }
}

/**
 * @param {{
 *   lang: import('../i18n/translations').Language;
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
  const [selectedGameId, setSelectedGameId] = useState('valorant');
  const [selectedIspOverride, setSelectedIspOverride] = useState(getInitialIspOverride);
  const [selectedRegion, setSelectedRegion] = useState(getInitialTargetRegion);
  const [customProviders, setCustomProviders] = useState(() => loadCustomGamingDns());
  const [filterTab, setFilterTab] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [hybridMode, setHybridMode] = useState(getInitialHybridMode);

  // Access & 24h Trial Live Clock
  const [localGamingAccess, setLocalGamingAccess] = useState(gamingAccess);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  // DNS Scan state
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState({ completed: 0, total: 0 });
  const [scanResults, setScanResults] = useState([]);
  const [bestResult, setBestResult] = useState(null);
  const [fallbackResult, setFallbackResult] = useState(null);

  // Region RTT probe state
  const [regionPings, setRegionPings] = useState({});
  const [fastestRegionCode, setFastestRegionCode] = useState(null);
  const [probingRegions, setProbingRegions] = useState(false);

  // IPv6 & Live Sparkline / Dual-Hop Session Monitor
  const [ipv6Status, setIpv6Status] = useState({
    checked: false,
    supported: false,
    latencyMs: null,
  });
  const [dualHopLive, setDualHopLive] = useState(true);
  const [dualHopSample, setDualHopSample] = useState(null);
  const [pingHistory, setPingHistory] = useState([]);

  // WireGuard Gaming Tunnel state
  const [wgLockedByServer, setWgLockedByServer] = useState(!wgGamingEnabled);
  const [wgBenchmarking, setWgBenchmarking] = useState(false);
  const [wgBenchmarks, setWgBenchmarks] = useState([]);
  const [wgApplyingNodeId, setWgApplyingNodeId] = useState(null);
  const [activeWgTunnel, setActiveWgTunnel] = useState(null);
  const [qrModalData, setQrModalData] = useState(null);

  // Apply / Copy / Custom DNS
  const [applyingId, setApplyingId] = useState(null);
  const [disconnectingDns, setDisconnectingDns] = useState(false);
  const [copiedId, setCopiedId] = useState(null);
  const [customName, setCustomName] = useState('');
  const [customPrimary, setCustomPrimary] = useState('');
  const [customSecondary, setCustomSecondary] = useState('');
  const [customError, setCustomError] = useState('');

  const abortRef = useRef(null);
  const wgAbortRef = useRef(null);
  const isTauri = isTauriRuntime();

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

  // Tick every second while Free Trial is active so countdown stays live & locks automatically at 0
  useEffect(() => {
    if (!entitlement.isTrialActive) return;
    const timer = window.setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [entitlement.isTrialActive]);

  const allProviders = useMemo(
    () => [...customProviders, ...GAMING_DNS_PROVIDERS],
    [customProviders]
  );

  const selectedGame = useMemo(
    () => getGameProfileById(selectedGameId),
    [selectedGameId]
  );

  // Auto network-change / roaming ISP detection (Wi-Fi <-> Mobile Data + periodic refresh)
  const { ispInfo, ispLoading } = useNetworkRoaming({
    gameId: selectedGameId,
    ispOverride: selectedIspOverride,
    onIspChanged: (nextIsp, _prev, reason) => {
      const nextLabel = nextIsp?.isp_name || nextIsp?.id || t(lang, 'gamingIspUnknown');
      onPushLog?.('INFO', `[Roaming:${reason}] ISP switched -> ${nextLabel}`);
      onShowToast?.('info', t(lang, 'gamingRoamingUpdated', { isp: nextLabel }));
      void detectIpv6Support().then((v6) => {
        setIpv6Status({
          checked: true,
          supported: Boolean(v6?.supported),
          latencyMs: v6?.latencyMs ?? null,
        });
      });
    },
  });

  // Detect IPv6 dual-stack connectivity on mount
  useEffect(() => {
    let cancelled = false;
    void detectIpv6Support().then((v6) => {
      if (!cancelled) {
        setIpv6Status({
          checked: true,
          supported: Boolean(v6?.supported),
          latencyMs: v6?.latencyMs ?? null,
        });
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // Probe regional game server endpoints when game changes
  const runRegionProbes = useCallback(async (gameObj) => {
    setProbingRegions(true);
    try {
      const res = await probeGameServerRegions(gameObj);
      setRegionPings(res.pings || {});
      setFastestRegionCode(res.bestRegion || null);
    } finally {
      setProbingRegions(false);
    }
  }, []);

  useEffect(() => {
    void runRegionProbes(selectedGame);
  }, [selectedGame, runRegionProbes]);

  const hasActiveGamingSession = Boolean(activeGamingDns || activeWgTunnel);

  // Reset sparkline history when session ends
  useEffect(() => {
    if (!hasActiveGamingSession) {
      setPingHistory([]);
      setDualHopSample(null);
    }
  }, [hasActiveGamingSession]);

  // Live 15-Sample Ping & Packet Loss Sparkline + Dual-Hop Ticker (every 4s while Gaming session active)
  useEffect(() => {
    if (!hasActiveGamingSession || !dualHopLive) {
      return;
    }
    let cancelled = false;
    const runProbe = async () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      const sample = await probeDualHopLatency(selectedGame);
      if (!cancelled) {
        setDualHopSample(sample);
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
  }, [hasActiveGamingSession, dualHopLive, selectedGame]);

  // Cleanly restore Desktop OS DNS if window unloads while Gaming DNS TUN is active
  useEffect(() => {
    if (!isTauri || !activeGamingDns) return;
    const handleUnload = () => {
      void disconnectGamingDns();
    };
    window.addEventListener('beforeunload', handleUnload);
    return () => window.removeEventListener('beforeunload', handleUnload);
  }, [isTauri, activeGamingDns]);

  useEffect(() => {
    return () => {
      if (abortRef.current) {
        abortRef.current.abort();
        abortRef.current = null;
      }
      if (wgAbortRef.current) {
        wgAbortRef.current.abort();
        wgAbortRef.current = null;
      }
    };
  }, []);

  const activeIspProfile = useMemo(() => {
    if (selectedIspOverride !== 'auto') {
      return getIranIspById(selectedIspOverride);
    }
    if (ispInfo?.id) {
      return getIranIspById(ispInfo.id) || ispInfo;
    }
    return null;
  }, [selectedIspOverride, ispInfo]);

  const effectiveCarrierMtu = useMemo(
    () => resolveCarrierWgMtu(1320, activeIspProfile),
    [activeIspProfile]
  );

  const ispPresetDnsIdSet = useMemo(() => {
    const rawIds =
      activeIspProfile?.recommendedDns ||
      ispInfo?.recommendedDns ||
      [];
    const mapped = new Set();
    for (const raw of rawIds) {
      mapped.add(resolveCanonicalGamingDnsId(raw));
    }
    return mapped;
  }, [activeIspProfile, ispInfo]);

  const sparklineStats = useMemo(
    () => computePingSparklineStats(pingHistory, { maxSamples: 15, width: 260, height: 52, padding: 6 }),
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

  const handleChangeIspOverride = useCallback((nextId) => {
    setSelectedIspOverride(nextId);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(ISP_OVERRIDE_STORAGE_KEY, nextId);
      } catch {
        // ignore storage errors
      }
    }
  }, []);

  const handleSelectRegion = useCallback((nextRegion) => {
    setSelectedRegion(nextRegion);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(TARGET_REGION_STORAGE_KEY, nextRegion);
      } catch {
        // ignore storage errors
      }
    }
  }, []);

  const handleToggleHybrid = useCallback((nextVal) => {
    setHybridMode(nextVal);
    if (typeof localStorage !== 'undefined') {
      try {
        localStorage.setItem(HYBRID_MODE_STORAGE_KEY, nextVal ? '1' : '0');
      } catch {
        // ignore storage errors
      }
    }
  }, []);

  const handleStartScan = useCallback(async () => {
    if (scanning) {
      if (abortRef.current) {
        abortRef.current.abort();
      }
      return;
    }

    const controller = new AbortController();
    abortRef.current = controller;
    const targetProviders = allProviders;

    setScanning(true);
    setScanProgress({ completed: 0, total: targetProviders.length });
    setScanResults([]);
    setBestResult(null);
    setFallbackResult(null);
    onPushLog?.(
      'INFO',
      `[Gaming] Scanning ${targetProviders.length} DNS resolvers for ${selectedGame.shortName}...`
    );

    try {
      const finalRun = await analyzeGamingConnection(selectedGame, targetProviders, {
        signal: controller.signal,
        ipv6Supported: ipv6Status.supported,
        onProgress: (snap) => {
          setScanProgress({ completed: snap.completed, total: snap.total });
          setScanResults(snap.sortedResults);
          setBestResult(snap.bestProvider);
          setFallbackResult(snap.fallbackSecondaryProvider);
        },
      });

      if (!finalRun.cancelled) {
        setScanResults(finalRun.sortedResults);
        setBestResult(finalRun.bestProvider);
        setFallbackResult(finalRun.fallbackSecondaryProvider);

        if (finalRun.bestProvider) {
          const winner = finalRun.bestProvider;
          onPushLog?.(
            'INFO',
            `[Gaming] #1 Best Match: ${winner.provider.name} (${winner.gamePingMs}ms game ping).`
          );
          const telemetryIsp = activeIspProfile?.nameEn || ispInfo?.isp_name;
          if (telemetryIsp && typeof winner.gamePingMs === 'number') {
            void submitGamingDnsTelemetry({
              ispName: telemetryIsp,
              gameId: selectedGame.id,
              dnsId: winner.provider.id,
              pingMs: winner.gamePingMs,
            });
          }
        }
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
      setScanning(false);
    }
  }, [scanning, allProviders, selectedGame, ipv6Status.supported, activeIspProfile, ispInfo, onPushLog]);

  /**
   * Server-verified entitlement gate (`POST /api/gaming/activate-session`) before activating Gaming DNS.
   */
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

  const handleConnectProvider = useCallback(
    async (provider) => {
      if (entitlement.isTrialExpired) {
        onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
        return;
      }
      setApplyingId(provider.id);
      try {
        const permitted = await verifyGamingSessionEntitlement();
        if (!permitted) return;

        const resolvedSecondary = resolveEffectiveSecondaryDns(provider, scanResults);
        const activeState = await connectGamingDns({
          provider,
          secondaryDnsOverride: resolvedSecondary.secondaryDns,
          gameProfile: selectedGame,
          lang,
        });
        onChangeActiveGamingDns?.(activeState);
        onPushLog?.(
          'INFO',
          `[Gaming] Applied ${provider.name} (${provider.primary} / ${resolvedSecondary.secondaryDns || '-'})`
        );
        onShowToast?.('success', t(lang, 'gamingConnectedToast', { name: provider.name }));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        onPushLog?.('ERROR', `[Gaming] Apply failed: ${msg}`);
        onShowToast?.('error', msg);
      } finally {
        setApplyingId(null);
      }
    },
    [
      entitlement.isTrialExpired,
      verifyGamingSessionEntitlement,
      scanResults,
      selectedGame,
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
      onPushLog?.('INFO', '[Gaming] Default ISP DNS restored & cache flushed.');
      onShowToast?.('info', t(lang, 'gamingDisconnectedToast'));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onShowToast?.('error', msg);
    } finally {
      setDisconnectingDns(false);
    }
  }, [lang, onChangeActiveGamingDns, onPushLog, onShowToast]);

  // WireGuard Gaming Node Benchmark (strictly respects wg_gaming_enabled server lock)
  const handleBenchmarkWireguard = useCallback(async () => {
    if (wgLockedByServer) return;
    if (entitlement.isTrialExpired) {
      onShowToast?.('error', t(lang, 'gamingTrialExpiredTitle'));
      return;
    }
    if (wgAbortRef.current) {
      wgAbortRef.current.abort();
    }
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
        if (bench.bestNode) {
          onPushLog?.(
            'INFO',
            `[Gaming:WG] Best WireGuard node: ${bench.bestNode.node.name} (${bench.bestNode.node.region}, MTU ${bench.bestNode.recommendedMtu}).`
          );
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onShowToast?.('error', msg);
    } finally {
      if (wgAbortRef.current === controller) {
        wgAbortRef.current = null;
      }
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
    onPushLog,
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
          bestResult?.provider?.primary ||
          GAMING_DNS_PROVIDERS[0].primary;
        const chosenSecondary =
          activeGamingDns?.secondary_dns ||
          fallbackResult?.provider?.primary ||
          bestResult?.provider?.secondary ||
          GAMING_DNS_PROVIDERS[0].secondary;

        const res = await connectWireguardGamingNode({
          node,
          gameProfile: selectedGame,
          ispProfile: activeIspProfile,
          primaryDns: chosenPrimary,
          secondaryDns: chosenSecondary,
          bypassIranSites,
          platform: 'desktop',
        });
        setActiveWgTunnel(res.activeState);
        onPushLog?.(
          'INFO',
          `[Gaming:WG] Connected ${node.name} (${node.region}) MTU=${res.activeState.mtu}`
        );
        onShowToast?.(
          'success',
          t(lang, 'gamingWgConnectedToast', { name: node.name, mtu: res.activeState.mtu })
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        onShowToast?.('error', msg);
      } finally {
        setWgApplyingNodeId(null);
      }
    },
    [
      wgLockedByServer,
      entitlement.isTrialExpired,
      verifyGamingSessionEntitlement,
      activeGamingDns,
      bestResult,
      fallbackResult,
      selectedGame,
      activeIspProfile,
      bypassIranSites,
      lang,
      onPushLog,
      onShowToast,
    ]
  );

  const handleDisconnectWireguard = useCallback(async () => {
    try {
      await disconnectWireguardGamingNode();
      setActiveWgTunnel(null);
      onPushLog?.('INFO', '[Gaming:WG] WireGuard gaming tunnel disconnected.');
      onShowToast?.('info', t(lang, 'gamingWgDisconnectedToast'));
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    }
  }, [lang, onPushLog, onShowToast]);

  const handleCopyWgConf = useCallback(
    async (node) => {
      const chosenPrimary =
        activeGamingDns?.primary_dns ||
        bestResult?.provider?.primary ||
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
    [activeGamingDns, bestResult, activeIspProfile, lang, onShowToast]
  );

  const handleOpenWgQrModal = useCallback(
    (node) => {
      const chosenPrimary =
        activeGamingDns?.primary_dns ||
        bestResult?.provider?.primary ||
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
    [activeGamingDns, bestResult, activeIspProfile]
  );

  const handleCopyIps = useCallback(
    async (provider, secondaryOverride) => {
      const sec = secondaryOverride || provider.secondary || '';
      const text = sec ? `${provider.primary}\n${sec}` : provider.primary;
      try {
        await navigator.clipboard.writeText(text);
        setCopiedId(provider.id);
        onShowToast?.('success', t(lang, 'gamingIpsCopiedToast'));
        window.setTimeout(() => {
          setCopiedId((curr) => (curr === provider.id ? null : curr));
        }, 1600);
      } catch {
        onShowToast?.('error', 'Clipboard unavailable');
      }
    },
    [lang, onShowToast]
  );

  const handleCopyHybridConfig = useCallback(async () => {
    const chosenPrimary =
      activeGamingDns?.primary_dns ||
      bestResult?.provider?.primary ||
      GAMING_DNS_PROVIDERS[0].primary;
    const chosenSecondary =
      activeGamingDns?.secondary_dns ||
      fallbackResult?.provider?.primary ||
      bestResult?.provider?.secondary ||
      GAMING_DNS_PROVIDERS[0].secondary;

    try {
      const activeProviderObj =
        allProviders.find((p) => p.primary === chosenPrimary) || bestResult?.provider || null;
      const compiled = buildHybridGamingSingboxConfig({
        primaryDns: chosenPrimary,
        secondaryDns: chosenSecondary,
        ipv6Primary: ipv6Status.supported ? activeProviderObj?.ipv6Primary || null : null,
        bypassIranSites,
        gameProfile: selectedGame,
        outbounds,
        personalConfigs,
        ispProfile: activeIspProfile,
        platform: 'desktop',
      });
      await navigator.clipboard.writeText(JSON.stringify(compiled.config, null, 2));
      onShowToast?.('success', t(lang, 'gamingHybridCopiedToast'));
      onPushLog?.('INFO', `[Gaming] Copied Hybrid sing-box config for ${selectedGame.shortName}.`);
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    }
  }, [
    activeGamingDns,
    allProviders,
    bestResult,
    fallbackResult,
    ipv6Status.supported,
    bypassIranSites,
    selectedGame,
    outbounds,
    personalConfigs,
    activeIspProfile,
    lang,
    onShowToast,
    onPushLog,
  ]);

  const handleAddCustomSubmit = useCallback(
    (e) => {
      e.preventDefault();
      setCustomError('');
      const res = addCustomGamingDns({
        name: customName,
        primary: customPrimary,
        secondary: customSecondary,
        category: 'global-fast',
      });
      if (!res.ok) {
        if (res.error === 'INVALID_PRIMARY_IP') {
          setCustomError(t(lang, 'gamingCustomErrInvalidPrimary'));
        } else if (res.error === 'INVALID_SECONDARY_IP') {
          setCustomError(t(lang, 'gamingCustomErrInvalidSecondary'));
        } else {
          setCustomError(t(lang, 'gamingCustomErrDuplicate'));
        }
        return;
      }
      setCustomProviders(res.list);
      setCustomName('');
      setCustomPrimary('');
      setCustomSecondary('');
      onShowToast?.('success', t(lang, 'gamingCustomAddedToast', { name: res.provider.name }));
    },
    [customName, customPrimary, customSecondary, lang, onShowToast]
  );

  const handleDeleteCustom = useCallback((id) => {
    const next = removeCustomGamingDns(id);
    setCustomProviders(next);
    setScanResults((prev) => prev.filter((r) => r.provider.id !== id));
  }, []);

  // Merge scan results back onto the full provider list; highlight/prioritize ISP presets pre-scan
  const displayRows = useMemo(() => {
    const resultById = new Map(scanResults.map((r) => [r.provider.id, r]));
    const baseList =
      scanResults.length > 0
        ? [
            ...scanResults,
            ...allProviders
              .filter((p) => !resultById.has(p.id))
              .map((provider) => ({
                provider,
                dnsLatencyMs: null,
                gamePingMs: null,
                jitterMs: null,
                packetLossPct: 0,
                sanctionStatus: 'pending',
                score: Number.POSITIVE_INFINITY,
              })),
          ]
        : [
            ...allProviders
              .filter((p) => ispPresetDnsIdSet.has(p.id))
              .map((provider) => ({
                provider,
                dnsLatencyMs: null,
                gamePingMs: null,
                jitterMs: null,
                packetLossPct: 0,
                sanctionStatus: 'pending',
                score: Number.POSITIVE_INFINITY,
              })),
            ...allProviders
              .filter((p) => !ispPresetDnsIdSet.has(p.id))
              .map((provider) => ({
                provider,
                dnsLatencyMs: null,
                gamePingMs: null,
                jitterMs: null,
                packetLossPct: 0,
                sanctionStatus: 'pending',
                score: Number.POSITIVE_INFINITY,
              })),
          ];

    const q = searchQuery.trim().toLowerCase();
    return baseList.filter(({ provider }) => {
      if (filterTab === 'anti-sanction' && provider.category !== 'anti-sanction') return false;
      if (filterTab === 'gaming-pro' && provider.category !== 'gaming-pro') return false;
      if (
        filterTab === 'dns-jumper' &&
        provider.sourceTag !== 'DNS Jumper' &&
        provider.category !== 'global-fast' &&
        provider.category !== 'security-family'
      ) {
        return false;
      }
      if (filterTab === 'custom' && !provider.isCustom) return false;
      if (!q) return true;
      return (
        provider.name.toLowerCase().includes(q) ||
        provider.primary.includes(q) ||
        (provider.secondary && provider.secondary.includes(q)) ||
        provider.sourceTag.toLowerCase().includes(q)
      );
    });
  }, [scanResults, allProviders, ispPresetDnsIdSet, filterTab, searchQuery]);

  const counts = useMemo(
    () => ({
      all: allProviders.length,
      antiSanction: allProviders.filter((p) => p.category === 'anti-sanction').length,
      gamingPro: allProviders.filter((p) => p.category === 'gaming-pro').length,
      dnsJumper: allProviders.filter((p) => p.sourceTag === 'DNS Jumper').length,
      custom: customProviders.length,
    }),
    [allProviders, customProviders]
  );

  // Resolve ISP recommended provider from backend telemetry, selected ISP presets, or curated fallback
  const recommendedIspEntry = useMemo(() => {
    const rec = ispInfo?.recommended_dns;
    if (rec?.dns_id) {
      const resolvedId = resolveCanonicalGamingDnsId(rec.dns_id);
      const matched = allProviders.find((p) => p.id === resolvedId);
      if (matched) {
        return {
          provider: matched,
          avgPingMs: typeof rec.avg_ping_ms === 'number' ? rec.avg_ping_ms : null,
          sampleCount: typeof rec.success_count === 'number' ? rec.success_count : 0,
        };
      }
    }
    const presetIds = activeIspProfile?.recommendedDns || [];
    for (const rawId of presetIds) {
      const matched = allProviders.find((p) => p.id === resolveCanonicalGamingDnsId(rawId));
      if (matched) {
        return { provider: matched, avgPingMs: null, sampleCount: 0 };
      }
    }
    return {
      provider: allProviders.find((p) => p.id === 'radar_game') || GAMING_DNS_PROVIDERS[0],
      avgPingMs: null,
      sampleCount: 0,
    };
  }, [ispInfo, activeIspProfile, allProviders]);

  const detectedIspDisplay = activeIspProfile
    ? lang === 'fa'
      ? activeIspProfile.nameFa
      : activeIspProfile.nameEn
    : ispInfo?.isp_name || t(lang, 'gamingIspUnknown');

  const progressPct =
    scanProgress.total > 0
      ? Math.min(100, Math.round((scanProgress.completed / scanProgress.total) * 100))
      : 0;

  const bestWgNode = wgBenchmarks.find((b) => b.reachable) || wgBenchmarks[0] || null;
  const trialExpired = entitlement.isTrialExpired;

  const accessBadgeText = useMemo(() => {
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

  return (
    <div
      data-testid="gaming-view"
      className="flex-1 overflow-y-auto px-4 py-5 pb-24 md:px-6 md:py-6 md:pb-8"
    >
      <div className="mx-auto max-w-6xl space-y-4">
        {/* Header Row + Access Tier / Trial Countdown + IPv6 + Detected ISP */}
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-[#00F5D4]/20 pb-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <Gamepad2 size={20} className="shrink-0 sentra-gaming-accent-text text-emerald-500" />
              <h1 className="text-lg font-bold tracking-tight text-slate-900 dark:text-white">
                {t(lang, 'gamingTitle')}
              </h1>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {t(lang, 'gamingSubtitle')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div
              data-testid="gaming-access-badge"
              className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-semibold tabular-nums ${
                entitlement.isProOrFlow || entitlement.isPaidGamingDns
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : entitlement.isTrialExpired
                  ? 'border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                  : entitlement.isTrialActive
                  ? 'border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                  : 'border-sky-500/35 bg-sky-500/10 text-sky-700 dark:text-sky-300'
              }`}
            >
              {entitlement.isTrialActive || entitlement.isTrialUnstarted ? (
                <Clock size={13} className="shrink-0" />
              ) : entitlement.isTrialExpired ? (
                <Lock size={13} className="shrink-0" />
              ) : (
                <ShieldCheck size={13} className="shrink-0" />
              )}
              <span>{accessBadgeText}</span>
            </div>

            <div
              data-testid="gaming-ipv6-badge"
              className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-2 text-[11px] font-semibold ${
                ipv6Status.supported
                  ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                  : 'border-slate-200 dark:border-slate-700/90 bg-white dark:bg-[#0D1628] text-slate-500 dark:text-slate-400'
              }`}
            >
              <span>
                {ipv6Status.checked
                  ? ipv6Status.supported
                    ? t(lang, 'gamingIpv6Active')
                    : t(lang, 'gamingIpv6Unavailable')
                  : 'IPv6...'}
              </span>
              {ipv6Status.supported && typeof ipv6Status.latencyMs === 'number' ? (
                <span className="font-mono tabular-nums" dir="ltr">
                  {ipv6Status.latencyMs}ms
                </span>
              ) : null}
            </div>

            <div
              data-testid="gaming-isp-badge"
              className="flex items-center gap-2 rounded-lg border border-slate-200 dark:border-slate-700/90 bg-white dark:bg-[#0D1628] px-3 py-2 text-xs"
            >
              <Globe size={14} className="shrink-0 text-emerald-500" />
              <span className="text-slate-500 dark:text-slate-400">
                {t(lang, 'gamingDetectedIsp')}:
              </span>
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {ispLoading ? '...' : detectedIspDisplay}
              </span>
              {ispInfo?.asn ? (
                <span className="font-mono text-[11px] tabular-nums text-slate-400" dir="ltr">
                  AS{ispInfo.asn}
                </span>
              ) : null}
            </div>
          </div>
        </div>

        {/* 24h Free Trial Expired Paywall Banner (80,000 Toman Gaming DNS Plan) */}
        {trialExpired && (
          <div
            data-testid="gaming-trial-expired-card"
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/45 bg-amber-500/[0.08] px-4 py-3.5"
          >
            <div className="min-w-0 flex-1 space-y-1">
              <div className="flex flex-wrap items-center gap-2 text-xs font-bold text-amber-800 dark:text-amber-300">
                <Lock size={15} className="shrink-0" />
                <span>{t(lang, 'gamingTrialExpiredTitle')}</span>
                <span className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] tabular-nums">
                  {t(lang, 'gamingUpgradePriceLabel')}
                </span>
              </div>
              <p className="text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                {t(lang, 'gamingTrialExpiredDesc')}
              </p>
            </div>
            <a
              href={telegramBuyGamingDnsUrl}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="gaming-upgrade-telegram-link"
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors duration-75"
            >
              <span>{t(lang, 'gamingUpgradeCta')}</span>
              <ExternalLink size={13} />
            </a>
          </div>
        )}

        {/* Active Gaming Session Banner + Real-Time 15-Sample Ping & Packet Loss Sparkline Graph */}
        {hasActiveGamingSession && (
          <div
            data-testid="gaming-active-banner"
            className="rounded-xl border border-emerald-500/40 bg-emerald-500/[0.07] px-4 py-3.5 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2 text-xs font-bold text-emerald-700 dark:text-emerald-300">
                  <ShieldCheck size={16} className="shrink-0" />
                  <span>
                    {activeWgTunnel
                      ? `${t(lang, 'gamingWgActiveLabel')}: ${activeWgTunnel.node_name} (${activeWgTunnel.region})`
                      : `${t(lang, 'gamingActiveBannerTitle')}: ${activeGamingDns.provider_name}`}
                  </span>
                  <span className="rounded border border-emerald-500/35 px-1.5 py-0.5 font-mono text-[10px] uppercase">
                    {activeWgTunnel
                      ? `WG · MTU ${activeWgTunnel.mtu}`
                      : activeGamingDns?.apply_mode === 'web_guide'
                      ? 'WEB'
                      : 'TUN'}
                  </span>
                </div>

                {activeGamingDns && (
                  <div
                    className="flex flex-wrap items-center gap-3 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-200"
                    dir="ltr"
                  >
                    <span>Primary: {activeGamingDns.primary_dns}</span>
                    {activeGamingDns.secondary_dns ? (
                      <span>Secondary: {activeGamingDns.secondary_dns}</span>
                    ) : null}
                    <span className="font-sans text-[11px] text-slate-500 dark:text-slate-400">
                      ({activeGamingDns.game_name})
                    </span>
                  </div>
                )}

                {activeWgTunnel && (
                  <div
                    className="flex flex-wrap items-center gap-3 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-200"
                    dir="ltr"
                  >
                    <span>Endpoint: {activeWgTunnel.endpoint}</span>
                    <span>MTU: {activeWgTunnel.mtu}</span>
                  </div>
                )}

                <div className="text-[11px] text-slate-600 dark:text-slate-300">
                  {isTauri ? (
                    <span>{t(lang, 'gamingDnsFlushNote')}</span>
                  ) : (
                    <>
                      <span className="font-semibold">{t(lang, 'gamingWebOsGuideTitle')}: </span>
                      {t(lang, 'gamingWebOsGuideSteps')}
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                {activeWgTunnel && (
                  <button
                    type="button"
                    data-testid="gaming-wg-disconnect-btn"
                    onClick={() => void handleDisconnectWireguard()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 transition-colors duration-75"
                  >
                    <Power size={14} />
                    <span>{t(lang, 'gamingWgDisconnectBtn')}</span>
                  </button>
                )}
                {activeGamingDns && (
                  <button
                    type="button"
                    data-testid="gaming-disconnect-btn"
                    disabled={disconnectingDns}
                    onClick={() => void handleDisconnectGamingDns()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-700 dark:text-rose-300 hover:bg-rose-500/20 transition-colors duration-75 disabled:opacity-50"
                  >
                    <Power size={14} />
                    <span>{t(lang, 'gamingDisconnectBtn')}</span>
                  </button>
                )}
              </div>
            </div>

            {/* Live 15-Sample Ping & Packet Loss Sparkline + Dual-Hop Diagnostic */}
            <div
              data-testid="gaming-sparkline-card"
              className="grid grid-cols-1 gap-3 border-t border-emerald-500/25 pt-3 md:grid-cols-12 md:items-center"
            >
              <div className="md:col-span-5 flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between text-[11px] font-semibold text-slate-700 dark:text-slate-200">
                    <span className="inline-flex items-center gap-1.5">
                      <Activity size={13} className="text-emerald-500" />
                      <span>{t(lang, 'gamingSparklineTitle')}</span>
                    </span>
                    <span className="font-mono text-[10px] tabular-nums text-slate-500 dark:text-slate-400">
                      {t(lang, 'gamingSparklineSamples', { count: sparklineStats.samples.length })}
                    </span>
                  </div>
                  <svg
                    data-testid="gaming-ping-sparkline"
                    viewBox="0 0 260 52"
                    className="mt-1.5 h-13 w-full rounded border border-slate-200/80 dark:border-slate-700/80 bg-white/80 dark:bg-[#09101E]/85"
                    role="img"
                    aria-label={t(lang, 'gamingSparklineTitle')}
                  >
                    <line
                      x1="6"
                      y1="26"
                      x2="254"
                      y2="26"
                      stroke="currentColor"
                      strokeDasharray="3 3"
                      className="text-slate-200 dark:text-slate-800"
                      strokeWidth="1"
                    />
                    {sparklineStats.polyline && (
                      <polyline
                        fill="none"
                        stroke="currentColor"
                        strokeWidth="2"
                        strokeLinecap="round"
                        strokeLinejoin="round"
                        className="text-emerald-500"
                        points={sparklineStats.polyline}
                      />
                    )}
                    {sparklineStats.points.map((pt) => (
                      <circle
                        key={pt.index}
                        cx={pt.x}
                        cy={pt.y}
                        r={pt.dropped ? 2.6 : 2.1}
                        className={
                          pt.dropped
                            ? 'fill-rose-500'
                            : typeof pt.ms === 'number' && pt.ms > 165
                            ? 'fill-amber-500'
                            : 'fill-emerald-500'
                        }
                      />
                    ))}
                  </svg>
                </div>
              </div>

              <div className="md:col-span-4 grid grid-cols-3 gap-2 text-center">
                <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white/80 dark:bg-[#09101E]/80 px-2 py-1.5">
                  <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingSparklineAvg')}
                  </div>
                  <div
                    data-testid="sparkline-avg-ms"
                    className={`mt-0.5 font-mono text-xs font-bold tabular-nums ${getLatencyColorClass(
                      sparklineStats.avgMs
                    )}`}
                    dir="ltr"
                  >
                    {sparklineStats.avgMs !== null ? `${sparklineStats.avgMs} ms` : '—'}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white/80 dark:bg-[#09101E]/80 px-2 py-1.5">
                  <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingSparklineJitter')}
                  </div>
                  <div
                    data-testid="sparkline-jitter-ms"
                    className="mt-0.5 font-mono text-xs font-bold tabular-nums text-slate-800 dark:text-slate-100"
                    dir="ltr"
                  >
                    {sparklineStats.jitterMs !== null ? `${sparklineStats.jitterMs} ms` : '—'}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/80 bg-white/80 dark:bg-[#09101E]/80 px-2 py-1.5">
                  <div className="text-[10px] font-medium text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingSparklineLoss')}
                  </div>
                  <div
                    data-testid="sparkline-loss-pct"
                    className={`mt-0.5 font-mono text-xs font-bold tabular-nums ${
                      sparklineStats.packetLossPct > 0
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-emerald-600 dark:text-emerald-400'
                    }`}
                    dir="ltr"
                  >
                    {sparklineStats.packetLossPct}%
                  </div>
                </div>
              </div>

              <div
                data-testid="gaming-dual-hop-ticker"
                className="md:col-span-3 flex flex-col items-end justify-between gap-1.5 text-[11px]"
              >
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <span className="text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingDualHopLocalEdge')}:{' '}
                    <strong
                      data-testid="dual-hop-local-ms"
                      className={`font-mono tabular-nums ${getLatencyColorClass(
                        dualHopSample?.localEdgeMs ?? null
                      )}`}
                      dir="ltr"
                    >
                      {typeof dualHopSample?.localEdgeMs === 'number'
                        ? `${dualHopSample.localEdgeMs} ms`
                        : '—'}
                    </strong>
                  </span>
                  <span className="text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingDualHopGameTarget')}:{' '}
                    <strong
                      data-testid="dual-hop-game-ms"
                      className={`font-mono tabular-nums ${getLatencyColorClass(
                        dualHopSample?.gameEndpointMs ?? null
                      )}`}
                      dir="ltr"
                    >
                      {typeof dualHopSample?.gameEndpointMs === 'number'
                        ? `${dualHopSample.gameEndpointMs} ms`
                        : '—'}
                    </strong>
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  {dualHopSample && (
                    <span
                      className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                        dualHopSample.bottleneck === 'healthy'
                          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                          : dualHopSample.bottleneck === 'local'
                          ? 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                          : 'border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      }`}
                    >
                      {dualHopSample.bottleneck === 'healthy'
                        ? t(lang, 'gamingDualHopHealthy')
                        : dualHopSample.bottleneck === 'local'
                        ? t(lang, 'gamingDualHopLocalJitter')
                        : dualHopSample.bottleneck === 'game'
                        ? t(lang, 'gamingDualHopGameLag')
                        : t(lang, 'gamingDualHopOffline')}
                    </span>
                  )}
                  <button
                    type="button"
                    data-testid="dual-hop-toggle-btn"
                    onClick={() => setDualHopLive((prev) => !prev)}
                    className="rounded border border-slate-300 dark:border-slate-700 bg-white/80 dark:bg-slate-900/80 px-2 py-0.5 text-[10px] font-semibold text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    {dualHopLive ? t(lang, 'gamingDualHopPause') : t(lang, 'gamingDualHopResume')}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Control Bar: Game, Operator, Target Region, Process Split-Tunneling + ISP Rec + Hybrid */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
          {/* Left: Game + ISP Selector + Target Region + Scan Launcher */}
          <div className="sentra-gaming-card lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F] p-4 space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-12 sm:items-end">
              <div className="sm:col-span-5">
                <label
                  htmlFor="gaming-game-select"
                  className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400"
                >
                  {t(lang, 'gamingGameSelectLabel')}
                </label>
                <select
                  id="gaming-game-select"
                  data-testid="gaming-game-select"
                  value={selectedGameId}
                  onChange={(e) => setSelectedGameId(e.target.value)}
                  disabled={scanning}
                  className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] px-3 py-2 text-xs font-semibold text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                >
                  {GAME_PROFILES.map((gp) => (
                    <option key={gp.id} value={gp.id}>
                      {gp.name[lang] || gp.name.en} — {gp.regionTag[lang] || gp.regionTag.en}
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-4">
                <label
                  htmlFor="gaming-isp-select"
                  className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400"
                >
                  {t(lang, 'gamingIspSelectLabel')}
                </label>
                <select
                  id="gaming-isp-select"
                  data-testid="gaming-isp-select"
                  value={selectedIspOverride}
                  onChange={(e) => handleChangeIspOverride(e.target.value)}
                  disabled={scanning}
                  className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] px-3 py-2 text-xs font-semibold text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
                >
                  <option value="auto">
                    {t(lang, 'gamingIspAutoOption', {
                      isp: ispInfo?.isp_name || t(lang, 'gamingIspUnknown'),
                    })}
                  </option>
                  {IRAN_ISP_PROFILES.map((isp) => (
                    <option key={isp.id} value={isp.id}>
                      {lang === 'fa' ? isp.nameFa : isp.nameEn} (AS{isp.asns[0]})
                    </option>
                  ))}
                </select>
              </div>

              <div className="sm:col-span-3">
                <button
                  type="button"
                  data-testid="gaming-analyze-btn"
                  onClick={() => void handleStartScan()}
                  className={`inline-flex w-full items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold whitespace-nowrap transition-colors duration-75 ${
                    scanning
                      ? 'border border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300 hover:bg-rose-500/25'
                      : 'sentra-gaming-cta bg-emerald-600 text-white hover:bg-emerald-500'
                  }`}
                >
                  {scanning ? (
                    <>
                      <Square size={14} />
                      <span>
                        {scanProgress.completed}/{scanProgress.total} · {t(lang, 'gamingStopScanBtn')}
                      </span>
                    </>
                  ) : (
                    <>
                      <Play size={14} />
                      <span>{t(lang, 'gamingAnalyzeBtn')}</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Target Server Region Selector with live RTT */}
            <div className="space-y-1.5 border-t border-slate-200/80 dark:border-slate-800 pt-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <MapPin size={12} className="text-emerald-500" />
                  <span>{t(lang, 'gamingRegionLabel')}</span>
                </span>
                <button
                  type="button"
                  data-testid="gaming-region-ping-btn"
                  disabled={probingRegions}
                  onClick={() => void runRegionProbes(selectedGame)}
                  className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 hover:underline disabled:opacity-50"
                >
                  {probingRegions ? '...' : t(lang, 'gamingRegionPingBtn')}
                </button>
              </div>

              <div
                data-testid="gaming-region-selector"
                className="grid grid-cols-2 gap-1.5 sm:grid-cols-5"
              >
                {GAME_SERVER_REGIONS.map((reg) => {
                  const active = selectedRegion === reg.id;
                  const rtt = reg.id === 'auto'
                    ? fastestRegionCode
                      ? regionPings[fastestRegionCode]
                      : null
                    : regionPings[reg.id];
                  const isFastest = reg.id !== 'auto' && fastestRegionCode === reg.id;

                  return (
                    <button
                      key={reg.id}
                      type="button"
                      data-testid={`gaming-region-${reg.id}`}
                      onClick={() => handleSelectRegion(reg.id)}
                      className={`flex flex-col items-start rounded-lg border px-2.5 py-1.5 text-start transition-colors duration-75 ${
                        active
                          ? 'border-emerald-500/50 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                          : 'border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-[#09101E] text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      <div className="flex w-full items-center justify-between gap-1 text-[11px] font-semibold">
                        <span className="truncate">{reg.shortLabel[lang] || reg.shortLabel.en}</span>
                        {isFastest && (
                          <span className="text-[9px] font-bold text-emerald-600 dark:text-emerald-400">
                            ★
                          </span>
                        )}
                      </div>
                      <span
                        className={`mt-0.5 font-mono text-[10px] tabular-nums ${getLatencyColorClass(
                          rtt
                        )}`}
                        dir="ltr"
                      >
                        {typeof rtt === 'number' ? `${rtt} ms` : reg.id === 'auto' ? 'AUTO' : '—'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Process-Name Split Tunneling & Scan Metadata */}
            <div
              data-testid="gaming-process-split-info"
              className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/80 dark:border-slate-800 pt-2 text-[11px] text-slate-500 dark:text-slate-400"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <Cpu size={13} className="shrink-0 text-emerald-500" />
                <span className="font-semibold text-slate-700 dark:text-slate-300">
                  {t(lang, 'gamingProcessSplitLabel')}:
                </span>
                <span className="font-mono text-[10px] text-slate-600 dark:text-slate-400" dir="ltr">
                  {(selectedGame.processNames || []).slice(0, 3).join(', ')}
                  {(selectedGame.processNames || []).length > 3
                    ? ` +${selectedGame.processNames.length - 3}`
                    : ''}
                </span>
              </div>
              <span className="font-mono tabular-nums">
                {scanProgress.total > 0
                  ? `${scanProgress.completed}/${scanProgress.total} (${progressPct}%)`
                  : `${allProviders.length} DNS`}
              </span>
            </div>

            {scanProgress.total > 0 && (
              <div className="h-1.5 w-full overflow-hidden rounded-sm bg-slate-100 dark:bg-slate-800">
                <div
                  className="h-full bg-emerald-500 transition-none"
                  style={{ width: `${progressPct}%` }}
                />
              </div>
            )}

            {/* #1 Best Match Banner */}
            {bestResult && (
              <div
                data-testid="gaming-best-match-card"
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-500/35 bg-emerald-500/[0.07] px-3 py-2.5"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <Zap size={14} className="shrink-0 text-emerald-500" />
                    <span className="text-[11px] font-bold text-emerald-700 dark:text-emerald-300">
                      {t(lang, 'gamingBestMatchBadge')}
                    </span>
                    {fallbackResult && (
                      <span className="rounded border border-slate-300 dark:border-slate-700 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:text-slate-300">
                        {t(lang, 'gamingAutoFallbackTag', { name: fallbackResult.provider.name })}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-3 text-xs">
                    <span className="font-bold text-slate-900 dark:text-white">
                      {bestResult.provider.name}
                    </span>
                    <span
                      className="font-mono tabular-nums text-slate-600 dark:text-slate-300"
                      dir="ltr"
                    >
                      {bestResult.provider.primary}
                      {fallbackResult
                        ? ` / ${fallbackResult.provider.primary}`
                        : bestResult.provider.secondary
                        ? ` / ${bestResult.provider.secondary}`
                        : ''}
                    </span>
                    <span className="font-mono font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                      {bestResult.gamePingMs} ms
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={trialExpired || applyingId === bestResult.provider.id}
                  onClick={() => void handleConnectProvider(bestResult.provider)}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors duration-75 disabled:opacity-50"
                >
                  {trialExpired
                    ? t(lang, 'gamingLockedConnectBtn')
                    : applyingId === bestResult.provider.id
                    ? t(lang, 'gamingConnectingBtn')
                    : t(lang, 'gamingConnectBtn')}
                </button>
              </div>
            )}
          </div>

          {/* Right: Recommended for Your ISP + Hybrid Gaming Mode */}
          <div className="lg:col-span-5 flex flex-col gap-3">
            {/* Recommended for Your ISP Card */}
            <div
              data-testid="gaming-recommended-isp-card"
              className="sentra-gaming-card rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F] p-3.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <Wifi size={14} className="text-emerald-500" />
                  <span>{t(lang, 'gamingRecommendedForIsp')}</span>
                </div>
                <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  {recommendedIspEntry.sampleCount > 0
                    ? t(lang, 'gamingTelemetrySamples', { count: recommendedIspEntry.sampleCount })
                    : t(lang, 'gamingDefaultHint')}
                </span>
              </div>

              <div className="mt-2 flex items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="truncate text-sm font-bold text-slate-900 dark:text-white">
                    {recommendedIspEntry.provider.name}
                  </div>
                  <div
                    className="mt-0.5 flex flex-wrap items-center gap-2 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400"
                    dir="ltr"
                  >
                    <span>{recommendedIspEntry.provider.primary}</span>
                    {recommendedIspEntry.avgPingMs !== null && (
                      <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                        ~{recommendedIspEntry.avgPingMs} ms
                      </span>
                    )}
                    {activeIspProfile?.tuning && (
                      <span className="rounded border border-slate-200 dark:border-slate-700 px-1.5 py-0.5 font-sans text-[10px] text-slate-500 dark:text-slate-300">
                        {activeIspProfile.tuning.tlsFragment ? 'TLS-Frag ON' : 'Clean Handshake'}
                      </span>
                    )}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={trialExpired || applyingId === recommendedIspEntry.provider.id}
                  onClick={() => void handleConnectProvider(recommendedIspEntry.provider)}
                  className="shrink-0 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 transition-colors duration-75 disabled:opacity-50"
                >
                  {trialExpired ? <Lock size={13} /> : t(lang, 'gamingConnectBtn')}
                </button>
              </div>
            </div>

            {/* Hybrid Gaming Mode Toggle Card */}
            <div className="sentra-gaming-card rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F] p-3.5 space-y-2.5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="text-xs font-bold text-slate-900 dark:text-white">
                    {t(lang, 'gamingHybridToggleTitle')}
                  </div>
                  <p className="mt-0.5 text-[11px] leading-snug text-slate-500 dark:text-slate-400">
                    {t(lang, 'gamingHybridToggleDesc')}
                  </p>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={hybridMode}
                  data-testid="gaming-hybrid-toggle"
                  onClick={() => handleToggleHybrid(!hybridMode)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded border transition-colors duration-75 ${
                    hybridMode
                      ? 'border-emerald-500 bg-emerald-600'
                      : 'border-slate-300 dark:border-slate-700 bg-slate-200 dark:bg-slate-800'
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 rounded-sm bg-white transition-none ${
                      hybridMode
                        ? 'translate-x-4 rtl:-translate-x-4'
                        : 'translate-x-0.5 rtl:-translate-x-0.5'
                    }`}
                  />
                </button>
              </div>

              {hybridMode && (
                <div
                  data-testid="gaming-hybrid-routes"
                  className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 dark:border-slate-800 pt-2"
                >
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    <span className="rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
                      {t(lang, 'gamingHybridRouteDirect')}
                    </span>
                    <span className="rounded border border-sky-500/35 bg-sky-500/10 px-2 py-0.5 font-medium text-sky-700 dark:text-sky-300">
                      {t(lang, 'gamingHybridRouteTunnel')}
                    </span>
                  </div>
                  <button
                    type="button"
                    data-testid="gaming-hybrid-export-btn"
                    onClick={() => void handleCopyHybridConfig()}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-800 px-2.5 py-1 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors duration-75"
                  >
                    <Copy size={12} />
                    <span>{t(lang, 'gamingHybridExportBtn')}</span>
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* Dedicated WireGuard Gaming Tunnel Section (Admin-Controlled Lock/Unlock) */}
        <div
          data-testid="gaming-wg-section"
          className="sentra-gaming-card rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F] p-4 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                {wgLockedByServer ? (
                  <Lock size={15} className="shrink-0 text-violet-400" />
                ) : (
                  <Shield size={15} className="shrink-0 sentra-gaming-accent-text text-emerald-500" />
                )}
                <h2 className="text-xs font-bold text-slate-900 dark:text-white">
                  {t(lang, 'gamingWgTabTitle')}
                </h2>
                <span
                  data-testid="gaming-wg-lock-status"
                  className={`rounded border px-2 py-0.5 text-[10px] font-semibold ${
                    wgLockedByServer
                      ? 'sentra-gaming-violet-accent border-violet-500/35 bg-violet-500/12 text-violet-700 dark:text-violet-300'
                      : 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 font-mono'
                  }`}
                >
                  {wgLockedByServer
                    ? t(lang, 'gamingWgLockedBadge')
                    : `MTU ${effectiveCarrierMtu}`}
                </span>
              </div>
              <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                {wgLockedByServer
                  ? t(lang, 'gamingWgLockedCardsDesc')
                  : t(lang, 'gamingWgUnlockedDesc')}
              </p>
            </div>

            {!wgLockedByServer && (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  data-testid="gaming-wg-benchmark-btn"
                  disabled={wgBenchmarking || trialExpired}
                  onClick={() => void handleBenchmarkWireguard()}
                  className="sentra-gaming-inset inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-[#0B0F1A] px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap transition-colors duration-75 disabled:opacity-50"
                >
                  <Zap size={13} className="sentra-gaming-accent-text text-emerald-500" />
                  <span>
                    {wgBenchmarking
                      ? t(lang, 'gamingWgBenchmarkingBtn')
                      : t(lang, 'gamingWgBenchmarkBtn')}
                  </span>
                </button>

                {bestWgNode && (
                  <button
                    type="button"
                    data-testid="gaming-wg-connect-best-btn"
                    disabled={trialExpired || wgApplyingNodeId === bestWgNode.node.id}
                    onClick={() => void handleConnectWireguardNode(bestWgNode.node)}
                    className="sentra-gaming-cta inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 whitespace-nowrap transition-colors duration-75 disabled:opacity-50"
                  >
                    <Play size={13} />
                    <span>{t(lang, 'gamingWgConnectBestBtn')}</span>
                  </button>
                )}
              </div>
            )}
          </div>

          {/* Locked WireGuard Server Preview Cards (Bahrain, Dubai, Frankfurt, Istanbul) — Zero secrets exposed */}
          {wgLockedByServer && (
            <div
              data-testid="gaming-wg-locked-cards"
              className="grid grid-cols-1 gap-2.5 border-t border-slate-200/80 dark:border-[#00F5D4]/15 pt-3 sm:grid-cols-2 lg:grid-cols-4"
            >
              {[
                { id: 'bahrain', flag: '🇧🇭', nameEn: 'Bahrain', nameFa: 'بحرین', route: 'MENA · ME-South' },
                { id: 'dubai', flag: '🇦🇪', nameEn: 'Dubai', nameFa: 'دبی (امارات)', route: 'MENA · Gulf' },
                { id: 'frankfurt', flag: '🇩🇪', nameEn: 'Frankfurt', nameFa: 'فرانکفورت (آلمان)', route: 'EU-Central' },
                { id: 'istanbul', flag: '🇹🇷', nameEn: 'Istanbul', nameFa: 'استانبول (ترکیه)', route: 'TR · EU-East' },
              ].map((srv) => (
                <div
                  key={srv.id}
                  data-testid={`gaming-wg-locked-card-${srv.id}`}
                  className="sentra-gaming-inset flex flex-col justify-between gap-2.5 rounded-xl border border-slate-200/80 dark:border-[#8B5CF6]/25 bg-slate-50/70 dark:bg-[#0B0F1A] p-3 opacity-90"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-xs font-bold text-slate-900 dark:text-white">
                        <span aria-hidden="true">{srv.flag}</span>
                        <span className="truncate">{lang === 'fa' ? srv.nameFa : srv.nameEn}</span>
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-slate-500 dark:text-slate-400" dir="ltr">
                        {srv.route} · MTU {effectiveCarrierMtu}
                      </div>
                    </div>
                    <Lock size={14} className="shrink-0 text-violet-400" />
                  </div>

                  <div className="flex items-center justify-between gap-2 border-t border-slate-200/70 dark:border-slate-800/80 pt-2">
                    <span className="text-[10px] font-semibold text-violet-600 dark:text-violet-300">
                      {t(lang, 'gamingWgLockedBadge')}
                    </span>
                    <button
                      type="button"
                      disabled
                      className="rounded-md border border-slate-300/80 dark:border-slate-700 bg-slate-100 dark:bg-slate-900 px-2 py-0.5 text-[10px] font-semibold text-slate-400 cursor-not-allowed whitespace-nowrap"
                    >
                      {t(lang, 'gamingWgLockedAction')}
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {!wgLockedByServer && wgBenchmarks.length > 0 && (
            <div className="divide-y divide-slate-100 dark:divide-slate-800/80 border-t border-slate-200 dark:border-slate-800 pt-2">
              {wgBenchmarks.map((item, idx) => {
                const isBest = idx === 0 && item.reachable;
                const isActive = activeWgTunnel?.node_id === item.node.id;
                return (
                  <div
                    key={item.node.id}
                    data-testid={`gaming-wg-node-${item.node.id}`}
                    className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2 min-w-0">
                      <span className="font-mono text-[11px] text-slate-400">#{idx + 1}</span>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {item.node.name}
                      </span>
                      <span className="rounded border border-slate-200 dark:border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-600 dark:text-slate-300">
                        {item.node.region}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400" dir="ltr">
                        MTU {item.recommendedMtu}
                      </span>
                      {isBest && (
                        <span className="rounded border border-emerald-500/40 bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                          #1
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`font-mono text-xs font-semibold tabular-nums ${getLatencyColorClass(
                          item.latencyMs
                        )}`}
                        dir="ltr"
                      >
                        {typeof item.latencyMs === 'number' ? `${item.latencyMs} ms` : '—'}
                      </span>
                      <span className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400" dir="ltr">
                        {typeof item.jitterMs === 'number'
                          ? `±${item.jitterMs}ms · ${item.packetLossPct}%`
                          : ''}
                      </span>

                      <button
                        type="button"
                        data-testid={`gaming-wg-copy-conf-${item.node.id}`}
                        onClick={() => void handleCopyWgConf(item.node)}
                        className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <Copy size={12} />
                        <span>{t(lang, 'gamingWgCopyConfBtn')}</span>
                      </button>

                      <button
                        type="button"
                        data-testid={`gaming-wg-qr-${item.node.id}`}
                        onClick={() => handleOpenWgQrModal(item.node)}
                        className="inline-flex items-center gap-1 rounded border border-slate-200 dark:border-slate-700 px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <QrCode size={12} />
                        <span>{t(lang, 'gamingWgShowQrBtn')}</span>
                      </button>

                      <button
                        type="button"
                        disabled={trialExpired || wgApplyingNodeId === item.node.id}
                        onClick={() => void handleConnectWireguardNode(item.node)}
                        className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition-colors duration-75 disabled:opacity-50 ${
                          isActive
                            ? 'border border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                            : 'bg-slate-900 dark:bg-emerald-600 text-white hover:bg-slate-700 dark:hover:bg-emerald-500'
                        }`}
                      >
                        {wgApplyingNodeId === item.node.id
                          ? t(lang, 'gamingConnectingBtn')
                          : t(lang, 'gamingConnectBtn')}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Category Filter Tabs + Search + Compact Custom DNS Form */}
        <div className="sentra-gaming-card rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F] p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              {[
                { id: 'all', label: t(lang, 'gamingFilterAll', { count: counts.all }) },
                {
                  id: 'anti-sanction',
                  label: t(lang, 'gamingFilterAntiSanction', { count: counts.antiSanction }),
                },
                {
                  id: 'gaming-pro',
                  label: t(lang, 'gamingFilterGamingPro', { count: counts.gamingPro }),
                },
                {
                  id: 'dns-jumper',
                  label: t(lang, 'gamingFilterDnsJumper', { count: counts.dnsJumper }),
                },
                { id: 'custom', label: t(lang, 'gamingFilterCustom', { count: counts.custom }) },
              ].map((tab) => {
                const active = filterTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    data-testid={`gaming-filter-${tab.id}`}
                    onClick={() => setFilterTab(tab.id)}
                    className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold transition-colors duration-75 ${
                      active
                        ? 'border-emerald-500/45 bg-emerald-500/12 text-emerald-700 dark:text-emerald-300'
                        : 'border-slate-200 dark:border-slate-700/90 bg-slate-50 dark:bg-[#09101E] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                    }`}
                  >
                    {tab.label}
                  </button>
                );
              })}
            </div>

            <div className="relative min-w-[210px] flex-1 sm:max-w-xs">
              <Search
                size={14}
                className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-slate-400"
              />
              <input
                type="text"
                data-testid="gaming-dns-search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={t(lang, 'gamingSearchPlaceholder')}
                className="w-full rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] py-1.5 pe-3 ps-8 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Inline Add Custom DNS Bar */}
          <form
            onSubmit={handleAddCustomSubmit}
            className="flex flex-wrap items-center gap-2 border-t border-slate-200 dark:border-slate-800 pt-3"
          >
            <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
              {t(lang, 'gamingCustomAddTitle')}:
            </span>
            <input
              type="text"
              value={customName}
              onChange={(e) => setCustomName(e.target.value)}
              placeholder={t(lang, 'gamingCustomNamePlaceholder')}
              className="w-36 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] px-2.5 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <input
              type="text"
              dir="ltr"
              data-testid="gaming-custom-primary-input"
              value={customPrimary}
              onChange={(e) => setCustomPrimary(e.target.value)}
              placeholder={t(lang, 'gamingCustomPrimaryPlaceholder')}
              className="w-40 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <input
              type="text"
              dir="ltr"
              value={customSecondary}
              onChange={(e) => setCustomSecondary(e.target.value)}
              placeholder={t(lang, 'gamingCustomSecondaryPlaceholder')}
              className="w-40 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] px-2.5 py-1.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              data-testid="gaming-custom-add-btn"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-100 dark:bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-100 hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors duration-75"
            >
              <Plus size={13} />
              <span>{t(lang, 'gamingCustomAddBtn')}</span>
            </button>
            {customError && (
              <span className="inline-flex items-center gap-1 text-[11px] font-medium text-rose-600 dark:text-rose-400">
                <AlertTriangle size={12} />
                {customError}
              </span>
            )}
          </form>
        </div>

        {/* High-Density Live Ranked DNS Table */}
        <div className="sentra-gaming-card overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#10141F]">
          <div className="overflow-x-auto">
            <table data-testid="gaming-dns-table" className="w-full border-collapse text-start text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/90 dark:bg-[#09101E] text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="px-3.5 py-2.5 text-start">#</th>
                  <th className="px-3.5 py-2.5 text-start">{t(lang, 'gamingColProvider')}</th>
                  <th className="px-3.5 py-2.5 text-start">{t(lang, 'gamingColIps')}</th>
                  <th className="px-3.5 py-2.5 text-end">{t(lang, 'gamingColGamePing')}</th>
                  <th className="px-3.5 py-2.5 text-end">{t(lang, 'gamingColDnsPing')}</th>
                  <th className="px-3.5 py-2.5 text-end">{t(lang, 'gamingColJitter')}</th>
                  <th className="px-3.5 py-2.5 text-start">{t(lang, 'gamingColStatus')}</th>
                  <th className="px-3.5 py-2.5 text-end" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {displayRows.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400"
                    >
                      {t(lang, 'gamingEmptyFiltered')}
                    </td>
                  </tr>
                ) : (
                  displayRows.map((row, idx) => {
                    const { provider } = row;
                    const isBest = bestResult?.provider?.id === provider.id;
                    const isActive = activeGamingDns?.provider_id === provider.id;
                    const isIspPreset = ispPresetDnsIdSet.has(provider.id);
                    const effectiveSecondary = resolveEffectiveSecondaryDns(provider, scanResults);

                    return (
                      <tr
                        key={provider.id}
                        data-testid={`gaming-dns-row-${provider.id}`}
                        className={
                          isBest
                            ? 'bg-emerald-500/[0.05]'
                            : isActive
                            ? 'bg-sky-500/[0.04]'
                            : isIspPreset
                            ? 'bg-emerald-500/[0.02] hover:bg-slate-50/80 dark:hover:bg-slate-800/35'
                            : 'hover:bg-slate-50/80 dark:hover:bg-slate-800/35'
                        }
                      >
                        <td className="px-3.5 py-2.5 font-mono tabular-nums text-slate-400">
                          {idx + 1}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-semibold text-slate-900 dark:text-slate-100">
                              {provider.name}
                            </span>
                            <span className="rounded border border-slate-200 dark:border-slate-700 px-1.5 py-0.5 text-[10px] font-medium text-slate-500 dark:text-slate-400">
                              {provider.sourceTag}
                            </span>
                            {isIspPreset && (
                              <span
                                data-testid={`gaming-isp-preset-${provider.id}`}
                                className="rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-700 dark:text-emerald-300"
                              >
                                {t(lang, 'gamingIspPresetTag')}
                              </span>
                            )}
                            {isBest && (
                              <span className="rounded border border-emerald-500/40 bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
                                #1
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                            {provider.ispHint?.[lang] || provider.description?.[lang]}
                          </div>
                        </td>
                        <td
                          className="px-3.5 py-2.5 font-mono tabular-nums text-slate-700 dark:text-slate-300"
                          dir="ltr"
                        >
                          <div>{provider.primary}</div>
                          {provider.secondary ? (
                            <div className="text-[11px] text-slate-400">{provider.secondary}</div>
                          ) : null}
                          {provider.ipv6Primary ? (
                            <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-sky-600 dark:text-sky-400">
                              <span className="truncate max-w-[165px]" title={provider.ipv6Primary}>
                                {provider.ipv6Primary}
                              </span>
                              {typeof row.ipv6LatencyMs === 'number' ? (
                                <span className="rounded border border-sky-500/35 bg-sky-500/10 px-1 text-[9px] font-semibold">
                                  v6 {row.ipv6LatencyMs}ms
                                </span>
                              ) : null}
                            </div>
                          ) : null}
                        </td>
                        <td
                          className={`px-3.5 py-2.5 text-end font-mono font-semibold tabular-nums ${getLatencyColorClass(
                            row.gamePingMs
                          )}`}
                          dir="ltr"
                        >
                          {typeof row.gamePingMs === 'number' ? `${row.gamePingMs} ms` : '—'}
                        </td>
                        <td
                          className="px-3.5 py-2.5 text-end font-mono tabular-nums text-slate-600 dark:text-slate-300"
                          dir="ltr"
                        >
                          {typeof row.dnsLatencyMs === 'number' ? `${row.dnsLatencyMs} ms` : '—'}
                        </td>
                        <td
                          className="px-3.5 py-2.5 text-end font-mono tabular-nums text-slate-600 dark:text-slate-300"
                          dir="ltr"
                        >
                          {typeof row.jitterMs === 'number'
                            ? `${row.jitterMs} ms / ${row.packetLossPct}%`
                            : '—'}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${statusBadgeStyle(
                              row.sanctionStatus
                            )}`}
                          >
                            <Activity size={11} />
                            {formatDnsStatusLabel(lang, row.sanctionStatus)}
                          </span>
                        </td>
                        <td className="px-3.5 py-2.5 text-end">
                          <div className="inline-flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              title={t(lang, 'gamingCopyIpsBtn')}
                              onClick={() =>
                                void handleCopyIps(provider, effectiveSecondary.secondaryDns)
                              }
                              className="rounded border border-slate-200 dark:border-slate-700 p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 transition-colors duration-75"
                            >
                              {copiedId === provider.id ? (
                                <Check size={13} className="text-emerald-500" />
                              ) : (
                                <Copy size={13} />
                              )}
                            </button>
                            {provider.isCustom && (
                              <button
                                type="button"
                                onClick={() => handleDeleteCustom(provider.id)}
                                className="rounded border border-rose-500/30 p-1.5 text-rose-500 hover:bg-rose-500/10 transition-colors duration-75"
                              >
                                <Trash2 size={13} />
                              </button>
                            )}
                            <button
                              type="button"
                              data-testid={`gaming-connect-btn-${provider.id}`}
                              disabled={trialExpired || applyingId === provider.id}
                              onClick={() => void handleConnectProvider(provider)}
                              className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-[11px] font-semibold transition-colors duration-75 disabled:opacity-50 ${
                                isActive
                                  ? 'border border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                  : 'bg-slate-900 dark:bg-emerald-600 text-white hover:bg-slate-700 dark:hover:bg-emerald-500'
                              }`}
                            >
                              {trialExpired ? (
                                <Lock size={11} />
                              ) : applyingId === provider.id ? (
                                t(lang, 'gamingConnectingBtn')
                              ) : (
                                t(lang, 'gamingConnectBtn')
                              )}
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* WireGuard Local SVG QR Code & .conf Modal */}
      {qrModalData && qrSvgData && (
        <div
          data-testid="gaming-wg-qr-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4"
          role="dialog"
          aria-modal="true"
          aria-label={t(lang, 'gamingWgQrModalTitle')}
        >
          <div className="w-full max-w-md rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0D1628] p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <h3 className="truncate text-sm font-bold text-slate-900 dark:text-white">
                  {t(lang, 'gamingWgQrModalTitle')}
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  {qrModalData.node.name} · {qrModalData.node.region} · MTU {qrModalData.mtu}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setQrModalData(null)}
                className="rounded-lg border border-slate-200 dark:border-slate-700 p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X size={15} />
              </button>
            </div>

            <div className="flex justify-center rounded-lg border border-slate-200 dark:border-slate-700 bg-white p-4">
              <svg
                viewBox={`0 0 ${qrSvgData.viewBoxSize} ${qrSvgData.viewBoxSize}`}
                className="h-52 w-52"
                shapeRendering="crispEdges"
                role="img"
                aria-label="WireGuard Configuration QR Code"
              >
                <rect
                  width={qrSvgData.viewBoxSize}
                  height={qrSvgData.viewBoxSize}
                  fill="#ffffff"
                />
                <path d={qrSvgData.pathD} fill="#0f172a" />
              </svg>
            </div>

            <pre
              dir="ltr"
              className="max-h-40 overflow-auto rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#09101E] p-3 font-mono text-[11px] text-slate-800 dark:text-slate-200"
            >
              {qrModalData.confText}
            </pre>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => void handleCopyWgConf(qrModalData.node)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Copy size={13} />
                <span>{t(lang, 'gamingWgCopyConfBtn')}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
export default GamingView;
