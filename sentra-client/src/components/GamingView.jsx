import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  ChevronDown,
  Copy,
  Cpu,
  Gamepad2,
  Gauge,
  Loader2,
  Lock,
  Power,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Sparkles,
  Wifi,
  Zap,
} from 'lucide-react';
import { GAMING_DNS_PROVIDERS } from '../data/gamingDns';
import {
  detectGamingPlatform,
  getCuratedGamingCatalog,
  getDefaultGameIdForPlatform,
  getGameIconPath,
  normalizeGamingPlatform,
} from '../data/gameProfiles.js';
import {
  connectGamingDns,
  connectWireguardGamingNode,
  detectNetworkIsp,
  disconnectGamingDns,
  disconnectWireguardGamingNode,
} from '../services/gamingAnalyzer.js';
import {
  analyzeGameRoutesNativeOrFallback,
  applyWindowsNetBoostNative,
  buildDefaultDnsRaceCandidates,
  discoverOptimalLineMtuNativeOrFallback,
  fetchGamingRecommendations,
  fetchGamingUdpPool,
  formatControlPlaneSourceBadge,
  formatFallbackTransitionText,
  getControlPlaneStatusNative,
  getGamingFallbackStateNative,
  getWindowsNetBoostStatusNative,
  postGamingTelemetry,
  raceGamingDnsNativeOrFallback,
  restoreWindowsNetBoostNative,
  scanGamingWarpEndpointsNativeOrFallback,
  setGamingFallbackTierLockNative,
  setPreferredGamingRouteNative,
  startPerGameGamingSession,
} from '../services/gamingEngineApi';
import {
  detectClientPlatform,
  fetchWireguardGamingNodes,
  isTauriRuntime,
} from '../services/api';
import { formatGbCompact, resolveDualQuotaSummary } from '../utils/dualQuota';
import { buildWireguardConfText, parseWgEndpoint } from '../utils/wireguardGamingConfig';

/**
 * @param {{
 *   lang?: import('../i18n/translations').Language;
 *   platformOverride?: 'desktop' | 'android';
 *   session?: import('../types/sentra').PersistedSession | null;
 *   subscription?: import('../types/sentra').BootstrapSubscription | null;
 *   outbounds?: import('../types/sentra').LiveOutboundNode[];
 *   activeGamingDns?: import('../types/sentra').ActiveGamingDnsState | null;
 *   onChangeActiveGamingDns?: (next: import('../types/sentra').ActiveGamingDnsState | null) => void;
 *   onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
 *   onPushLog?: (level: 'INFO' | 'WARN' | 'ERROR' | 'SYNC', message: string) => void;
 * }} props
 */
export const GamingView = ({
  lang = 'fa',
  platformOverride,
  session = null,
  subscription = null,
  outbounds = [],
  activeGamingDns = null,
  onChangeActiveGamingDns,
  onShowToast,
  onPushLog,
}) => {
  const isTauri = isTauriRuntime();
  const runtimePlatform = useMemo(
    () =>
      normalizeGamingPlatform(
        platformOverride || detectClientPlatform() || detectGamingPlatform()
      ),
    [platformOverride]
  );
  const isAndroid = runtimePlatform === 'android';

  // Primary 2-Tab Navigation: Smart DNS vs Gaming WireGuard (unlocked for all paid subscribers)
  const [activeTab, setActiveTab] = useState('dns'); // 'dns' | 'wireguard'
  const [platformFilter, setPlatformFilter] = useState('all'); // 'all' | 'windows' | 'android'
  const [searchQuery, setSearchQuery] = useState('');

  const allCuratedGames = useMemo(() => getCuratedGamingCatalog('all'), []);
  const filteredGames = useMemo(() => {
    const byPlatform = getCuratedGamingCatalog(platformFilter);
    const q = searchQuery.trim().toLowerCase();
    if (!q) return byPlatform;
    return byPlatform.filter(
      (g) =>
        g.displayTitleFa.toLowerCase().includes(q) ||
        g.displayTitleEn.toLowerCase().includes(q) ||
        g.shortName.toLowerCase().includes(q) ||
        (g.category || '').toLowerCase().includes(q)
    );
  }, [platformFilter, searchQuery]);

  const [selectedGameId, setSelectedGameId] = useState(() => {
    if (activeGamingDns?.game_id && allCuratedGames.some((g) => g.id === activeGamingDns.game_id)) {
      return activeGamingDns.game_id;
    }
    return getDefaultGameIdForPlatform(runtimePlatform);
  });

  const selectedGame = useMemo(
    () => allCuratedGames.find((g) => g.id === selectedGameId) || allCuratedGames[0],
    [allCuratedGames, selectedGameId]
  );

  // ISP + Waze of Gaming live telemetry state
  const [ispInfo, setIspInfo] = useState({ id: 'unknown', labelFa: 'تشخیص خودکار اپراتور', labelEn: 'Auto ISP' });
  const [wazeRec, setWazeRec] = useState(null);
  const [wazeWgRec, setWazeWgRec] = useState(null);
  const [wazeLoading, setWazeLoading] = useState(false);

  // Smart DNS Racing + Zero-Ping Auth-Only Anti-Sanction state
  const [authOnlyAntiSanction, setAuthOnlyAntiSanction] = useState(true);
  const [dnsRacing, setDnsRacing] = useState(false);
  const [dnsRaceReport, setDnsRaceReport] = useState(null);
  const [selectedDnsId, setSelectedDnsId] = useState('radar_game');
  const [applyingDns, setApplyingDns] = useState(false);

  // Gaming WireGuard + WARP Handshake Scanner + Regional UDP Pool state
  const [wgNodes, setWgNodes] = useState([]);
  const [udpPool, setUdpPool] = useState(null);
  const [wgLoading, setWgLoading] = useState(false);
  const [warpScanning, setWarpScanning] = useState(false);
  const [warpScanReport, setWarpScanReport] = useState(null);
  const [selectedWarpEndpoint, setSelectedWarpEndpoint] = useState(null);
  const [routeAnalyzing, setRouteAnalyzing] = useState(false);
  const [routeReport, setRouteReport] = useState(null);
  const [activeWgNode, setActiveWgNode] = useState(null);
  const [connectingWg, setConnectingWg] = useState(false);
  const [copiedConfId, setCopiedConfId] = useState(null);

  // Phase 3: Per-Game Isolation Toggle, Auto Line MTU Discovery, Reversible Windows QoS/MMCSS Booster
  const [perGameTunnel, setPerGameTunnel] = useState(true);
  const [mtuProbing, setMtuProbing] = useState(false);
  const [mtuReport, setMtuReport] = useState(null);
  const [winBoostOpen, setWinBoostOpen] = useState(false);
  const [winBoostStatus, setWinBoostStatus] = useState(null);
  const [winBoostBusy, setWinBoostBusy] = useState(false);

  // Phase 4: Automatic 4-Tier Fallback Ladder + Control-Plane Blackout Mirror Status
  const [fallbackState, setFallbackState] = useState(null);
  const [fallbackBanner, setFallbackBanner] = useState(null);
  const [fallbackLockBusy, setFallbackLockBusy] = useState(false);
  const [controlPlaneStatus, setControlPlaneStatus] = useState(null);

  const effectiveMtu = mtuReport?.recommended_wg_mtu || 1280;
  const mirrorBadgeLabel = formatControlPlaneSourceBadge(controlPlaneStatus, lang);

  const dualQuota = resolveDualQuotaSummary(subscription);
  const effectiveGamingUsedBytes =
    typeof udpPool?.gaming_quota?.used_bytes === 'number'
      ? udpPool.gaming_quota.used_bytes
      : dualQuota.gamingUsedBytes;
  const effectiveGamingQuotaBytes =
    typeof udpPool?.gaming_quota?.quota_bytes === 'number' && udpPool.gaming_quota.quota_bytes > 0
      ? udpPool.gaming_quota.quota_bytes
      : dualQuota.gamingQuotaBytes;
  const effectiveGamingPct = Math.min(
    100,
    Math.round((effectiveGamingUsedBytes / Math.max(1, effectiveGamingQuotaBytes)) * 100)
  );

  // 1. Detect ISP once on mount
  useEffect(() => {
    let cancelled = false;
    void detectNetworkIsp(selectedGame?.id || 'valorant')
      .then((info) => {
        if (cancelled || !info) return;
        const id = String(info.isp?.id || info.isp_id || 'unknown').toLowerCase();
        const labelFa = info.isp?.name_fa || info.isp_name || 'تشخیص خودکار اپراتور';
        const labelEn = info.isp?.name_en || info.isp_name || 'Auto ISP';
        setIspInfo({ id, labelFa, labelEn });
      })
      .catch(() => {});
    void getControlPlaneStatusNative().then((st) => {
      if (!cancelled && st) setControlPlaneStatus(st);
    });
    void getGamingFallbackStateNative().then((fb) => {
      if (!cancelled && fb) setFallbackState(fb);
    });
    if (!isAndroid) {
      void getWindowsNetBoostStatusNative().then((wb) => {
        if (!cancelled && wb) setWinBoostStatus(wb);
      });
    }
    return () => {
      cancelled = true;
    };
  }, [isAndroid]);

  // Listen for live Phase 4 gaming fallback ladder transitions emitted by Rust stale-UDP watchdog
  useEffect(() => {
    if (!isTauri) return undefined;
    let unlisten = null;
    let cancelled = false;
    void import('@tauri-apps/api/event')
      .then(({ listen }) =>
        listen('gaming-fallback-transition', (event) => {
          if (cancelled || !event?.payload) return;
          const payload = event.payload;
          const msg = formatFallbackTransitionText(payload, lang);
          setFallbackBanner(msg);
          setFallbackState((prev) => ({
            active_tier: payload.to_tier,
            locked_tier: prev?.locked_tier ?? null,
            escalation_count: (prev?.escalation_count || 0) + 1,
            cooldown_until_secs: prev?.cooldown_until_secs || 0,
            last_transition: payload,
          }));
          onShowToast?.('info', msg);
          onPushLog?.('WARN', `[GamingFallback] ${msg}`);
        })
      )
      .then((fn) => {
        if (cancelled) fn();
        else unlisten = fn;
      })
      .catch(() => {});
    return () => {
      cancelled = true;
      if (typeof unlisten === 'function') unlisten();
    };
  }, [isTauri, lang, onPushLog, onShowToast]);

  // 2. Fetch "Waze of Gaming" 30-min live ISP/game recommendations (DNS + WireGuard)
  useEffect(() => {
    let cancelled = false;
    setWazeLoading(true);
    void Promise.all([
      fetchGamingRecommendations(ispInfo.id, selectedGame?.id || 'valorant', 'dns'),
      fetchGamingRecommendations(ispInfo.id, selectedGame?.id || 'valorant', 'wireguard'),
    ])
      .then(([dnsRes, wgRes]) => {
        if (cancelled) return;
        setWazeRec(dnsRes);
        setWazeWgRec(wgRes);
        if (dnsRes?.recommended?.[0]?.dns_id) {
          setSelectedDnsId((prev) => (dnsRaceReport ? prev : dnsRes.recommended[0].dns_id));
        }
      })
      .finally(() => {
        if (!cancelled) setWazeLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [ispInfo.id, selectedGame?.id]);

  // 3. Load Gaming WireGuard nodes + Paid UDP Pool & WARP credentials when user opens WireGuard tab
  const loadWgNodes = useCallback(async () => {
    if (!session?.subscription_token) return;
    setWgLoading(true);
    try {
      const [wgRes, poolRes] = await Promise.all([
        fetchWireguardGamingNodes(session.subscription_token, selectedGame?.id || 'valorant').catch(() => null),
        fetchGamingUdpPool(session.subscription_token).catch(() => null),
      ]);
      const nodes = Array.isArray(wgRes?.nodes) ? wgRes.nodes : Array.isArray(wgRes) ? wgRes : [];
      setWgNodes(nodes);
      if (poolRes && poolRes.success) {
        setUdpPool(poolRes);
      }
    } catch {
      setWgNodes([]);
    } finally {
      setWgLoading(false);
    }
  }, [session?.subscription_token, selectedGame?.id]);

  useEffect(() => {
    if (activeTab === 'wireguard') {
      void loadWgNodes();
    }
  }, [activeTab, loadWgNodes]);

  const activeSelectedDnsProvider = useMemo(() => {
    return (
      GAMING_DNS_PROVIDERS.find((p) => p.id === selectedDnsId) ||
      GAMING_DNS_PROVIDERS.find((p) => p.id === 'radar_game') ||
      GAMING_DNS_PROVIDERS[0]
    );
  }, [selectedDnsId]);

  // Smart DNS Racing Handler (Rust native UDP-53 with hijack detection)
  const handleRunDnsRace = async () => {
    if (!selectedGame || dnsRacing) return;
    setDnsRacing(true);
    try {
      const candidates = buildDefaultDnsRaceCandidates(selectedGame.recommendedDnsIds || []);
      const report = await raceGamingDnsNativeOrFallback({
        gameId: selectedGame.id,
        authDomains: selectedGame.authDomains || selectedGame.testDomains || ['auth.riotgames.com'],
        candidates,
        timeoutMs: 1200,
      });
      setDnsRaceReport(report);
      if (report.best_id) {
        setSelectedDnsId(report.best_id);
        const winner = report.results.find((r) => r.id === report.best_id);
        onPushLog?.(
          'INFO',
          `[Gaming DNS Racer] Best for ${selectedGame.shortName}: ${winner?.name || report.best_id} (${winner?.avg_latency_ms ?? '—'} ms)`
        );
        if (winner && typeof winner.avg_latency_ms === 'number') {
          void postGamingTelemetry({
            isp: ispInfo.id,
            game_id: selectedGame.id,
            dns_id: winner.id,
            dns_ip: winner.ip,
            ping_ms: winner.avg_latency_ms,
            jitter_ms: winner.jitter_ms ?? 0,
            loss_pct: winner.loss_pct ?? 0,
            success: !winner.poisoned,
            mode: authOnlyAntiSanction ? 'auth_only' : 'smart_dns',
          });
        }
        onShowToast?.(
          'success',
          lang === 'fa'
            ? `بهترین DNS برای ${selectedGame.displayTitleFa}: ${winner?.name || report.best_id}`
            : `Best DNS for ${selectedGame.shortName}: ${winner?.name || report.best_id}`
        );
      }
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setDnsRacing(false);
    }
  };

  // Apply or Disconnect Smart DNS (supports Zero-Ping Auth-Only Anti-Sanction)
  const handleToggleSmartDns = async () => {
    if (!selectedGame || applyingDns) return;
    setApplyingDns(true);
    try {
      const isCurrentlyActive = activeGamingDns?.game_id === selectedGame.id;
      if (isCurrentlyActive) {
        await disconnectGamingDns();
        onChangeActiveGamingDns?.(null);
        onShowToast?.(
          'info',
          lang === 'fa' ? 'اتصال DNS هوشمند قطع شد.' : 'Smart Gaming DNS disconnected.'
        );
        return;
      }

      const provider = activeSelectedDnsProvider;
      if (authOnlyAntiSanction) {
        const res = await startPerGameGamingSession({
          mode: 'auth_only_dns',
          gameProfile: selectedGame,
          antiSanctionDns: provider.primary,
          secondaryDns: provider.secondary,
          platform: runtimePlatform,
        });
        if (!res.ok) throw new Error(res.message);
      } else {
        await connectGamingDns(provider, selectedGame, {
          platform: runtimePlatform,
          outbounds,
        });
      }

      const nextState = {
        provider_id: provider.id,
        provider_name: provider.name,
        primary_dns: provider.primary,
        secondary_dns: provider.secondary,
        game_id: selectedGame.id,
        game_name: lang === 'fa' ? selectedGame.displayTitleFa : selectedGame.displayTitleEn,
        applied_at: new Date().toISOString(),
        apply_mode: authOnlyAntiSanction ? 'auth_only_zero_ping' : 'smart_dns',
        optimization_type: selectedGame.optimizationType,
      };
      onChangeActiveGamingDns?.(nextState);

      const winnerMetric = dnsRaceReport?.results?.find((r) => r.id === provider.id);
      if (winnerMetric && typeof winnerMetric.avg_latency_ms === 'number') {
        void postGamingTelemetry({
          isp: ispInfo.id,
          game_id: selectedGame.id,
          dns_id: provider.id,
          dns_ip: provider.primary,
          ping_ms: winnerMetric.avg_latency_ms,
          jitter_ms: winnerMetric.jitter_ms ?? 0,
          loss_pct: winnerMetric.loss_pct ?? 0,
          success: true,
          mode: authOnlyAntiSanction ? 'auth_only' : 'smart_dns',
        });
      }

      onShowToast?.(
        'success',
        lang === 'fa'
          ? `${provider.name} برای ${selectedGame.displayTitleFa} فعال شد.`
          : `${provider.name} activated for ${selectedGame.shortName}.`
      );
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setApplyingDns(false);
    }
  };

  // Two-stage Local WARP UDP Handshake Scanner + Direct Route Baseline
  const handleRunWarpUdpScan = async () => {
    if (!selectedGame || warpScanning) return;
    setWarpScanning(true);
    try {
      let activePool = udpPool;
      if (!activePool && session?.subscription_token) {
        activePool = await fetchGamingUdpPool(session.subscription_token).catch(() => null);
        if (activePool?.success) setUdpPool(activePool);
      }

      const [scanRes, baselineRes] = await Promise.all([
        scanGamingWarpEndpointsNativeOrFallback({
          warpAccount: activePool?.warp_account || null,
          candidateEndpoints: activePool?.warp_endpoint_hints || [],
        }),
        analyzeGameRoutesNativeOrFallback({
          gameId: selectedGame.id,
          candidateNodes: activePool?.udp_nodes?.length
            ? activePool.udp_nodes
            : wgNodes.length > 0
              ? wgNodes
              : outbounds.slice(0, 6),
        }).catch(() => null),
      ]);

      setWarpScanReport(scanRes);
      if (baselineRes) {
        setRouteReport(baselineRes);
      }
      if (scanRes.best_endpoint) {
        setSelectedWarpEndpoint(scanRes.best_endpoint);
        const top = scanRes.endpoints[0];
        onPushLog?.(
          'INFO',
          `[WARP UDP Scanner] Best=${scanRes.best_endpoint} (${top?.avg_ping_ms ?? '—'}ms, jitter ${top?.jitter_ms ?? 0}ms, loss ${top?.packet_loss_pct ?? 0}%)`
        );
        onShowToast?.(
          'success',
          lang === 'fa'
            ? `کم‌جیترترین نود UDP پیدا شد: ${scanRes.best_endpoint} (${top?.avg_ping_ms ?? '—'} ms)`
            : `Lowest-jitter UDP endpoint found: ${scanRes.best_endpoint}`
        );
      } else if (scanRes.udp_blocked) {
        onShowToast?.(
          'info',
          lang === 'fa'
            ? 'اپراتور شما روی UDP اختلال دارد. از Smart DNS یا مسیر جایگزین TCP استفاده کنید.'
            : 'UDP disruption detected on your ISP. Switch to Smart DNS or TCP fallback.'
        );
      }
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setWarpScanning(false);
    }
  };

  // Before/After Live Route Analyzer Handler (Rust native 5-probe TCP analyzer)
  const handleRunRouteAnalyzer = async () => {
    if (!selectedGame || routeAnalyzing) return;
    setRouteAnalyzing(true);
    try {
      const candidates = udpPool?.udp_nodes?.length
        ? udpPool.udp_nodes
        : wgNodes.length > 0
          ? wgNodes
          : outbounds.slice(0, 6);
      const report = await analyzeGameRoutesNativeOrFallback({
        gameId: selectedGame.id,
        candidateNodes: candidates,
      });
      setRouteReport(report);
      onPushLog?.(
        'INFO',
        `[Gaming Route Analyzer] Direct=${report.direct_best?.avg_ping_ms ?? '—'}ms vs Node=${report.node_best?.avg_ping_ms ?? '—'}ms`
      );
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setRouteAnalyzing(false);
    }
  };

  // Connect / Disconnect Per-Game WireGuard / Low-Jitter UDP Tunnel (Zero Background Bufferbloat)
  const handleConnectBestWireguard = async (overrideNode = null, overrideWarpEndpoint = null) => {
    if (!selectedGame || connectingWg) return;
    setConnectingWg(true);
    try {
      if (activeWgNode && !overrideNode && !overrideWarpEndpoint) {
        await disconnectWireguardGamingNode();
        setActiveWgNode(null);
        onShowToast?.(
          'info',
          lang === 'fa' ? 'تونل وایرگارد گیمینگ قطع شد.' : 'Gaming WireGuard disconnected.'
        );
        return;
      }

      const chosenWarpEndpoint = overrideWarpEndpoint || (!overrideNode ? selectedWarpEndpoint : null);

      // Path A: Connect via scanned Cloudflare WARP endpoint (real WG handshake verified)
      if (chosenWarpEndpoint && udpPool?.warp_account) {
        const ep = parseWgEndpoint(chosenWarpEndpoint);
        await setPreferredGamingRouteNative(chosenWarpEndpoint, null);
        const warpMetric = warpScanReport?.endpoints?.find((e) => e.endpoint === chosenWarpEndpoint);
        const gamingOutbound = {
          type: 'wireguard',
          tag: 'Sentra Gaming WARP',
          server: ep?.server || chosenWarpEndpoint.split(':')[0],
          server_port: ep?.port || 2408,
          local_address: udpPool.warp_account.local_address || ['172.16.0.2/32'],
          private_key: udpPool.warp_account.private_key,
          peer_public_key: udpPool.warp_account.peer_public_key,
          reserved: udpPool.warp_account.reserved || [0, 0, 0],
          mtu: effectiveMtu,
          udp_timeout: '5m',
        };
        const res = await startPerGameGamingSession({
          mode: 'gaming_wireguard',
          gameProfile: selectedGame,
          gamingOutbound,
          antiSanctionDns: activeSelectedDnsProvider.primary,
          platform: runtimePlatform,
          perGameTunnel,
          customMtu: effectiveMtu,
        });
        if (!res.ok) throw new Error(res.message);

        setActiveWgNode({
          id: `warp_${chosenWarpEndpoint}`,
          name: `WARP UDP · ${chosenWarpEndpoint}`,
          region: 'WARP',
        });
        void postGamingTelemetry({
          isp: ispInfo.id,
          game_id: selectedGame.id,
          dns_id: `warp_${chosenWarpEndpoint.replace(/[^0-9a-z]/gi, '_')}`,
          ping_ms: warpMetric?.avg_ping_ms || 55,
          jitter_ms: warpMetric?.jitter_ms ?? 3,
          loss_pct: warpMetric?.packet_loss_pct ?? 0,
          success: true,
          mode: 'wireguard',
          region: 'WARP',
        });
        onShowToast?.(
          'success',
          lang === 'fa'
            ? `تونل کم‌جیتر ${selectedGame.displayTitleFa} روی ${chosenWarpEndpoint} متصل شد.`
            : `Low-jitter gaming tunnel connected via ${chosenWarpEndpoint}.`
        );
        return;
      }

      const bestId = routeReport?.node_best?.id;
      const targetWgNode =
        overrideNode ||
        wgNodes.find((n) => String(n.id) === String(bestId)) ||
        wgNodes[0] ||
        null;

      if (targetWgNode) {
        await setPreferredGamingRouteNative(null, String(targetWgNode.id));
        const ep = parseWgEndpoint(targetWgNode.endpoint);
        const gamingOutbound = {
          type: targetWgNode.protocol || 'wireguard',
          tag: 'wg-gaming',
          server: ep?.server || targetWgNode.server || '',
          server_port: ep?.port || targetWgNode.server_port || 51820,
          ...(targetWgNode.public_key
            ? {
                peer_public_key: targetWgNode.public_key,
                private_key: targetWgNode.private_key_or_template,
                local_address: ['10.7.0.2/32'],
              }
            : {}),
          mtu: mtuReport?.recommended_wg_mtu || Number(targetWgNode.mtu || 1280),
          udp_timeout: '5m',
        };
        const res = await startPerGameGamingSession({
          mode: 'gaming_wireguard',
          gameProfile: selectedGame,
          gamingOutbound,
          antiSanctionDns: activeSelectedDnsProvider.primary,
          platform: runtimePlatform,
          perGameTunnel,
          customMtu: mtuReport?.recommended_wg_mtu || Number(targetWgNode.mtu || 1280),
        });
        if (!res.ok) {
          await connectWireguardGamingNode(targetWgNode, selectedGame, { platform: runtimePlatform });
        }
        setActiveWgNode(targetWgNode);
        void postGamingTelemetry({
          isp: ispInfo.id,
          game_id: selectedGame.id,
          dns_id: String(targetWgNode.id),
          ping_ms: Number(targetWgNode.avg_ping_ms || routeReport?.node_best?.avg_ping_ms || 60),
          jitter_ms: Number(targetWgNode.jitter_ms || routeReport?.node_best?.jitter_ms || 4),
          loss_pct: Number(targetWgNode.packet_loss_pct || 0),
          success: true,
          mode: 'wireguard',
          region: targetWgNode.region || 'DE',
        });
        onShowToast?.(
          'success',
          lang === 'fa'
            ? `تونل اختصاصی ${selectedGame.displayTitleFa} روی ${targetWgNode.name} متصل شد.`
            : `Per-game WireGuard connected via ${targetWgNode.name}.`
        );
      } else {
        const res = await startPerGameGamingSession({
          mode: 'gaming_wireguard',
          gameProfile: selectedGame,
          gamingOutbound: null,
          antiSanctionDns: activeSelectedDnsProvider.primary,
          platform: runtimePlatform,
          perGameTunnel,
          customMtu: effectiveMtu,
        });
        if (!res.ok) throw new Error(res.message);
        setActiveWgNode({ id: 'auto', name: routeReport?.node_best?.label || 'Sentra Gaming Auto', region: 'EU' });
        onShowToast?.('success', res.message);
      }
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setConnectingWg(false);
    }
  };

  // Phase 3: Automatic Line MTU Discovery
  const handleDiscoverLineMtu = async () => {
    setMtuProbing(true);
    try {
      const report = await discoverOptimalLineMtuNativeOrFallback();
      setMtuReport(report);
      onPushLog?.(
        'INFO',
        `[MTU] Line IP MTU=${report.discovered_ip_mtu}, WireGuard MTU=${report.recommended_wg_mtu} (${report.target_host})`
      );
      onShowToast?.(
        'success',
        lang === 'fa'
          ? `MTU بهینه خط کشف شد: ${report.recommended_wg_mtu} (IP ${report.discovered_ip_mtu})`
          : `Optimal WireGuard MTU discovered: ${report.recommended_wg_mtu} (IP ${report.discovered_ip_mtu})`
      );
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setMtuProbing(false);
    }
  };

  // Phase 3: Reversible Windows QoS / MMCSS Network Booster
  const handleApplyWindowsNetBoost = async () => {
    setWinBoostBusy(true);
    try {
      const exeList = Array.isArray(selectedGame?.processNames) ? selectedGame.processNames : [];
      const next = await applyWindowsNetBoostNative(exeList);
      setWinBoostStatus(next);
      onShowToast?.(next.requires_admin ? 'info' : 'success', next.message);
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setWinBoostBusy(false);
    }
  };

  const handleRestoreWindowsNetBoost = async () => {
    setWinBoostBusy(true);
    try {
      const next = await restoreWindowsNetBoostNative();
      setWinBoostStatus(next);
      onShowToast?.(next.requires_admin ? 'info' : 'success', next.message);
    } catch (err) {
      onShowToast?.('error', err instanceof Error ? err.message : String(err));
    } finally {
      setWinBoostBusy(false);
    }
  };

  // Phase 4: Manual Fallback Tier Lock
  const handleChangeFallbackTierLock = async (tierValue) => {
    setFallbackLockBusy(true);
    try {
      const locked = tierValue === 'auto' ? null : tierValue;
      const updated = await setGamingFallbackTierLockNative(locked);
      if (updated) setFallbackState(updated);
      else {
        setFallbackState((prev) => ({
          active_tier: locked || prev?.active_tier || 'warp_wireguard',
          locked_tier: locked,
          escalation_count: prev?.escalation_count || 0,
          cooldown_until_secs: prev?.cooldown_until_secs || 0,
          last_transition: prev?.last_transition || null,
        }));
      }
    } finally {
      setFallbackLockBusy(false);
    }
  };

  // One-click TCP low-latency fallback when ISP blocks UDP
  const handleConnectTcpFallback = async () => {
    const tcpCandidate = outbounds.find((o) => {
      const p = String(o.protocol || '').toLowerCase();
      return p === 'vless' || p === 'trojan';
    });
    const res = await startPerGameGamingSession({
      mode: 'gaming_wireguard',
      gameProfile: selectedGame,
      gamingOutbound: tcpCandidate?.outbound || null,
      antiSanctionDns: activeSelectedDnsProvider.primary,
      platform: runtimePlatform,
      perGameTunnel,
      customMtu: effectiveMtu,
    });
    if (res.ok) {
      setActiveWgNode({
        id: tcpCandidate?.id || 'tcp-fallback',
        name: tcpCandidate?.name || 'TCP Low-Latency Fallback',
        region: tcpCandidate?.country_code || 'DE',
      });
      onShowToast?.(
        'success',
        lang === 'fa'
          ? 'مسیر جایگزین TCP کم‌تاخیر برای بازی متصل شد.'
          : 'TCP low-latency fallback connected for game.'
      );
    } else {
      onShowToast?.('error', res.message);
    }
  };

  const handleCopyWgConf = async (node) => {
    try {
      const conf = buildWireguardConfText(node, effectiveMtu);
      await navigator.clipboard.writeText(conf);
      setCopiedConfId(node.id);
      onShowToast?.('success', lang === 'fa' ? 'کانفیگ WireGuard کپی شد.' : 'WireGuard config copied.');
      window.setTimeout(() => setCopiedConfId(null), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const isSelectedGameDnsActive = Boolean(activeGamingDns && activeGamingDns.game_id === selectedGame?.id);
  const topWaze = wazeRec?.recommended?.[0] || null;
  const topWazeWg = wazeWgRec?.recommended?.[0] || null;
  const regionalUdpNodes = useMemo(() => {
    const fromPool = Array.isArray(udpPool?.udp_nodes) ? udpPool.udp_nodes : [];
    const merged = [...fromPool];
    const seen = new Set(merged.map((n) => n.endpoint || n.id));
    for (const n of wgNodes) {
      if (!seen.has(n.endpoint || n.id)) {
        seen.add(n.endpoint || n.id);
        merged.push({
          ...n,
          protocol: 'wireguard',
          avg_ping_ms: n.avg_ping_ms ?? 58,
          jitter_ms: n.jitter_ms ?? 4,
          packet_loss_pct: 0,
        });
      }
    }
    return merged;
  }, [udpPool?.udp_nodes, wgNodes]);

  return (
    <section
      data-testid="gaming-view"
      className="flex flex-1 flex-col overflow-y-auto overflow-x-hidden px-4 md:px-8 py-6 pb-24 md:pb-10"
    >
      <div className="mx-auto w-full max-w-5xl space-y-5">
        {/* Clean Header + 2-Tab Segmented Switch */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <Gamepad2 size={19} strokeWidth={1.6} className="shrink-0 text-emerald-500" />
              <h1 className="text-base sm:text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {lang === 'fa' ? 'گیمینگ هاب سنترا' : 'Sentra Gaming Hub'}
              </h1>
            </div>
            <div
              data-testid="gaming-isp-badge"
              className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400"
            >
              <span>{lang === 'fa' ? 'اپراتور شما:' : 'Detected ISP:'}</span>
              <strong className="font-semibold text-slate-800 dark:text-slate-200">
                {lang === 'fa' ? ispInfo.labelFa : ispInfo.labelEn}
              </strong>
              <span aria-hidden="true">·</span>
              <span>
                {lang === 'fa'
                  ? `بازی انتخابی: ${selectedGame?.displayTitleFa}`
                  : `Selected: ${selectedGame?.displayTitleEn}`}
              </span>
              {mirrorBadgeLabel && (
                <>
                  <span aria-hidden="true">·</span>
                  <span
                    data-testid="gaming-control-plane-mirror-badge"
                    className="inline-flex items-center rounded-md border border-amber-500/35 bg-amber-500/[0.08] px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
                  >
                    {mirrorBadgeLabel}
                  </span>
                </>
              )}
            </div>
          </div>

          {/* 2-Tab Clean Segmented Control */}
          <div
            role="tablist"
            aria-label={lang === 'fa' ? 'حالت اتصال گیمینگ' : 'Gaming connection mode'}
            className="grid grid-cols-2 gap-1 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-100/80 dark:bg-[#121419] p-1 shrink-0"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'dns'}
              data-testid="gaming-tab-dns"
              onClick={() => setActiveTab('dns')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap ${
                activeTab === 'dns'
                  ? 'bg-white dark:bg-[#181B22] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <ShieldCheck size={14} strokeWidth={1.6} className={activeTab === 'dns' ? 'text-emerald-500' : ''} />
              <span>{lang === 'fa' ? 'اتصال با DNS هوشمند' : 'Smart DNS'}</span>
            </button>

            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'wireguard'}
              data-testid="gaming-tab-wireguard"
              onClick={() => setActiveTab('wireguard')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors whitespace-nowrap ${
                activeTab === 'wireguard'
                  ? 'bg-white dark:bg-[#181B22] text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Zap size={14} strokeWidth={1.6} className={activeTab === 'wireguard' ? 'text-emerald-500' : ''} />
              <span>{lang === 'fa' ? 'اتصال با WireGuard گیمینگ' : 'Gaming WireGuard'}</span>
            </button>
          </div>
        </div>

        {/* ================================================================= */}
        {/* TAB 1: SMART DNS + WAZE OF GAMING + AUTH-ONLY ZERO-PING           */}
        {/* ================================================================= */}
        {activeTab === 'dns' && (
          <div
            data-testid="gaming-dns-panel"
            className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-5 space-y-4"
          >
            {/* Active Game Header + 1-Click Actions */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="flex items-center gap-3.5 min-w-0">
                <img
                  src={selectedGame?.iconPath || getGameIconPath('valorant')}
                  alt={selectedGame?.displayTitleFa || 'Game'}
                  className="h-11 w-11 shrink-0 rounded-xl border border-slate-200/70 dark:border-white/[0.08]"
                />
                <div className="min-w-0">
                  <div className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    {lang === 'fa' ? selectedGame?.displayTitleFa : selectedGame?.displayTitleEn}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                    <span>DNS: {activeSelectedDnsProvider.name}</span>
                    <span aria-hidden="true"> · </span>
                    <span dir="ltr">{activeSelectedDnsProvider.primary}</span>
                    {isSelectedGameDnsActive && (
                      <>
                        <span aria-hidden="true"> · </span>
                        <span className="font-semibold text-emerald-600 dark:text-emerald-400">
                          {lang === 'fa' ? 'فعال' : 'Active'}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  data-testid="gaming-dns-race-btn"
                  disabled={dnsRacing}
                  onClick={() => void handleRunDnsRace()}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200/80 dark:border-white/[0.1] bg-slate-50 dark:bg-[#181B22] hover:border-slate-300 dark:hover:border-white/[0.2] px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 disabled:opacity-60 transition-colors"
                >
                  {dnsRacing ? (
                    <Loader2 size={14} className="animate-spin text-emerald-500" />
                  ) : (
                    <Radar size={14} strokeWidth={1.6} className="text-emerald-500" />
                  )}
                  <span>
                    {dnsRacing
                      ? lang === 'fa'
                        ? 'در حال اسکن DNSها...'
                        : 'Racing DNS...'
                      : lang === 'fa'
                      ? 'اسکن و انتخاب خودکار بهترین DNS'
                      : 'Auto-Scan Best DNS'}
                  </span>
                </button>

                <button
                  type="button"
                  data-testid="gaming-dns-apply-btn"
                  disabled={applyingDns}
                  onClick={() => void handleToggleSmartDns()}
                  className={`inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-semibold text-white transition-colors disabled:opacity-60 ${
                    isSelectedGameDnsActive
                      ? 'bg-rose-600 hover:bg-rose-500'
                      : 'bg-emerald-600 hover:bg-emerald-500'
                  }`}
                >
                  {applyingDns ? (
                    <Loader2 size={14} className="animate-spin" />
                  ) : (
                    <Power size={14} strokeWidth={1.7} />
                  )}
                  <span>
                    {isSelectedGameDnsActive
                      ? lang === 'fa'
                        ? 'قطع DNS گیمینگ'
                        : 'Disconnect DNS'
                      : lang === 'fa'
                      ? 'فعال‌سازی DNS هوشمند'
                      : 'Apply Smart DNS'}
                  </span>
                </button>
              </div>
            </div>

            {/* "Waze of Gaming" 30-Minute Live Crowdsourced ISP Recommendation */}
            <div
              data-testid="waze-isp-recommendation"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] px-4 py-3 text-xs"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Sparkles size={15} strokeWidth={1.6} className="shrink-0 text-emerald-500" />
                <div className="min-w-0">
                  <div className="font-semibold text-slate-800 dark:text-slate-100">
                    {lang === 'fa'
                      ? 'پیشنهاد زنده کاربران اپراتور شما (۳۰ دقیقه اخیر)'
                      : 'Live ISP Community Recommendation (Last 30m)'}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    {wazeLoading
                      ? lang === 'fa'
                        ? 'در حال دریافت آمار زنده...'
                        : 'Fetching live telemetry...'
                      : topWaze
                      ? `${topWaze.dns_name || topWaze.dns_id}${topWaze.dns_ip ? ` · ${topWaze.dns_ip}` : ''}${
                          typeof topWaze.avg_ping_ms === 'number' ? ` · ${topWaze.avg_ping_ms} ms` : ''
                        }${topWaze.samples > 0 ? (lang === 'fa' ? ` · ${topWaze.samples} گزارش زنده` : ` · ${topWaze.samples} live reports`) : ''}`
                      : lang === 'fa'
                      ? 'Radar Game · 10.202.10.10 (پیشنهاد پیش‌فرض ضدتحریم)'
                      : 'Radar Game · 10.202.10.10 (Default Anti-Sanction)'}
                  </div>
                </div>
              </div>

              {topWaze && topWaze.dns_id !== selectedDnsId && (
                <button
                  type="button"
                  onClick={() => setSelectedDnsId(topWaze.dns_id)}
                  className="rounded-lg border border-emerald-500/35 bg-emerald-500/[0.08] px-3 py-1 text-[11px] font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/15 transition-colors"
                >
                  {lang === 'fa' ? 'انتخاب این DNS' : 'Use This DNS'}
                </button>
              )}
            </div>

            {/* Zero-Ping Auth-Only Anti-Sanction Switch */}
            <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] px-4 py-3">
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'fa'
                    ? 'رفع تحریم بدون تغییر پینگ (Auth-Only)'
                    : 'Zero-Ping Auth-Only Anti-Sanction'}
                </div>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  {lang === 'fa'
                    ? 'فقط دامنه‌های ورود و لابی بازی از DNS ضدتحریم عبور می‌کنند؛ پکت‌های UDP داخل مسابقه ۱۰۰٪ مستقیم می‌مانند.'
                    : 'Only auth & lobby domains resolve via anti-sanction DNS; in-game UDP stays 100% direct.'}
                </p>
              </div>
              <button
                type="button"
                role="switch"
                dir="ltr"
                data-testid="gaming-auth-only-toggle"
                aria-checked={authOnlyAntiSanction}
                onClick={() => setAuthOnlyAntiSanction((prev) => !prev)}
                className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                  authOnlyAntiSanction ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                    authOnlyAntiSanction ? 'translate-x-6' : 'translate-x-1'
                  }`}
                />
              </button>
            </div>

            {/* DNS Race Results List (Top 5 Clean Candidates) */}
            {dnsRaceReport && dnsRaceReport.results.length > 0 && (
              <div
                data-testid="gaming-dns-race-results"
                className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 pt-1"
              >
                {dnsRaceReport.results.slice(0, 6).map((item, idx) => {
                  const selected = item.id === selectedDnsId;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => setSelectedDnsId(item.id)}
                      className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2.5 text-start text-xs transition-colors ${
                        selected
                          ? 'border-emerald-500/50 bg-emerald-500/[0.07]'
                          : 'border-slate-200/80 dark:border-white/[0.07] bg-slate-50/50 dark:bg-[#181B22]/70 hover:border-slate-300 dark:hover:border-white/[0.15]'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {idx === 0 ? '#1 · ' : ''}
                          {item.name}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums" dir="ltr">
                          {item.ip}
                        </div>
                      </div>
                      <div className="shrink-0 text-end tabular-nums">
                        {item.poisoned ? (
                          <span className="text-[11px] font-semibold text-rose-500">
                            {lang === 'fa' ? 'مسدود' : 'Hijacked'}
                          </span>
                        ) : typeof item.avg_latency_ms === 'number' ? (
                          <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400" dir="ltr">
                            {item.avg_latency_ms} ms
                          </span>
                        ) : (
                          <span className="text-[11px] text-slate-400">UDP 53</span>
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* ================================================================= */}
        {/* TAB 2: GAMING WIREGUARD (UNLOCKED · 20 GB · PER-GAME · ANALYZER)  */}
        {/* ================================================================= */}
        {activeTab === 'wireguard' && (
          <div
            data-testid="gaming-wg-panel"
            className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-5 space-y-5"
          >
            {/* Header + 20 GB Fair-Usage Meter */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  <Zap size={16} strokeWidth={1.6} className="text-emerald-500 shrink-0" />
                  <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                    {lang === 'fa'
                      ? `تونل اختصاصی وایرگارد گیمینگ · ${selectedGame?.displayTitleFa}`
                      : `Dedicated Gaming WireGuard · ${selectedGame?.displayTitleEn}`}
                  </h2>
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {isAndroid
                    ? lang === 'fa'
                      ? 'تونل اختصاصی فقط برای پکیج بازی انتخابی (بدون ترافیک پس‌زمینه و بدون افت پینگ)'
                      : 'Per-app Android VPN tunneling only for the selected game package'
                    : lang === 'fa'
                    ? 'مسیریابی اختصاصی فقط برای فایل اجرایی بازی (Windows Updates و مرورگرها خارج از تونل می‌مانند)'
                    : 'Per-process tunneling (game .exe only; browsers & OS updates stay direct)'}
                </p>
              </div>

              <div className="w-full md:w-60 shrink-0 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] px-3.5 py-2.5 space-y-1.5">
                <div className="flex items-center justify-between text-[11px] tabular-nums">
                  <span className="text-slate-600 dark:text-slate-400">
                    {lang === 'fa' ? 'سهمیه گیمینگ' : 'Gaming Quota'}
                  </span>
                  <span className="font-semibold text-slate-900 dark:text-slate-100" dir="ltr">
                    {formatGbCompact(effectiveGamingUsedBytes)} / 20 GB
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/[0.08]">
                  <div
                    className="h-full rounded-full bg-sky-500 transition-all duration-300"
                    style={{ width: `${Math.max(2, effectiveGamingPct)}%` }}
                  />
                </div>
              </div>
            </div>

            {/* Live "Waze of Gaming" 30-Minute Community WireGuard Recommendation */}
            <div
              data-testid="waze-wg-recommendation"
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] px-4 py-3 text-xs"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <Sparkles size={15} strokeWidth={1.6} className="shrink-0 text-emerald-500" />
                <div className="min-w-0">
                  <div className="font-semibold text-slate-800 dark:text-slate-100">
                    {lang === 'fa'
                      ? 'پیشنهاد زنده کاربران اپراتور شما (۳۰ دقیقه اخیر)'
                      : 'Live ISP Community WireGuard Route (Last 30m)'}
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                    {wazeLoading
                      ? lang === 'fa'
                        ? 'در حال دریافت آمار زنده...'
                        : 'Fetching live telemetry...'
                      : topWazeWg
                        ? `${topWazeWg.dns_name || topWazeWg.dns_id}${
                            typeof topWazeWg.avg_ping_ms === 'number' ? ` · ${topWazeWg.avg_ping_ms} ms` : ''
                          }${typeof topWazeWg.jitter_ms === 'number' ? ` · Jitter ${topWazeWg.jitter_ms}ms` : ''}${
                            topWazeWg.samples > 0
                              ? lang === 'fa'
                                ? ` · ${topWazeWg.samples} گزارش زنده`
                                : ` · ${topWazeWg.samples} live reports`
                              : ''
                          }`
                        : lang === 'fa'
                          ? 'DE Frankfurt / AE Dubai (مسیر پیشنهادی کم‌جیتر)'
                          : 'DE Frankfurt / AE Dubai (Low-Jitter Default)'}
                  </div>
                </div>
              </div>
              <span className="text-[11px] font-medium text-emerald-600 dark:text-emerald-400 shrink-0" dir="ltr">
                DE · AE · TR · NL · FI
              </span>
            </div>

            {/* Phase 3: Per-Game Process / Package Isolation Toggle + Live MTU Strip */}
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/50 dark:bg-[#181B22]/70 px-3.5 py-2.5 text-[11px]">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-slate-500 dark:text-slate-400 min-w-0">
                <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-200">
                  {isAndroid ? <Smartphone size={13} /> : <Cpu size={13} />}
                  <span>
                    {lang === 'fa' ? 'تونل اختصاصی فقط برای همین بازی' : 'Game-Only Isolated Tunnel'}
                  </span>
                </span>
                <span dir="ltr" className="font-mono text-slate-600 dark:text-slate-300">
                  {perGameTunnel
                    ? isAndroid
                      ? (selectedGame?.packageNames || []).join(', ') || 'Android Game App'
                      : (selectedGame?.processNames || []).join(', ') || 'Game Process'
                    : lang === 'fa'
                      ? 'کل ترافیک سیستم'
                      : 'Full Device TUN'}
                </span>
                <span aria-hidden="true">·</span>
                <span data-testid="gaming-effective-mtu-label" className="tabular-nums" dir="ltr">
                  MTU {effectiveMtu} · NAT Independent · UDP 5m
                </span>
              </div>

              <button
                type="button"
                role="switch"
                aria-checked={perGameTunnel}
                data-testid="gaming-per-game-tunnel-toggle"
                onClick={() => setPerGameTunnel((prev) => !prev)}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                  perGameTunnel ? 'bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                    perGameTunnel ? 'translate-x-4 rtl:-translate-x-4' : 'translate-x-1 rtl:-translate-x-1'
                  }`}
                />
              </button>
            </div>

            {/* Phase 4: Live Anti-Outage Fallback Transition Pill + Manual Tier Lock */}
            {(fallbackBanner || fallbackState?.last_transition) && (
              <div
                data-testid="gaming-fallback-transition-banner"
                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/35 bg-amber-500/[0.08] px-3.5 py-2 text-xs text-amber-800 dark:text-amber-200"
              >
                <span className="font-medium">
                  {fallbackBanner || formatFallbackTransitionText(fallbackState.last_transition, lang)}
                </span>
                <button
                  type="button"
                  onClick={() => setFallbackBanner(null)}
                  className="text-[11px] font-semibold opacity-75 hover:opacity-100"
                >
                  {lang === 'fa' ? 'بستن' : 'Dismiss'}
                </button>
              </div>
            )}

            {/* UDP Disrupted / Blocked Smart Notice with 1-Click Fallback */}
            {warpScanReport?.udp_blocked && (
              <div
                data-testid="gaming-udp-blocked-notice"
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/[0.08] px-4 py-3 text-xs"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="font-bold text-amber-800 dark:text-amber-300">
                    {lang === 'fa'
                      ? 'اپراتور شما روی UDP اختلال دارد'
                      : 'UDP Disruption Detected on Your ISP'}
                  </div>
                  <p className="text-[11px] text-amber-700/90 dark:text-amber-200/80">
                    {lang === 'fa'
                      ? 'هیچ‌یک از ۳۶ نقطه WARP روی UDP پاسخ ندادند. برای بازی بدون قطع‌شدن از Smart DNS (۰ پینگ) یا مسیر جایگزین TCP استفاده کنید.'
                      : '0/36 WARP UDP endpoints responded. Switch to Zero-Ping Smart DNS or TCP low-latency fallback.'}
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    data-testid="gaming-udp-fallback-dns-btn"
                    onClick={() => setActiveTab('dns')}
                    className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-[11px] font-semibold text-white transition-colors"
                  >
                    {lang === 'fa' ? 'تغییر به Smart DNS (۰ پینگ)' : 'Switch to Smart DNS (0ms)'}
                  </button>
                  <button
                    type="button"
                    data-testid="gaming-udp-fallback-tcp-btn"
                    onClick={() => void handleConnectTcpFallback()}
                    className="rounded-lg border border-amber-600/40 bg-white dark:bg-[#121419] px-3 py-1.5 text-[11px] font-semibold text-amber-800 dark:text-amber-200 hover:bg-amber-500/10 transition-colors"
                  >
                    {lang === 'fa' ? 'اتصال جایگزین TCP' : 'TCP Fallback'}
                  </button>
                </div>
              </div>
            )}

            {/* Local WARP Handshake Scanner + Before ← After Route Analyzer Card */}
            <div
              data-testid="gaming-route-analyzer"
              className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] p-4 space-y-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                    {lang === 'fa'
                      ? 'اسکنر خط UDP و تحلیلگر زنده مسیر (قبل ← بعد)'
                      : 'UDP Line Scanner & Live Route Analyzer (Before → After)'}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {lang === 'fa'
                      ? 'تست واقعی هندشیک WireGuard روی ۳۶ نقطه + محاسبه پینگ، جیتر و پکت‌لاس ۵ مرحله‌ای'
                      : 'Real WireGuard Type-1 handshake scan across 36 endpoints with 5-probe jitter & loss scoring'}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    data-testid="gaming-warp-scan-btn"
                    disabled={warpScanning}
                    onClick={() => void handleRunWarpUdpScan()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/[0.08] px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/15 disabled:opacity-60 transition-colors"
                  >
                    {warpScanning ? (
                      <Loader2 size={13} className="animate-spin text-emerald-500" />
                    ) : (
                      <Radar size={13} className="text-emerald-500" />
                    )}
                    <span>
                      {warpScanning
                        ? lang === 'fa'
                          ? 'در حال اسکن UDP...'
                          : 'Scanning UDP...'
                        : lang === 'fa'
                          ? 'اسکن خط و انتخاب کم‌جیترترین نود UDP'
                          : 'Scan Line & Pick Lowest-Jitter UDP'}
                    </span>
                  </button>

                  <button
                    type="button"
                    data-testid="gaming-mtu-probe-btn"
                    disabled={mtuProbing}
                    onClick={() => void handleDiscoverLineMtu()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.1] bg-white dark:bg-[#121419] px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/40 disabled:opacity-60 transition-colors tabular-nums"
                  >
                    {mtuProbing ? (
                      <Loader2 size={13} className="animate-spin text-emerald-500" />
                    ) : (
                      <Gauge size={13} className="text-emerald-500" />
                    )}
                    <span>
                      {mtuProbing
                        ? lang === 'fa'
                          ? 'تست MTU...'
                          : 'Probing MTU...'
                        : mtuReport
                          ? lang === 'fa'
                            ? `MTU خط: ${mtuReport.recommended_wg_mtu}`
                            : `Line MTU: ${mtuReport.recommended_wg_mtu}`
                          : lang === 'fa'
                            ? 'تست MTU خط'
                            : 'Test Line MTU'}
                    </span>
                  </button>

                  <button
                    type="button"
                    data-testid="gaming-route-analyze-btn"
                    disabled={routeAnalyzing}
                    onClick={() => void handleRunRouteAnalyzer()}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.1] bg-white dark:bg-[#121419] px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-white/[0.2] disabled:opacity-60 transition-colors"
                  >
                    {routeAnalyzing ? (
                      <Loader2 size={13} className="animate-spin text-emerald-500" />
                    ) : (
                      <Activity size={13} className="text-emerald-500" />
                    )}
                    <span>
                      {routeAnalyzing
                        ? lang === 'fa'
                          ? 'در حال آنالیز...'
                          : 'Analyzing...'
                        : lang === 'fa'
                          ? 'آنالیز زنده مسیر'
                          : 'Analyze Routes'}
                    </span>
                  </button>

                  <button
                    type="button"
                    data-testid="gaming-wg-connect-best-btn"
                    disabled={connectingWg}
                    onClick={() => void handleConnectBestWireguard()}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold text-white transition-colors disabled:opacity-60 ${
                      activeWgNode
                        ? 'bg-rose-600 hover:bg-rose-500'
                        : 'bg-emerald-600 hover:bg-emerald-500'
                    }`}
                  >
                    {connectingWg ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <Power size={13} />
                    )}
                    <span>
                      {activeWgNode
                        ? lang === 'fa'
                          ? 'قطع وایرگارد گیمینگ'
                          : 'Disconnect WireGuard'
                        : lang === 'fa'
                          ? 'اتصال به بهترین نود'
                          : 'Connect Best Node'}
                    </span>
                  </button>
                </div>
              </div>

              {(routeReport || (warpScanReport && warpScanReport.endpoints.length > 0)) && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  {/* Before (Direct ISP) */}
                  <div className="rounded-lg border border-slate-200/70 dark:border-white/[0.06] bg-white dark:bg-[#121419] px-3.5 py-3 space-y-1">
                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      {lang === 'fa' ? 'قبل · مسیر مستقیم اپراتور' : 'Before · Direct ISP Route'}
                    </div>
                    <div className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums" dir="ltr">
                      {routeReport?.direct_best?.avg_ping_ms != null
                        ? `${routeReport.direct_best.avg_ping_ms} ms`
                        : '—'}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                      {routeReport?.direct_best
                        ? `${routeReport.direct_best.label} · Jitter ${routeReport.direct_best.jitter_ms ?? 0}ms · Loss ${routeReport.direct_best.loss_pct}%`
                        : '—'}
                    </div>
                  </div>

                  {/* After (Scanned WARP Endpoint or Best Sentra UDP Node) */}
                  <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/[0.05] px-3.5 py-3 space-y-1">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-medium text-emerald-700 dark:text-emerald-400">
                        {lang === 'fa' ? 'بعد · کم‌جیترترین مسیر UDP' : 'After · Lowest-Jitter UDP Route'}
                      </span>
                      {(() => {
                        const beforeMs = routeReport?.direct_best?.avg_ping_ms;
                        const afterMs =
                          warpScanReport?.endpoints?.[0]?.avg_ping_ms ??
                          routeReport?.node_best?.avg_ping_ms ??
                          null;
                        const diff =
                          beforeMs != null && afterMs != null ? Math.round(beforeMs - afterMs) : null;
                        return diff != null && diff > 0 ? (
                          <span className="font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums" dir="ltr">
                            -{diff} ms
                          </span>
                        ) : null;
                      })()}
                    </div>
                    <div className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums" dir="ltr">
                      {warpScanReport?.endpoints?.[0]
                        ? `${Math.round(warpScanReport.endpoints[0].avg_ping_ms)} ms`
                        : routeReport?.node_best?.avg_ping_ms != null
                          ? `${routeReport.node_best.avg_ping_ms} ms`
                          : '—'}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-300 tabular-nums" dir="ltr">
                      {warpScanReport?.endpoints?.[0]
                        ? `WARP ${warpScanReport.endpoints[0].endpoint} · Jitter ${warpScanReport.endpoints[0].jitter_ms}ms · Loss ${warpScanReport.endpoints[0].packet_loss_pct}%`
                        : routeReport?.node_best
                          ? `${routeReport.node_best.label} · Jitter ${routeReport.node_best.jitter_ms ?? 0}ms · Loss ${routeReport.node_best.loss_pct}%`
                          : '—'}
                    </div>
                  </div>
                </div>
              )}

              {/* Top Scanned WARP UDP Endpoints */}
              {warpScanReport && warpScanReport.endpoints.length > 0 && (
                <div data-testid="gaming-warp-scan-results" className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 pt-1">
                  {warpScanReport.endpoints.slice(0, 6).map((ep, idx) => {
                    const isPicked = selectedWarpEndpoint === ep.endpoint;
                    return (
                      <button
                        key={ep.endpoint}
                        type="button"
                        onClick={() => {
                          setSelectedWarpEndpoint(ep.endpoint);
                          void handleConnectBestWireguard(null, ep.endpoint);
                        }}
                        className={`flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-start text-xs transition-colors ${
                          isPicked
                            ? 'border-emerald-500/50 bg-emerald-500/[0.08]'
                            : 'border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] hover:border-slate-300 dark:hover:border-white/[0.15]'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="font-semibold text-slate-900 dark:text-slate-100 tabular-nums truncate" dir="ltr">
                            {idx === 0 ? '#1 · ' : ''}
                            {ep.endpoint}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums" dir="ltr">
                            Jitter {ep.jitter_ms}ms · Loss {ep.packet_loss_pct}%
                          </div>
                        </div>
                        <span className="shrink-0 text-xs font-bold text-emerald-600 dark:text-emerald-400 tabular-nums" dir="ltr">
                          {Math.round(ep.avg_ping_ms)} ms
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Available Regional Low-Jitter UDP Gaming Nodes (DE / AE / TR / NL / FI) */}
            {wgLoading ? (
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                <Loader2 size={14} className="animate-spin" />
                <span>{lang === 'fa' ? 'در حال دریافت نودهای UDP گیمینگ...' : 'Loading UDP gaming nodes...'}</span>
              </div>
            ) : regionalUdpNodes.length > 0 ? (
              <div data-testid="gaming-udp-nodes-list" className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {regionalUdpNodes.slice(0, 6).map((node) => {
                  const isActive = activeWgNode?.id === node.id;
                  return (
                    <div
                      key={node.id}
                      className={`flex items-center justify-between gap-3 rounded-xl border px-3.5 py-2.5 ${
                        isActive
                          ? 'border-emerald-500/50 bg-emerald-500/[0.06]'
                          : 'border-slate-200/80 dark:border-white/[0.07] bg-slate-50/50 dark:bg-[#181B22]/70'
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {node.name}
                        </div>
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums" dir="ltr">
                          {node.region} · {String(node.protocol || 'wireguard').toUpperCase()} · {node.avg_ping_ms ?? '—'}ms · Jitter {node.jitter_ms ?? 0}ms · Loss {node.packet_loss_pct ?? 0}%
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {node.public_key && (
                          <button
                            type="button"
                            onClick={() => void handleCopyWgConf(node)}
                            aria-label="Copy WireGuard config"
                            className="rounded-lg border border-slate-200/80 dark:border-white/[0.1] p-1.5 text-slate-600 dark:text-slate-300 hover:text-emerald-500"
                          >
                            {copiedConfId === node.id ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void handleConnectBestWireguard(node)}
                          className="rounded-lg bg-emerald-600 hover:bg-emerald-500 px-2.5 py-1 text-[11px] font-semibold text-white"
                        >
                          {isActive
                            ? lang === 'fa'
                              ? 'متصل'
                              : 'Connected'
                            : lang === 'fa'
                              ? 'اتصال'
                              : 'Connect'}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-slate-50/50 dark:bg-[#181B22]/50 px-3.5 py-2.5 text-xs text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-2">
                  <Wifi size={14} />
                  <span>
                    {lang === 'fa'
                      ? 'با کلیک روی «اسکن خط و انتخاب کم‌جیترترین نود UDP» بهترین مسیر کم‌تاخیر به صورت خودکار انتخاب می‌شود.'
                      : 'Click Scan Line to probe the lowest-jitter UDP gaming route automatically.'}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => void loadWgNodes()}
                  className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-semibold shrink-0"
                >
                  <RefreshCw size={12} />
                  <span>{lang === 'fa' ? 'بروزرسانی' : 'Refresh'}</span>
                </button>
              </div>
            )}

            {/* Phase 4: Compact Anti-Outage Fallback Tier Lock Selector */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-slate-50/40 dark:bg-[#181B22]/50 px-3.5 py-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-600 dark:text-slate-300">
                <Lock size={12} className="text-slate-400" />
                <span>
                  {lang === 'fa'
                    ? 'سپر ضدقطعی ۴ لایه (قفل مسیر دلخواه):'
                    : '4-Tier Anti-Outage Ladder (Tier Lock):'}
                </span>
              </span>
              <select
                data-testid="gaming-fallback-tier-lock-select"
                disabled={fallbackLockBusy}
                value={fallbackState?.locked_tier || 'auto'}
                onChange={(e) => void handleChangeFallbackTierLock(e.target.value)}
                className="rounded-lg border border-slate-200/80 dark:border-white/[0.1] bg-white dark:bg-[#121419] px-2.5 py-1 text-[11px] font-medium text-slate-800 dark:text-slate-200 focus:border-emerald-500 focus:outline-none"
              >
                <option value="auto">
                  {lang === 'fa' ? 'خودکار (پله‌ای هوشمند)' : 'Auto (Smart Ladder)'}
                </option>
                <option value="smart_dns_zero_ping">
                  {lang === 'fa' ? 'لایه ۱: Smart DNS (۰ پینگ)' : 'Tier 1: Smart DNS (0ms)'}
                </option>
                <option value="warp_wireguard">
                  {lang === 'fa' ? 'لایه ۲: WARP WireGuard' : 'Tier 2: WARP WireGuard'}
                </option>
                <option value="resilient_udp">
                  {lang === 'fa' ? 'لایه ۳: Hysteria2 / TUIC' : 'Tier 3: Hysteria2 / TUIC'}
                </option>
                <option value="tcp_reality_rescue">
                  {lang === 'fa' ? 'لایه ۴: Reality TCP پایدار' : 'Tier 4: TCP Reality Rescue'}
                </option>
              </select>
            </div>

            {/* Phase 3 (Windows Desktop Only): Collapsible Reversible Network Booster (QoS / MMCSS) */}
            {!isAndroid && (
              <div
                data-testid="windows-net-booster-panel"
                className="rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/40 dark:bg-[#181B22]/50 overflow-hidden"
              >
                <button
                  type="button"
                  data-testid="windows-net-booster-toggle"
                  onClick={() => setWinBoostOpen((v) => !v)}
                  className="flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-xs font-semibold text-slate-800 dark:text-slate-200 hover:bg-slate-100/60 dark:hover:bg-white/[0.03] transition-colors"
                >
                  <span className="inline-flex items-center gap-2">
                    <SlidersHorizontal size={13} className="text-emerald-500" />
                    <span>
                      {lang === 'fa'
                        ? 'بهینه‌ساز شبکه ویندوز (QoS / MMCSS)'
                        : 'Windows Network Booster (QoS / MMCSS)'}
                    </span>
                    {winBoostStatus?.applied && (
                      <span className="rounded-md bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                        {lang === 'fa' ? 'فعال' : 'Active'}
                      </span>
                    )}
                  </span>
                  <ChevronDown
                    size={14}
                    className={`text-slate-400 transition-transform ${winBoostOpen ? 'rotate-180' : ''}`}
                  />
                </button>

                {winBoostOpen && (
                  <div className="border-t border-slate-200/70 dark:border-white/[0.06] px-3.5 py-3 space-y-2.5 text-[11px]">
                    <p className="text-slate-500 dark:text-slate-400 leading-relaxed">
                      {lang === 'fa'
                        ? 'اولویت‌بندی بسته‌های UDP بازی (DSCP 46) و حذف محدودیت MMCSS ویندوز با پشتیبان‌گیری خودکار و قابلیت بازگشت کامل به حالت پیش‌فرض.'
                        : 'Applies MMCSS gaming priority and DSCP 46 QoS policy for the selected game executable with full automatic registry backup.'}
                    </p>
                    {winBoostStatus?.requires_admin && (
                      <div className="rounded-lg border border-amber-500/35 bg-amber-500/[0.08] px-3 py-2 text-amber-800 dark:text-amber-300">
                        {lang === 'fa'
                          ? 'برای اعمال یا بازگردانی تغییرات رجیستری و QoS، سنترا را با دسترسی Administrator اجرا کنید.'
                          : 'Run Sentra as Windows Administrator to apply or restore MMCSS and QoS settings.'}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        data-testid="windows-net-booster-apply-btn"
                        disabled={winBoostBusy}
                        onClick={() => void handleApplyWindowsNetBoost()}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-60 transition-colors"
                      >
                        {winBoostBusy ? (
                          <Loader2 size={12} className="animate-spin" />
                        ) : (
                          <Zap size={12} />
                        )}
                        <span>
                          {lang === 'fa' ? 'اعمال بهینه‌سازی بازی' : 'Apply Game Boost'}
                        </span>
                      </button>

                      <button
                        type="button"
                        data-testid="windows-net-booster-restore-btn"
                        disabled={winBoostBusy}
                        onClick={() => void handleRestoreWindowsNetBoost()}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.1] bg-white dark:bg-[#121419] px-3 py-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-white/[0.2] disabled:opacity-60 transition-colors"
                      >
                        <RotateCcw size={12} />
                        <span>
                          {lang === 'fa' ? 'بازگشت به حالت پیش‌فرض' : 'Restore Defaults'}
                        </span>
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* ================================================================= */}
        {/* CURATED 22-GAME CATALOG (PLATFORM FILTER + ZERO TRUNCATION CARDS) */}
        {/* ================================================================= */}
        <div className="space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            {/* Platform Filter: All / Windows / Android */}
            <div className="inline-flex items-center gap-1 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#121419] p-1 self-start">
              {[
                { id: 'all', labelFa: 'همه (۲۲)', labelEn: 'All (22)' },
                { id: 'windows', labelFa: 'ویندوز (۱۲)', labelEn: 'Windows (12)' },
                { id: 'android', labelFa: 'اندروید (۱۰)', labelEn: 'Android (10)' },
              ].map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  data-testid={`gaming-platform-filter-${opt.id}`}
                  onClick={() => setPlatformFilter(opt.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition-colors ${
                    platformFilter === opt.id
                      ? 'bg-slate-900 dark:bg-white text-white dark:text-slate-900'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {lang === 'fa' ? opt.labelFa : opt.labelEn}
                </button>
              ))}
            </div>

            {/* Clean Search Input */}
            <div className="relative w-full sm:w-64">
              <Search
                size={14}
                className="pointer-events-none absolute top-1/2 -translate-y-1/2 start-3 text-slate-400"
              />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={lang === 'fa' ? 'جستجوی بازی...' : 'Search games...'}
                className="w-full rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#121419] ps-9 pe-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          </div>

          {/* Spacious Responsive Grid: min-w-0, bundled 40×40 SVG icons, full unwrapped Persian titles */}
          <div
            data-testid="gaming-games-grid"
            className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3"
          >
            {filteredGames.map((game) => {
              const isSelected = selectedGame?.id === game.id;
              const isLive = activeGamingDns?.game_id === game.id;
              const isMobile = game.platformGroup === 'android';
              const modeHint =
                game.optimizationType === 'dns_ping_boost'
                  ? lang === 'fa'
                    ? 'کاهش پینگ DNS'
                    : 'DNS Ping Boost'
                  : lang === 'fa'
                  ? 'ضدتحریم هوشمند'
                  : 'Anti-Sanction DNS';

              return (
                <button
                  key={game.id}
                  type="button"
                  data-testid="gaming-game-card"
                  onClick={() => {
                    setSelectedGameId(game.id);
                    setDnsRaceReport(null);
                    setRouteReport(null);
                  }}
                  className={`flex items-center gap-3.5 rounded-2xl border p-3.5 text-start transition-colors min-w-0 ${
                    isSelected
                      ? 'border-emerald-500/50 bg-emerald-500/[0.06] dark:bg-emerald-500/[0.08]'
                      : 'border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] hover:border-slate-300 dark:hover:border-white/[0.16]'
                  }`}
                >
                  <img
                    src={game.iconPath}
                    alt={lang === 'fa' ? game.displayTitleFa : game.displayTitleEn}
                    width={40}
                    height={40}
                    loading="lazy"
                    className="h-10 w-10 shrink-0 rounded-xl border border-slate-200/70 dark:border-white/[0.08]"
                  />
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[13px] font-bold leading-snug text-slate-900 dark:text-slate-100">
                        {lang === 'fa' ? game.displayTitleFa : game.displayTitleEn}
                      </span>
                      {isLive && (
                        <span className="shrink-0 text-[10px] font-semibold text-emerald-600 dark:text-emerald-400">
                          {lang === 'fa' ? 'متصل' : 'Active'}
                        </span>
                      )}
                    </div>
                    <div className="text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                      <span>{isMobile ? (lang === 'fa' ? 'اندروید' : 'Android') : (lang === 'fa' ? 'ویندوز' : 'Windows')}</span>
                      <span aria-hidden="true"> · </span>
                      <span>{modeHint}</span>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
};
