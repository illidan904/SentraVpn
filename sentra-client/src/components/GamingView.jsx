import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  Copy,
  Cpu,
  Gamepad2,
  Loader2,
  Power,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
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
  buildDefaultDnsRaceCandidates,
  fetchGamingRecommendations,
  postGamingTelemetry,
  raceGamingDnsNativeOrFallback,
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
  const [wazeLoading, setWazeLoading] = useState(false);

  // Smart DNS Racing + Zero-Ping Auth-Only Anti-Sanction state
  const [authOnlyAntiSanction, setAuthOnlyAntiSanction] = useState(true);
  const [dnsRacing, setDnsRacing] = useState(false);
  const [dnsRaceReport, setDnsRaceReport] = useState(null);
  const [selectedDnsId, setSelectedDnsId] = useState('radar_game');
  const [applyingDns, setApplyingDns] = useState(false);

  // Gaming WireGuard + Before/After Route Analyzer state
  const [wgNodes, setWgNodes] = useState([]);
  const [wgLoading, setWgLoading] = useState(false);
  const [routeAnalyzing, setRouteAnalyzing] = useState(false);
  const [routeReport, setRouteReport] = useState(null);
  const [activeWgNode, setActiveWgNode] = useState(null);
  const [connectingWg, setConnectingWg] = useState(false);
  const [copiedConfId, setCopiedConfId] = useState(null);

  const dualQuota = resolveDualQuotaSummary(subscription);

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
    return () => {
      cancelled = true;
    };
  }, []);

  // 2. Fetch "Waze of Gaming" 30-min live ISP/game recommendations whenever ISP or selected game changes
  useEffect(() => {
    let cancelled = false;
    setWazeLoading(true);
    void fetchGamingRecommendations(ispInfo.id, selectedGame?.id || 'valorant')
      .then((res) => {
        if (cancelled) return;
        setWazeRec(res);
        if (res?.recommended?.[0]?.dns_id) {
          setSelectedDnsId((prev) => (dnsRaceReport ? prev : res.recommended[0].dns_id));
        }
      })
      .finally(() => {
        if (!cancelled) setWazeLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [ispInfo.id, selectedGame?.id]);

  // 3. Load Gaming WireGuard nodes when user opens WireGuard tab
  const loadWgNodes = useCallback(async () => {
    if (!session?.subscription_token) return;
    setWgLoading(true);
    try {
      const res = await fetchWireguardGamingNodes(session.subscription_token, selectedGame?.id || 'valorant');
      const nodes = Array.isArray(res?.nodes) ? res.nodes : Array.isArray(res) ? res : [];
      setWgNodes(nodes);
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

  // Before/After Live Route Analyzer Handler (Rust native 5-probe TCP analyzer)
  const handleRunRouteAnalyzer = async () => {
    if (!selectedGame || routeAnalyzing) return;
    setRouteAnalyzing(true);
    try {
      const candidates = wgNodes.length > 0 ? wgNodes : outbounds.slice(0, 6);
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

  // Connect / Disconnect Per-Game WireGuard Tunnel (Zero Background Bufferbloat)
  const handleConnectBestWireguard = async (overrideNode = null) => {
    if (!selectedGame || connectingWg) return;
    setConnectingWg(true);
    try {
      if (activeWgNode && !overrideNode) {
        await disconnectWireguardGamingNode();
        setActiveWgNode(null);
        onShowToast?.(
          'info',
          lang === 'fa' ? 'تونل وایرگارد گیمینگ قطع شد.' : 'Gaming WireGuard disconnected.'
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
        const ep = parseWgEndpoint(targetWgNode.endpoint);
        const gamingOutbound = {
          type: 'wireguard',
          tag: 'wg-gaming',
          server: ep?.server || targetWgNode.server || '',
          server_port: ep?.port || targetWgNode.server_port || 51820,
          peer_public_key: targetWgNode.public_key,
          private_key: targetWgNode.private_key_or_template,
          local_address: ['10.7.0.2/32'],
          mtu: Number(targetWgNode.mtu || 1280),
        };
        const res = await startPerGameGamingSession({
          mode: 'gaming_wireguard',
          gameProfile: selectedGame,
          gamingOutbound,
          antiSanctionDns: activeSelectedDnsProvider.primary,
          platform: runtimePlatform,
        });
        if (!res.ok) {
          await connectWireguardGamingNode(targetWgNode, selectedGame, { platform: runtimePlatform });
        }
        setActiveWgNode(targetWgNode);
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

  const handleCopyWgConf = async (node) => {
    try {
      const conf = buildWireguardConfText(node, 1280);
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
                    {formatGbCompact(dualQuota.gamingUsedBytes)} / 20 GB
                  </span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-white/[0.08]">
                  <div
                    className="h-full rounded-full bg-sky-500 transition-all duration-300"
                    style={{ width: `${Math.max(2, dualQuota.gamingPct)}%` }}
                  />
                </div>
              </div>
            </div>

            {/* Per-Game Process / Package Isolation Preview */}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300">
                {isAndroid ? <Smartphone size={13} /> : <Cpu size={13} />}
                <span>{lang === 'fa' ? 'ایزوله‌سازی فرآیند بازی:' : 'Isolated target:'}</span>
              </span>
              <span dir="ltr" className="font-mono text-slate-600 dark:text-slate-300">
                {isAndroid
                  ? (selectedGame?.packageNames || []).join(', ') || 'Android Game App'
                  : (selectedGame?.processNames || []).join(', ') || 'Game Process'}
              </span>
              <span aria-hidden="true">·</span>
              <span dir="ltr">MTU 1280 · NAT Independent · UDP 5m</span>
            </div>

            {/* Before ← After Live Route Analyzer Card */}
            <div
              data-testid="gaming-route-analyzer"
              className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] p-4 space-y-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-xs font-bold text-slate-900 dark:text-slate-100">
                    {lang === 'fa'
                      ? 'تحلیلگر زنده مسیر (قبل ← بعد)'
                      : 'Live Route Analyzer (Before → After)'}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {lang === 'fa'
                      ? 'مقایسه پینگ، جیتر و پکت‌لاس اتصال مستقیم با نودهای وایرگارد گیمینگ'
                      : 'Compares direct regional ping, jitter & packet loss against Gaming WireGuard nodes'}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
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

              {routeReport && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  {/* Before (Direct ISP) */}
                  <div className="rounded-lg border border-slate-200/70 dark:border-white/[0.06] bg-white dark:bg-[#121419] px-3.5 py-3 space-y-1">
                    <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                      {lang === 'fa' ? 'قبل · مسیر مستقیم اپراتور' : 'Before · Direct ISP Route'}
                    </div>
                    <div className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums" dir="ltr">
                      {routeReport.direct_best?.avg_ping_ms != null
                        ? `${routeReport.direct_best.avg_ping_ms} ms`
                        : '—'}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                      {routeReport.direct_best
                        ? `${routeReport.direct_best.label} · Jitter ${routeReport.direct_best.jitter_ms ?? 0}ms · Loss ${routeReport.direct_best.loss_pct}%`
                        : '—'}
                    </div>
                  </div>

                  {/* After (Sentra Best Gaming Node) */}
                  <div className="rounded-lg border border-emerald-500/35 bg-emerald-500/[0.05] px-3.5 py-3 space-y-1">
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="font-medium text-emerald-700 dark:text-emerald-400">
                        {lang === 'fa' ? 'بعد · بهترین نود سنترا' : 'After · Best Sentra Node'}
                      </span>
                      {typeof routeReport.improvement_ms === 'number' && routeReport.improvement_ms > 0 && (
                        <span className="font-semibold text-emerald-600 dark:text-emerald-400 tabular-nums" dir="ltr">
                          -{routeReport.improvement_ms} ms
                        </span>
                      )}
                    </div>
                    <div className="text-sm font-bold text-slate-900 dark:text-slate-100 tabular-nums" dir="ltr">
                      {routeReport.node_best?.avg_ping_ms != null
                        ? `${routeReport.node_best.avg_ping_ms} ms`
                        : '—'}
                    </div>
                    <div className="text-[11px] text-slate-600 dark:text-slate-300 tabular-nums">
                      {routeReport.node_best
                        ? `${routeReport.node_best.label} · Jitter ${routeReport.node_best.jitter_ms ?? 0}ms · Loss ${routeReport.node_best.loss_pct}%`
                        : '—'}
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Available WireGuard Gaming Nodes List */}
            {wgLoading ? (
              <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                <Loader2 size={14} className="animate-spin" />
                <span>{lang === 'fa' ? 'در حال دریافت نودهای گیمینگ...' : 'Loading gaming nodes...'}</span>
              </div>
            ) : wgNodes.length > 0 ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                {wgNodes.slice(0, 6).map((node) => {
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
                          {node.region} · MTU {node.mtu || 1280}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          type="button"
                          onClick={() => void handleCopyWgConf(node)}
                          aria-label="Copy WireGuard config"
                          className="rounded-lg border border-slate-200/80 dark:border-white/[0.1] p-1.5 text-slate-600 dark:text-slate-300 hover:text-emerald-500"
                        >
                          {copiedConfId === node.id ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                        </button>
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
                      ? 'با کلیک روی «آنالیز زنده مسیر» بهترین نود کم‌تاخیر به صورت خودکار انتخاب می‌شود.'
                      : 'Click Analyze Routes to probe the lowest-latency gaming route automatically.'}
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
