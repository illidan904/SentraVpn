import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  Copy,
  Gamepad2,
  Globe,
  Play,
  Plus,
  Power,
  Search,
  ShieldCheck,
  Square,
  Trash2,
  Wifi,
  Zap,
} from 'lucide-react';
import {
  GAMING_DNS_PROVIDERS,
  addCustomGamingDns,
  loadCustomGamingDns,
  removeCustomGamingDns,
} from '../data/gamingDns.js';
import { GAME_PROFILES, getGameProfileById } from '../data/gameProfiles.js';
import {
  IRAN_ISP_PROFILES,
  getIranIspById,
  resolveCanonicalGamingDnsId,
} from '../../../shared/iranIsps.js';
import {
  analyzeGamingConnection,
  connectGamingDns,
  detectIpv6Support,
  disconnectGamingDns,
  probeDualHopLatency,
  resolveEffectiveSecondaryDns,
  submitGamingDnsTelemetry,
} from '../services/gamingAnalyzer.js';
import { useNetworkRoaming } from '../hooks/useNetworkRoaming';
import { buildHybridGamingSingboxConfig } from '../utils/hybridGamingConfig.js';
import { isTauriRuntime } from '../services/api';
import { t } from '../i18n/translations';

const HYBRID_MODE_STORAGE_KEY = 'sentra_gaming_hybrid_mode_v1';
const ISP_OVERRIDE_STORAGE_KEY = 'sentra_gaming_isp_override_v1';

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
 *   outbounds?: import('../types/sentra').LiveOutboundNode[];
 *   personalConfigs?: import('../types/sentra').PersonalConfigItem[];
 *   activeGamingDns?: import('../types/sentra').ActiveGamingDnsState | null;
 *   bypassIranSites?: boolean;
 *   onChangeActiveGamingDns?: (next: import('../types/sentra').ActiveGamingDnsState | null) => void;
 *   onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
 *   onPushLog?: (level: 'INFO' | 'WARN' | 'ERROR' | 'SYNC', message: string) => void;
 * }} props
 */
export const GamingView = ({
  lang,
  outbounds = [],
  personalConfigs = [],
  activeGamingDns = null,
  bypassIranSites = true,
  onChangeActiveGamingDns,
  onShowToast,
  onPushLog,
}) => {
  const [selectedGameId, setSelectedGameId] = useState('valorant');
  const [selectedIspOverride, setSelectedIspOverride] = useState(getInitialIspOverride);
  const [customProviders, setCustomProviders] = useState(() => loadCustomGamingDns());
  const [filterTab, setFilterTab] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [hybridMode, setHybridMode] = useState(getInitialHybridMode);

  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState({ completed: 0, total: 0 });
  const [scanResults, setScanResults] = useState([]);
  const [bestResult, setBestResult] = useState(null);
  const [fallbackResult, setFallbackResult] = useState(null);

  const [ipv6Status, setIpv6Status] = useState({
    checked: false,
    supported: false,
    latencyMs: null,
  });
  const [dualHopLive, setDualHopLive] = useState(true);
  const [dualHopSample, setDualHopSample] = useState(null);

  const [applyingId, setApplyingId] = useState(null);
  const [disconnectingDns, setDisconnectingDns] = useState(false);
  const [copiedId, setCopiedId] = useState(null);

  const [customName, setCustomName] = useState('');
  const [customPrimary, setCustomPrimary] = useState('');
  const [customSecondary, setCustomSecondary] = useState('');
  const [customError, setCustomError] = useState('');

  const abortRef = useRef(null);
  const isTauri = isTauriRuntime();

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
      // Re-check IPv6 capability on the new network bearer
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

  // Dual-Hop Live Ping Ticker (every 5s while Gaming Mode DNS is active or live monitor enabled)
  useEffect(() => {
    if (!activeGamingDns || !dualHopLive) {
      return;
    }
    let cancelled = false;
    const runProbe = async () => {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
      const sample = await probeDualHopLatency(selectedGame);
      if (!cancelled) {
        setDualHopSample(sample);
      }
    };
    void runProbe();
    const timer = window.setInterval(() => {
      void runProbe();
    }, 5000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [activeGamingDns, dualHopLive, selectedGame]);

  useEffect(() => {
    return () => {
      if (abortRef.current) {
        abortRef.current.abort();
        abortRef.current = null;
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

  const handleConnectProvider = useCallback(
    async (provider) => {
      setApplyingId(provider.id);
      try {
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
    [scanResults, selectedGame, lang, onChangeActiveGamingDns, onPushLog, onShowToast]
  );

  const handleDisconnectGamingDns = useCallback(async () => {
    setDisconnectingDns(true);
    try {
      await disconnectGamingDns();
      onChangeActiveGamingDns?.(null);
      onPushLog?.('INFO', '[Gaming] Default ISP DNS restored.');
      onShowToast?.('info', t(lang, 'gamingDisconnectedToast'));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      onShowToast?.('error', msg);
    } finally {
      setDisconnectingDns(false);
    }
  }, [lang, onChangeActiveGamingDns, onPushLog, onShowToast]);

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

  return (
    <div
      data-testid="gaming-view"
      className="flex-1 overflow-y-auto px-4 py-5 pb-24 md:px-6 md:py-6 md:pb-8"
    >
      <div className="mx-auto max-w-6xl space-y-4">
        {/* Header Row + Detected ISP Badge */}
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 dark:border-slate-800 pb-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <Gamepad2 size={20} className="shrink-0 text-emerald-500" />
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

        {/* Active Gaming DNS Session Banner */}
        {activeGamingDns && (
          <div
            data-testid="gaming-active-banner"
            className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/[0.08] px-4 py-3"
          >
            <div className="min-w-0 space-y-1">
              <div className="flex items-center gap-2 text-xs font-bold text-emerald-700 dark:text-emerald-300">
                <ShieldCheck size={16} className="shrink-0" />
                <span>
                  {t(lang, 'gamingActiveBannerTitle')}: {activeGamingDns.provider_name}
                </span>
                <span className="rounded border border-emerald-500/35 px-1.5 py-0.5 font-mono text-[10px] uppercase">
                  {activeGamingDns.apply_mode === 'web_guide' ? 'WEB' : 'TUN'}
                </span>
              </div>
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
              {!isTauri && (
                <div className="text-[11px] text-slate-600 dark:text-slate-300">
                  <span className="font-semibold">{t(lang, 'gamingWebOsGuideTitle')}: </span>
                  {t(lang, 'gamingWebOsGuideSteps')}
                </div>
              )}
            </div>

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

            {/* Dual-Hop Live Ping Ticker (Local ISP Edge vs Target Game Server every 5s) */}
            <div
              data-testid="gaming-dual-hop-ticker"
              className="w-full flex flex-wrap items-center justify-between gap-2 border-t border-emerald-500/25 pt-2.5 text-[11px]"
            >
              <div className="flex flex-wrap items-center gap-3">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-700 dark:text-slate-200">
                  <Activity size={13} className="text-emerald-500" />
                  <span>{t(lang, 'gamingDualHopTitle')}</span>
                </span>
                <span className="flex items-center gap-1 text-slate-600 dark:text-slate-300">
                  <span>{t(lang, 'gamingDualHopLocalEdge')}:</span>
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
                <span className="flex items-center gap-1 text-slate-600 dark:text-slate-300">
                  <span>{t(lang, 'gamingDualHopGameTarget')}:</span>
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
                {dualHopSample && (
                  <span
                    className={`rounded border px-1.5 py-0.5 font-medium ${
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
              </div>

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
        )}

        {/* Control Bar: Game & Operator Selectors + Scan Launcher + ISP Recommendation + Hybrid Mode */}
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
          {/* Left: Game + ISP Selector & Scan Launcher */}
          <div className="lg:col-span-7 rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1628] p-4 space-y-3">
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
                  className={`inline-flex w-full items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-semibold transition-colors duration-75 ${
                    scanning
                      ? 'border border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300 hover:bg-rose-500/25'
                      : 'bg-emerald-600 text-white hover:bg-emerald-500'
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

            {/* Game Route Metadata + Progress Bar */}
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
              <span>{selectedGame.publisher[lang] || selectedGame.publisher.en}</span>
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
                  disabled={applyingId === bestResult.provider.id}
                  onClick={() => void handleConnectProvider(bestResult.provider)}
                  className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 transition-colors duration-75 disabled:opacity-50"
                >
                  {applyingId === bestResult.provider.id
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
              className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1628] p-3.5"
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
                  disabled={applyingId === recommendedIspEntry.provider.id}
                  onClick={() => void handleConnectProvider(recommendedIspEntry.provider)}
                  className="shrink-0 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20 transition-colors duration-75 disabled:opacity-50"
                >
                  {t(lang, 'gamingConnectBtn')}
                </button>
              </div>
            </div>

            {/* Hybrid Gaming Mode Toggle Card */}
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1628] p-3.5 space-y-2.5">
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

        {/* Category Filter Tabs + Search + Compact Custom DNS Form */}
        <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1628] p-3.5 space-y-3">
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
        <div className="overflow-hidden rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0D1628]">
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
                              disabled={applyingId === provider.id}
                              onClick={() => void handleConnectProvider(provider)}
                              className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition-colors duration-75 ${
                                isActive
                                  ? 'border border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                                  : 'bg-slate-900 dark:bg-emerald-600 text-white hover:bg-slate-700 dark:hover:bg-emerald-500'
                              }`}
                            >
                              {applyingId === provider.id
                                ? t(lang, 'gamingConnectingBtn')
                                : t(lang, 'gamingConnectBtn')}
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
    </div>
  );
};
export default GamingView;
