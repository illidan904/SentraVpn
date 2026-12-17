import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  HandHeart,
  Loader2,
  Radio,
  ShieldCheck,
  Users,
} from 'lucide-react';
import type { AllowedRelayTarget, VolunteerBridgeStats } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import {
  claimPeerBridgeOffer,
  fetchBridgeRelayTargets,
  getVolunteerBridgeStatsNative,
  pollVolunteerAnswer,
  startVolunteerRelayBridgeNative,
  startWebrtcPeerForwarderNative,
  stopVolunteerRelayBridgeNative,
  submitPeerBridgeAnswer,
  submitVolunteerOffer,
} from '../services/api';
import { formatBytes } from '../utils/proxyParser';
import {
  VolunteerQuotaTracker,
  compressSdpCode,
  decompressSdpCode,
  isAllowedVolunteerRelayTarget,
} from '../utils/offlineBridge';

interface VolunteerBridgePanelProps {
  lang: Language;
  onConnectedAsPeer?: (label: string) => void;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
  onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
}

const CAP_GB_OPTIONS = [1, 2, 5, 10, 20];
const MBPS_OPTIONS = [2, 5, 10, 20];

function waitForIceGathering(pc: RTCPeerConnection, timeoutMs = 2400): Promise<void> {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      pc.removeEventListener('icegatheringstatechange', onState);
      resolve();
    };
    const onState = () => {
      if (pc.iceGatheringState === 'complete') done();
    };
    pc.addEventListener('icegatheringstatechange', onState);
    window.setTimeout(done, timeoutMs);
  });
}

function wireDataChannelToWebSocket(
  dc: RTCDataChannel,
  wsPort: number,
  wsToken: string,
  onBytes?: (count: number) => void,
  onClose?: () => void
): WebSocket {
  dc.binaryType = 'arraybuffer';
  const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/?token=${encodeURIComponent(wsToken)}`);
  ws.binaryType = 'arraybuffer';

  const pendingToWs: ArrayBuffer[] = [];
  const pendingToDc: ArrayBuffer[] = [];

  ws.onopen = () => {
    while (pendingToWs.length > 0) {
      const buf = pendingToWs.shift();
      if (buf) ws.send(buf);
    }
  };
  dc.onopen = () => {
    while (pendingToDc.length > 0 && dc.readyState === 'open') {
      const buf = pendingToDc.shift();
      if (buf) dc.send(buf);
    }
  };

  dc.onmessage = (ev) => {
    if (ev.data instanceof ArrayBuffer) {
      onBytes?.(ev.data.byteLength);
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(ev.data);
      } else if (ws.readyState === WebSocket.CONNECTING) {
        pendingToWs.push(ev.data);
      }
    }
  };
  ws.onmessage = (ev) => {
    if (ev.data instanceof ArrayBuffer) {
      onBytes?.(ev.data.byteLength);
      if (dc.readyState === 'open') {
        dc.send(ev.data);
      } else if (dc.readyState === 'connecting') {
        pendingToDc.push(ev.data);
      }
    }
  };

  ws.onclose = () => {
    if (dc.readyState === 'open') dc.close();
    onClose?.();
  };
  dc.onclose = () => {
    if (ws.readyState === WebSocket.OPEN) ws.close();
    onClose?.();
  };

  return ws;
}

export const VolunteerBridgePanel: React.FC<VolunteerBridgePanelProps> = ({
  lang,
  onConnectedAsPeer,
  onLogEvent,
  onShowToast,
}) => {
  const [targets, setTargets] = useState<AllowedRelayTarget[]>([]);
  const [stunServers, setStunServers] = useState<string[]>(['stun:stun.l.google.com:19302']);
  const [selectedTargetId, setSelectedTargetId] = useState<string>('');
  const [dailyCapGb, setDailyCapGb] = useState<number>(5);
  const [maxMbps, setMaxMbps] = useState<number>(10);

  const [volunteerEnabled, setVolunteerEnabled] = useState(false);
  const [stats, setStats] = useState<VolunteerBridgeStats | null>(null);
  const [busy, setBusy] = useState(false);
  const [peerBusy, setPeerBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [manualOfferCode, setManualOfferCode] = useState<string>('');
  const [manualInputCode, setManualInputCode] = useState<string>('');
  const [copiedManual, setCopiedManual] = useState(false);

  const trackerRef = useRef<VolunteerQuotaTracker | null>(null);
  if (!trackerRef.current) {
    trackerRef.current = new VolunteerQuotaTracker({ dailyCapGb, maxMbps });
  }
  const [quotaSnapshot, setQuotaSnapshot] = useState(() => trackerRef.current!.getSnapshot());

  const activePcRef = useRef<RTCPeerConnection | null>(null);
  const activeWsRef = useRef<WebSocket | null>(null);
  const pollTimerRef = useRef<number | null>(null);
  const statsTimerRef = useRef<number | null>(null);

  const cleanupPeerConnection = () => {
    if (pollTimerRef.current) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (statsTimerRef.current) {
      window.clearInterval(statsTimerRef.current);
      statsTimerRef.current = null;
    }
    if (activeWsRef.current) {
      try {
        activeWsRef.current.close();
      } catch {
        // ignore
      }
      activeWsRef.current = null;
    }
    if (activePcRef.current) {
      try {
        activePcRef.current.close();
      } catch {
        // ignore
      }
      activePcRef.current = null;
    }
  };

  useEffect(() => {
    trackerRef.current?.setLimits(dailyCapGb, maxMbps);
    setQuotaSnapshot(trackerRef.current!.getSnapshot());
  }, [dailyCapGb, maxMbps]);

  useEffect(() => {
    let cancelled = false;
    void fetchBridgeRelayTargets()
      .then((res) => {
        if (cancelled) return;
        setTargets(res.allowed_relay_targets);
        setStunServers(res.stun_servers);
        if (res.allowed_relay_targets.length > 0) {
          setSelectedTargetId((prev) => prev || res.allowed_relay_targets[0].id);
        }
      })
      .catch(() => {
        // Keep panel usable for offline manual SDP if signaling unreachable
      });
    return () => {
      cancelled = true;
      cleanupPeerConnection();
    };
  }, []);

  const selectedTarget = useMemo(
    () => targets.find((item) => item.id === selectedTargetId) || targets[0] || null,
    [targets, selectedTargetId]
  );

  const stopVolunteer = async () => {
    cleanupPeerConnection();
    setVolunteerEnabled(false);
    setManualOfferCode('');
    try {
      await stopVolunteerRelayBridgeNative();
    } catch {
      // ignore
    }
    setStats(null);
    onLogEvent?.('INFO', '[Volunteer] Relay bridge stopped.');
  };

  const handleToggleVolunteer = async () => {
    if (busy) return;
    setError(null);
    if (volunteerEnabled) {
      setBusy(true);
      try {
        await stopVolunteer();
      } finally {
        setBusy(false);
      }
      return;
    }

    const snap = trackerRef.current!.getSnapshot();
    if (snap.isPausedQuota) {
      setError(t(lang, 'volunteerQuotaPaused'));
      return;
    }

    let currentTargets = targets;
    let currentStun = stunServers;
    if (currentTargets.length === 0) {
      try {
        const fetched = await fetchBridgeRelayTargets();
        currentTargets = fetched.allowed_relay_targets;
        currentStun = fetched.stun_servers;
        setTargets(currentTargets);
        setStunServers(currentStun);
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
        return;
      }
    }

    const target = currentTargets.find((t) => t.id === selectedTargetId) || currentTargets[0];
    if (!target || !isAllowedVolunteerRelayTarget(target.host, target.port, currentTargets)) {
      setError(
        lang === 'fa'
          ? 'هیچ سرور رله مجاز (Allowlisted) برای شروع همیار یافت نشد.'
          : 'No verified allowed relay target is available.'
      );
      return;
    }

    if (typeof RTCPeerConnection === 'undefined') {
      setError(
        lang === 'fa'
          ? 'مرورگر یا WebView این دستگاه از WebRTC پشتیبانی نمی‌کند.'
          : 'WebRTC is unavailable in this environment.'
      );
      return;
    }

    setBusy(true);
    cleanupPeerConnection();
    try {
      const nativeStats = await startVolunteerRelayBridgeNative({
        targetHost: target.host,
        targetPort: target.port,
        allowlist: currentTargets,
        dailyCapGb,
        maxMbps,
      });
      setStats(nativeStats);
      setVolunteerEnabled(true);

      const pc = new RTCPeerConnection({
        iceServers: currentStun.map((urls) => ({ urls })),
      });
      activePcRef.current = pc;
      const dc = pc.createDataChannel('sentra-relay', { ordered: true });
      activeWsRef.current = wireDataChannelToWebSocket(
        dc,
        nativeStats.ws_port,
        nativeStats.ws_token,
        (delta) => {
          const next = trackerRef.current!.recordBytes(delta);
          setQuotaSnapshot(next);
          if (next.isPausedQuota) {
            void stopVolunteer();
          }
        }
      );

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await waitForIceGathering(pc);
      const localSdp = pc.localDescription?.sdp || offer.sdp || '';

      const compactOffer = await compressSdpCode({
        kind: 'offer',
        sdp: localSdp,
        target_id: target.id,
      });
      setManualOfferCode(compactOffer);

      try {
        const submitted = await submitVolunteerOffer({
          offer_sdp: localSdp,
          relay_target_id: target.id,
          daily_cap_gb: dailyCapGb,
          max_mbps: maxMbps,
        });
        onLogEvent?.(
          'INFO',
          `[Volunteer] Registered WebRTC relay offer (session ${submitted.session_id.slice(0, 8)}, cap ${dailyCapGb}GB @ ${maxMbps}Mbps).`
        );

        pollTimerRef.current = window.setInterval(() => {
          void pollVolunteerAnswer(submitted.session_id, submitted.volunteer_secret)
            .then(async (res) => {
              if (res.matched && res.answer_sdp && activePcRef.current) {
                if (pollTimerRef.current) {
                  window.clearInterval(pollTimerRef.current);
                  pollTimerRef.current = null;
                }
                if (activePcRef.current.signalingState === 'have-local-offer') {
                  await activePcRef.current.setRemoteDescription({
                    type: 'answer',
                    sdp: res.answer_sdp,
                  });
                  onLogEvent?.('INFO', '[Volunteer] Peer matched via signaling broker.');
                }
              }
            })
            .catch(() => {
              // Session expired or polling error; manual SDP remains valid for current PC
            });
        }, 2500);
      } catch {
        onLogEvent?.(
          'WARN',
          '[Volunteer] Broker unreachable; ready for manual sentra-sdp://v1/... copy-paste exchange.'
        );
      }

      statsTimerRef.current = window.setInterval(() => {
        void getVolunteerBridgeStatsNative().then((latest) => {
          if (!latest) return;
          setStats(latest);
          if (latest.is_paused_quota) {
            void stopVolunteer();
          }
        });
      }, 3000);
    } catch (err) {
      cleanupPeerConnection();
      setVolunteerEnabled(false);
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onShowToast?.('error', msg);
    } finally {
      setBusy(false);
    }
  };

  const handleConnectAsPeer = async () => {
    if (peerBusy) return;
    if (typeof RTCPeerConnection === 'undefined') {
      setError(
        lang === 'fa'
          ? 'WebRTC در این دستگاه پشتیبانی نمی‌شود.'
          : 'WebRTC is unavailable in this environment.'
      );
      return;
    }
    setPeerBusy(true);
    setError(null);
    cleanupPeerConnection();
    try {
      const claim = await claimPeerBridgeOffer();
      if (!claim.matched || !claim.offer_sdp || !claim.session_id || !claim.claim_secret) {
        throw new Error(
          lang === 'fa'
            ? 'در حال حاضر همیار آنلاین دیگری منتظر نیست. می‌توانید از تبادل دستی SDP استفاده کنید.'
            : 'No waiting volunteer offer found right now.'
        );
      }
      const forwarder = await startWebrtcPeerForwarderNative(true);
      const pc = new RTCPeerConnection({
        iceServers: claim.stun_servers.map((urls) => ({ urls })),
      });
      activePcRef.current = pc;
      pc.ondatachannel = (ev) => {
        activeWsRef.current = wireDataChannelToWebSocket(
          ev.channel,
          forwarder.ws_port,
          forwarder.ws_token
        );
      };

      await pc.setRemoteDescription({ type: 'offer', sdp: claim.offer_sdp });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitForIceGathering(pc);

      await submitPeerBridgeAnswer({
        session_id: claim.session_id,
        claim_secret: claim.claim_secret,
        answer_sdp: pc.localDescription?.sdp || answer.sdp || '',
      });

      onLogEvent?.('INFO', `[Peer] Connected via Volunteer WebRTC Bridge (SOCKS 127.0.0.1:${forwarder.socks_port}).`);
      onConnectedAsPeer?.('WebRTC Volunteer Bridge');
      onShowToast?.(
        'success',
        lang === 'fa' ? 'درخواست اتصال به همیار ارسال شد.' : 'Connected via Volunteer Bridge.'
      );
    } catch (err) {
      cleanupPeerConnection();
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onShowToast?.('error', msg);
    } finally {
      setPeerBusy(false);
    }
  };

  const handleApplyManualCode = async () => {
    const raw = manualInputCode.trim();
    if (!raw) return;
    setError(null);
    try {
      const parsed = await decompressSdpCode(raw);
      if (parsed.kind === 'answer') {
        if (!activePcRef.current) {
          throw new Error(
            lang === 'fa'
              ? 'ابتدا همیار اتصال را فعال کنید تا نشست آماده دریافت پاسخ باشد.'
              : 'Enable Volunteer Relay first.'
          );
        }
        await activePcRef.current.setRemoteDescription({ type: 'answer', sdp: parsed.sdp });
        setManualInputCode('');
        onShowToast?.('success', lang === 'fa' ? 'پاسخ همتا اعمال شد.' : 'Peer answer applied.');
        return;
      }

      // Peer accepting a manual Offer from a Volunteer
      cleanupPeerConnection();
      const forwarder = await startWebrtcPeerForwarderNative(true);
      const pc = new RTCPeerConnection({
        iceServers: stunServers.map((urls) => ({ urls })),
      });
      activePcRef.current = pc;
      pc.ondatachannel = (ev) => {
        activeWsRef.current = wireDataChannelToWebSocket(
          ev.channel,
          forwarder.ws_port,
          forwarder.ws_token
        );
      };
      await pc.setRemoteDescription({ type: 'offer', sdp: parsed.sdp });
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await waitForIceGathering(pc);
      const compactAnswer = await compressSdpCode({
        kind: 'answer',
        sdp: pc.localDescription?.sdp || answer.sdp || '',
      });
      setManualOfferCode(compactAnswer);
      setManualInputCode('');
      onConnectedAsPeer?.('WebRTC Manual Peer');
      onShowToast?.(
        'success',
        lang === 'fa'
          ? 'کد پاسخ ساخته شد؛ آن را برای همیار ارسال کنید.'
          : 'Answer code ready — send it back to the volunteer.'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
    }
  };

  const handleCopyManual = async () => {
    if (!manualOfferCode) return;
    try {
      await navigator.clipboard.writeText(manualOfferCode);
      setCopiedManual(true);
      window.setTimeout(() => setCopiedManual(false), 1600);
    } catch {
      // ignore
    }
  };

  const displayedBytes = Math.max(
    stats?.bytes_relayed_today ?? 0,
    quotaSnapshot.bytesRelayedToday
  );
  const pausedByQuota = Boolean(stats?.is_paused_quota || quotaSnapshot.isPausedQuota);

  return (
    <section
      data-testid="volunteer-bridge-panel"
      className="rounded-xl border border-slate-200 dark:border-[#262A34] bg-[#14161B] text-slate-100 p-5 space-y-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] text-emerald-400">
            <HandHeart size={17} strokeWidth={1.75} />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-sm font-bold text-slate-100">{t(lang, 'volunteerPanelTitle')}</h2>
              <span className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                <ShieldCheck size={11} />
                <span>{t(lang, 'volunteerTransitBadge')}</span>
              </span>
            </div>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              {t(lang, 'volunteerPanelDesc')}
            </p>
          </div>
        </div>

        <button
          type="button"
          role="switch"
          dir="ltr"
          disabled={busy}
          data-testid="volunteer-bridge-toggle"
          aria-checked={volunteerEnabled}
          aria-label={t(lang, 'volunteerEnableToggle')}
          onClick={() => void handleToggleVolunteer()}
          className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full disabled:opacity-50 transition-colors duration-75 ${
            volunteerEnabled ? 'bg-emerald-600' : 'bg-slate-700'
          }`}
        >
          <span
            className={`inline-block h-4 w-4 rounded-full bg-white ${
              volunteerEnabled ? 'translate-x-6' : 'translate-x-1'
            }`}
          />
        </button>
      </div>

      {/* Controls grid: Daily Cap, Max Mbps, Verified Transit Target */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="rounded-lg border border-[#262A34] bg-[#0B0C0F] p-3">
          <div className="mb-1.5 text-[11px] font-semibold text-slate-400">
            {t(lang, 'volunteerDailyCapLabel')}
          </div>
          <div className="flex flex-wrap gap-1" dir="ltr">
            {CAP_GB_OPTIONS.map((gb) => (
              <button
                key={gb}
                type="button"
                disabled={volunteerEnabled}
                onClick={() => setDailyCapGb(gb)}
                className={`rounded px-2 py-1 font-mono text-[11px] font-semibold tabular-nums transition-colors duration-75 ${
                  dailyCapGb === gb
                    ? 'bg-emerald-600 text-white'
                    : 'bg-[#14161B] text-slate-300 border border-[#262A34] disabled:opacity-50'
                }`}
              >
                {gb} GB
              </button>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-[#262A34] bg-[#0B0C0F] p-3">
          <div className="mb-1.5 text-[11px] font-semibold text-slate-400">
            {t(lang, 'volunteerMaxSpeedLabel')}
          </div>
          <div className="flex flex-wrap gap-1" dir="ltr">
            {MBPS_OPTIONS.map((mbps) => (
              <button
                key={mbps}
                type="button"
                disabled={volunteerEnabled}
                onClick={() => setMaxMbps(mbps)}
                className={`rounded px-2 py-1 font-mono text-[11px] font-semibold tabular-nums transition-colors duration-75 ${
                  maxMbps === mbps
                    ? 'bg-emerald-600 text-white'
                    : 'bg-[#14161B] text-slate-300 border border-[#262A34] disabled:opacity-50'
                }`}
              >
                {mbps} Mbps
              </button>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-[#262A34] bg-[#0B0C0F] p-3">
          <label
            htmlFor="volunteer-target-select"
            className="mb-1.5 block text-[11px] font-semibold text-slate-400"
          >
            {t(lang, 'volunteerTargetLabel')}
          </label>
          <select
            id="volunteer-target-select"
            disabled={volunteerEnabled || targets.length === 0}
            value={selectedTarget?.id || ''}
            onChange={(e) => setSelectedTargetId(e.target.value)}
            dir="ltr"
            className="w-full rounded border border-[#262A34] bg-[#14161B] px-2 py-1.5 font-mono text-[11px] text-slate-200 focus:border-emerald-500 focus:outline-none"
          >
            {targets.length === 0 ? (
              <option value="">Sentra Entry Allowlist</option>
            ) : (
              targets.map((tgt) => (
                <option key={tgt.id} value={tgt.id}>
                  {tgt.label || `${tgt.host}:${tgt.port}`}
                </option>
              ))
            )}
          </select>
        </div>
      </div>

      {/* Live Quota & Peer Counters */}
      <div className="grid grid-cols-2 gap-3 text-xs">
        <div className="flex items-center justify-between rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2">
          <span className="text-slate-400">{t(lang, 'volunteerStatsRelayed')}</span>
          <span className="font-mono font-semibold tabular-nums text-emerald-400" dir="ltr">
            {formatBytes(displayedBytes)} / {dailyCapGb} GB
          </span>
        </div>
        <div className="flex items-center justify-between rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2">
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            <Users size={13} className="text-emerald-400" />
            <span>{t(lang, 'volunteerStatsPeers')}</span>
          </span>
          <span className="font-mono font-semibold tabular-nums text-slate-100">
            {stats?.active_peers ?? 0}
          </span>
        </div>
      </div>

      {pausedByQuota && (
        <div
          role="alert"
          data-testid="volunteer-quota-paused-alert"
          className="flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
        >
          <AlertTriangle size={14} className="shrink-0 text-amber-400" />
          <span>{t(lang, 'volunteerQuotaPaused')}</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          {error}
        </div>
      )}

      {/* Peer Fallback Connect + Manual Offline SDP Exchange */}
      <div className="border-t border-[#262A34] pt-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="text-xs font-semibold text-slate-300">
            {t(lang, 'volunteerManualSdpTitle')}
          </span>
          <button
            type="button"
            disabled={peerBusy}
            data-testid="volunteer-connect-peer-btn"
            onClick={() => void handleConnectAsPeer()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/45 bg-emerald-500/10 hover:bg-emerald-500/20 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-emerald-300 transition-colors duration-75"
          >
            {peerBusy ? <Loader2 size={13} className="animate-spin" /> : <Radio size={13} />}
            <span>{t(lang, 'volunteerConnectPeerBtn')}</span>
          </button>
        </div>

        {manualOfferCode && (
          <div className="flex items-center justify-between gap-2 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2">
            <span className="truncate font-mono text-[11px] text-emerald-300" dir="ltr">
              {manualOfferCode}
            </span>
            <button
              type="button"
              onClick={() => void handleCopyManual()}
              className="inline-flex shrink-0 items-center gap-1 rounded border border-[#262A34] bg-[#14161B] px-2 py-1 text-[11px] font-semibold text-slate-200"
            >
              {copiedManual ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
              <span>{copiedManual ? t(lang, 'copied') : t(lang, 'copy')}</span>
            </button>
          </div>
        )}

        <div className="flex gap-2">
          <input
            type="text"
            dir="ltr"
            data-testid="volunteer-manual-sdp-input"
            value={manualInputCode}
            onChange={(e) => setManualInputCode(e.target.value)}
            placeholder="sentra-sdp://v1/..."
            className="flex-1 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-1.5 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
          />
          <button
            type="button"
            disabled={!manualInputCode.trim()}
            onClick={() => void handleApplyManualCode()}
            className="shrink-0 rounded-lg border border-[#262A34] bg-[#1C1F26] hover:border-emerald-500/50 disabled:opacity-40 px-3 py-1.5 text-xs font-semibold text-slate-200 transition-colors duration-75"
          >
            {t(lang, 'volunteerApplyCodeBtn')}
          </button>
        </div>
      </div>
    </section>
  );
};
