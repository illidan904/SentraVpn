import React, { useEffect, useRef, useState } from 'react';
import {
  Camera,
  Check,
  ImageUp,
  Loader2,
  Radio,
  Router,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  X,
} from 'lucide-react';
import { type Language, t } from '../i18n/translations';
import {
  bootstrapBridgeDnsTxtNative,
  connectViaLanBridgeNative,
  importOfflineBridgeBlobNative,
  setRelayModeNative,
} from '../services/api';
import {
  decodeQrFromImageData,
  decodeQrFromImageFile,
  parseLanBridgeQr,
} from '../utils/offlineBridge';

export type OfflineBridgeTab = 'offline' | 'lan' | 'dns';

interface OfflineBridgeModalProps {
  lang: Language;
  open: boolean;
  initialTab?: OfflineBridgeTab;
  relayMode: boolean;
  onChangeRelayMode: (enabled: boolean) => void;
  onClose: () => void;
  onConnected?: (label: string) => void;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
}

export const OfflineBridgeModal: React.FC<OfflineBridgeModalProps> = ({
  lang,
  open,
  initialTab = 'offline',
  relayMode,
  onChangeRelayMode,
  onClose,
  onConnected,
  onLogEvent,
}) => {
  const [tab, setTab] = useState<OfflineBridgeTab>(initialTab);
  const [blobInput, setBlobInput] = useState('');
  const [pubkeyOverride, setPubkeyOverride] = useState('');
  const [showPubkeyInput, setShowPubkeyInput] = useState(false);
  const [lanInput, setLanInput] = useState('');
  const [dnsDomain, setDnsDomain] = useState('sentravpn.net');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const scanTimerRef = useRef<number | null>(null);

  useEffect(() => {
    if (open) {
      setTab(initialTab);
      setError(null);
      setStatusMsg(null);
    } else {
      stopCamera();
    }
    return () => {
      stopCamera();
    };
  }, [open, initialTab]);

  function stopCamera() {
    if (scanTimerRef.current) {
      window.clearInterval(scanTimerRef.current);
      scanTimerRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }

  const applyScannedQrText = (scanned: string) => {
    const clean = scanned.trim();
    if (clean.startsWith('sentra-lan://')) {
      setTab('lan');
      setLanInput(clean);
      setStatusMsg(lang === 'fa' ? 'کد QR شبکه محلی خوانده شد.' : 'LAN QR payload captured.');
    } else {
      setTab('offline');
      setBlobInput(clean);
      setStatusMsg(lang === 'fa' ? 'کد QR بسته آفلاین خوانده شد.' : 'Offline bridge QR captured.');
    }
    setError(null);
  };

  const handleQrFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setError(null);
    setStatusMsg(null);
    try {
      const decoded = await decodeQrFromImageFile(file);
      if (!decoded) {
        setError(
          lang === 'fa'
            ? 'هیچ کد QR معتبری در تصویر انتخاب‌شده شناسایی نشد.'
            : 'No valid QR code found in the selected image.'
        );
        return;
      }
      applyScannedQrText(decoded);
    } catch {
      setError(
        lang === 'fa'
          ? 'خواندن تصویر QR با خطا مواجه شد.'
          : 'Failed to read QR code from image.'
      );
    }
  };

  const handleStartCamera = async () => {
    if (cameraActive) {
      stopCamera();
      return;
    }
    setError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setError(
        lang === 'fa'
          ? 'دوربین در این دستگاه یا مرورگر در دسترس نیست. از آپلود تصویر یا متن استفاده کنید.'
          : 'Camera access is unavailable here. Use QR image upload or paste text.'
      );
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setCameraActive(true);
      window.setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          void videoRef.current.play().catch(() => {});
        }
      }, 40);

      const canvas = document.createElement('canvas');
      scanTimerRef.current = window.setInterval(() => {
        const video = videoRef.current;
        if (!video || video.readyState < 2 || video.videoWidth === 0 || video.videoHeight === 0) {
          return;
        }
        canvas.width = video.videoWidth;
        canvas.height = video.videoHeight;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
        const frame = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const found = decodeQrFromImageData(frame.data, frame.width, frame.height);
        if (found) {
          stopCamera();
          applyScannedQrText(found);
        }
      }, 280);
    } catch {
      stopCamera();
      setError(
        lang === 'fa'
          ? 'دسترسی به دوربین رد شد یا دوربین فعالی یافت نشد.'
          : 'Camera permission denied or no camera available.'
      );
    }
  };

  const handleImportOffline = async (connectNow: boolean) => {
    const raw = blobInput.trim();
    if (!raw) {
      setError(
        lang === 'fa'
          ? 'لطفاً کد sentra-bridge://v1/... را وارد کنید.'
          : 'Please paste a sentra-bridge://v1/... payload.'
      );
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await importOfflineBridgeBlobNative(raw, {
        pubkeyOverride: pubkeyOverride.trim() || undefined,
        connectNow,
      });
      const summary = t(lang, 'offlineBundleSummary', {
        nodes: res.nodes_count,
        relays: res.relays_count,
      });
      setStatusMsg(summary);
      onLogEvent?.('INFO', `[Bridge] Imported offline signed bundle: ${res.nodes_count} node(s), ${res.relays_count} relay(s).`);
      if (connectNow) {
        onConnected?.('Offline Bridge');
        onClose();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onLogEvent?.('ERROR', `[Bridge] Offline bundle failed: ${msg}`);
    } finally {
      setBusy(false);
    }
  };

  const handleDnsBootstrap = async () => {
    const domain = dnsDomain.trim();
    if (!domain) {
      setError(lang === 'fa' ? 'دامنه پل ارتباطی را وارد کنید.' : 'Enter a bridge domain.');
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await bootstrapBridgeDnsTxtNative(domain, {
        pubkeyOverride: pubkeyOverride.trim() || undefined,
        connectNow: true,
      });
      const summary = t(lang, 'offlineBundleSummary', {
        nodes: res.nodes_count,
        relays: res.relays_count,
      });
      setStatusMsg(summary);
      onLogEvent?.('INFO', `[DNS] Bootstrapped signed bridge bundle from ${domain}: ${summary}`);
      onConnected?.(`DNS Bridge (${domain})`);
      onClose();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onLogEvent?.('ERROR', `[DNS] Bridge TXT bootstrap failed: ${msg}`);
    } finally {
      setBusy(false);
    }
  };

  const handleConnectLan = async () => {
    const raw = lanInput.trim();
    if (!raw) {
      setError(
        lang === 'fa'
          ? 'کد sentra-lan://v1/... دستگاه همسایه را وارد یا اسکن کنید.'
          : 'Paste or scan a sentra-lan://v1/... payload.'
      );
      return;
    }
    setBusy(true);
    setError(null);
    setStatusMsg(null);
    try {
      const parsed = parseLanBridgeQr(raw);
      await connectViaLanBridgeNative(raw);
      onLogEvent?.('INFO', `[LAN] Connected via neighbor device ${parsed.ip}:${parsed.port}`);
      onConnected?.(`LAN (${parsed.ip}:${parsed.port})`);
      onClose();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onLogEvent?.('ERROR', `[LAN] Neighbor connect failed: ${msg}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRelayToggle = (next: boolean) => {
    onChangeRelayMode(next);
    void setRelayModeNative(next).catch(() => {});
  };

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t(lang, 'emergencyModalTitle')}
      data-testid="offline-bridge-modal"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4"
    >
      <div className="w-full max-w-lg rounded-xl border border-[#262A34] bg-[#14161B] text-slate-100">
        <div className="flex items-start justify-between gap-3 border-b border-[#262A34] px-5 py-4">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
              <ShieldCheck size={16} strokeWidth={1.75} />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-bold text-slate-100">
                {t(lang, 'emergencyModalTitle')}
              </h2>
              <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                {t(lang, 'emergencyModalDesc')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg border border-[#262A34] bg-[#0B0C0F] p-1.5 text-slate-400 hover:text-white transition-none"
          >
            <X size={15} />
          </button>
        </div>

        {/* High-density utility tab switcher */}
        <div className="grid grid-cols-3 gap-1 border-b border-[#262A34] bg-[#0B0C0F] p-1.5">
          {[
            { id: 'offline' as const, label: t(lang, 'emergencyTabOffline'), icon: ShieldCheck },
            { id: 'lan' as const, label: t(lang, 'emergencyTabLan'), icon: Wifi },
            { id: 'dns' as const, label: t(lang, 'emergencyTabDns'), icon: Radio },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                data-testid={`bridge-modal-tab-${item.id}`}
                onClick={() => {
                  setTab(item.id);
                  setError(null);
                  setStatusMsg(null);
                }}
                className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-2 py-2 text-xs font-semibold transition-colors duration-75 ${
                  active
                    ? 'bg-[#1C1F26] text-emerald-400 border border-[#2E3440]'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon size={13} />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </div>

        <div className="p-5 space-y-4">
          {/* Shared QR Scanner toolbar for Offline & LAN */}
          {(tab === 'offline' || tab === 'lan') && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept="image/*"
                  onChange={handleQrFileChange}
                  className="hidden"
                />
                <button
                  type="button"
                  data-testid="bridge-scan-qr-file-btn"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-emerald-500/50 transition-colors duration-75"
                >
                  <ImageUp size={14} className="text-emerald-400" />
                  <span>{t(lang, 'offlineScanQrFile')}</span>
                </button>
                <button
                  type="button"
                  data-testid="bridge-camera-scan-btn"
                  onClick={() => void handleStartCamera()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-emerald-500/50 transition-colors duration-75"
                >
                  <Camera size={14} className={cameraActive ? 'text-rose-400' : 'text-emerald-400'} />
                  <span>
                    {cameraActive ? t(lang, 'offlineCameraStop') : t(lang, 'offlineCameraStart')}
                  </span>
                </button>
              </div>
              {tab === 'offline' && (
                <button
                  type="button"
                  onClick={() => setShowPubkeyInput((v) => !v)}
                  className="text-[11px] font-medium text-slate-400 hover:text-slate-200 underline"
                >
                  {lang === 'fa' ? 'کلید عمومی دلخواه' : 'Pubkey override'}
                </button>
              )}
            </div>
          )}

          {cameraActive && (
            <div className="overflow-hidden rounded-lg border border-emerald-500/40 bg-black">
              <video ref={videoRef} playsInline muted className="h-44 w-full object-cover" />
            </div>
          )}

          {tab === 'offline' && (
            <div className="space-y-3">
              <div>
                <label
                  htmlFor="offline-bridge-blob-input"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t(lang, 'offlineBlobLabel')}
                </label>
                <textarea
                  id="offline-bridge-blob-input"
                  data-testid="offline-bridge-blob-input"
                  dir="ltr"
                  rows={4}
                  value={blobInput}
                  onChange={(e) => setBlobInput(e.target.value)}
                  placeholder={t(lang, 'offlineBlobPlaceholder')}
                  className="w-full rounded-lg border border-[#262A34] bg-[#0B0C0F] p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              {showPubkeyInput && (
                <div>
                  <label
                    htmlFor="offline-bridge-pubkey-input"
                    className="mb-1 block text-[11px] font-medium text-slate-400"
                  >
                    {t(lang, 'offlinePubkeyLabel')}
                  </label>
                  <input
                    id="offline-bridge-pubkey-input"
                    type="text"
                    dir="ltr"
                    value={pubkeyOverride}
                    onChange={(e) => setPubkeyOverride(e.target.value)}
                    placeholder="Ed25519 Base64URL / Hex / SPKI"
                    className="w-full rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                </div>
              )}

              {/* Domestic Relay Chaining Toggle */}
              <div className="flex items-center justify-between gap-3 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2.5">
                <div className="flex items-start gap-2 min-w-0">
                  <Router size={15} className="mt-0.5 shrink-0 text-emerald-400" />
                  <div className="min-w-0">
                    <div className="text-xs font-semibold text-slate-200">
                      {t(lang, 'relayModeTitle')}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      {t(lang, 'relayModeDesc')}
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  dir="ltr"
                  data-testid="bridge-relay-mode-switch"
                  aria-checked={relayMode}
                  onClick={() => handleRelayToggle(!relayMode)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-75 ${
                    relayMode ? 'bg-emerald-600' : 'bg-slate-700'
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 rounded-full bg-white ${
                      relayMode ? 'translate-x-5' : 'translate-x-0.5'
                    }`}
                  />
                </button>
              </div>

              <div className="flex flex-col sm:flex-row gap-2">
                <button
                  type="button"
                  disabled={busy}
                  data-testid="offline-import-connect-btn"
                  onClick={() => void handleImportOffline(true)}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2.5 text-xs font-bold text-white transition-colors duration-75"
                >
                  {busy && <Loader2 size={14} className="animate-spin" />}
                  <span>{t(lang, 'offlineImportAndConnect')}</span>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  data-testid="offline-import-only-btn"
                  onClick={() => void handleImportOffline(false)}
                  className="inline-flex items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] hover:border-emerald-500/50 disabled:opacity-50 px-3.5 py-2.5 text-xs font-semibold text-slate-200 transition-colors duration-75"
                >
                  <span>{t(lang, 'offlineImportOnly')}</span>
                </button>
              </div>
            </div>
          )}

          {tab === 'lan' && (
            <div className="space-y-3">
              <p className="text-xs leading-relaxed text-slate-400">
                {t(lang, 'lanConnectDesc')}
              </p>
              <div>
                <label
                  htmlFor="lan-bridge-qr-input"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t(lang, 'lanPayloadLabel')}
                </label>
                <textarea
                  id="lan-bridge-qr-input"
                  data-testid="lan-bridge-qr-input"
                  dir="ltr"
                  rows={3}
                  value={lanInput}
                  onChange={(e) => setLanInput(e.target.value)}
                  placeholder="sentra-lan://v1/..."
                  className="w-full rounded-lg border border-[#262A34] bg-[#0B0C0F] p-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <button
                type="button"
                disabled={busy}
                data-testid="lan-bridge-connect-btn"
                onClick={() => void handleConnectLan()}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2.5 text-xs font-bold text-white transition-colors duration-75"
              >
                {busy && <Loader2 size={14} className="animate-spin" />}
                <Wifi size={14} />
                <span>{t(lang, 'lanConnectBtn')}</span>
              </button>
            </div>
          )}

          {tab === 'dns' && (
            <div className="space-y-3">
              <div>
                <label
                  htmlFor="dns-bootstrap-domain-input"
                  className="mb-1.5 block text-xs font-semibold text-slate-300"
                >
                  {t(lang, 'dnsDomainLabel')}
                </label>
                <input
                  id="dns-bootstrap-domain-input"
                  data-testid="dns-bootstrap-domain-input"
                  type="text"
                  dir="ltr"
                  value={dnsDomain}
                  onChange={(e) => setDnsDomain(e.target.value)}
                  placeholder="sentravpn.net"
                  className="w-full rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2 font-mono text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                />
                <p className="mt-1.5 font-mono text-[11px] text-slate-400" dir="ltr">
                  _bridge.{dnsDomain.trim() || 'sentravpn.net'} · UDP/53 (178.22.122.100, 185.51.200.2, 1.1.1.1)
                </p>
              </div>

              <button
                type="button"
                disabled={busy}
                data-testid="dns-bootstrap-connect-btn"
                onClick={() => void handleDnsBootstrap()}
                className="w-full inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2.5 text-xs font-bold text-white transition-colors duration-75"
              >
                {busy && <Loader2 size={14} className="animate-spin" />}
                <Radio size={14} />
                <span>{t(lang, 'dnsBootstrapBtn')}</span>
              </button>
            </div>
          )}

          {error && (
            <div
              role="alert"
              data-testid="offline-bridge-error"
              className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
            >
              <ShieldAlert size={15} className="mt-0.5 shrink-0 text-rose-400" />
              <span className="break-words">{error}</span>
            </div>
          )}

          {statusMsg && !error && (
            <div
              role="status"
              data-testid="offline-bridge-status"
              className="flex items-start gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200"
            >
              <Check size={15} className="mt-0.5 shrink-0 text-emerald-400" />
              <span>{statusMsg}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
