import React, { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Loader2, Share2, Users, Wifi } from 'lucide-react';
import type { ConnectionStatus, LanShareInfo } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import {
  detectClientPlatform,
  getLanShareStatusNative,
  isTauriRuntime,
  shareInstalledApkNative,
  toggleLanShareNative,
} from '../services/api';
import { buildQrSvgPath, generateQrMatrix } from '../utils/qrSvg';

interface LanShareCardProps {
  lang: Language;
  connectionStatus: ConnectionStatus;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
  onShowToast?: (kind: 'success' | 'error' | 'info', text: string) => void;
}

export const LanShareCard: React.FC<LanShareCardProps> = ({
  lang,
  connectionStatus,
  onLogEvent,
  onShowToast,
}) => {
  const [info, setInfo] = useState<LanShareInfo | null>(null);
  const [toggling, setToggling] = useState(false);
  const [sharingApk, setSharingApk] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isConnected = connectionStatus === 'connected';
  const isAndroid = detectClientPlatform() === 'android';

  useEffect(() => {
    if (!isConnected) {
      setInfo(null);
      return;
    }
    let cancelled = false;
    const poll = async () => {
      const current = await getLanShareStatusNative();
      if (!cancelled) {
        setInfo(current && current.enabled ? current : null);
      }
    };
    void poll();
    const timer = window.setInterval(() => {
      void poll();
    }, 4000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [isConnected]);

  const qrSvg = useMemo(() => {
    if (!info?.enabled || !info.qr_payload) return null;
    try {
      const matrix = generateQrMatrix(info.qr_payload);
      return buildQrSvgPath(matrix, 2);
    } catch {
      return null;
    }
  }, [info]);

  const handleToggle = async () => {
    if (toggling) return;
    setError(null);
    const nextEnabled = !(info?.enabled);
    if (nextEnabled && !isConnected) {
      setError(t(lang, 'lanShareNeedVpn'));
      return;
    }
    setToggling(true);
    try {
      const updated = await toggleLanShareNative(nextEnabled);
      setInfo(updated.enabled ? updated : null);
      onLogEvent?.(
        'INFO',
        updated.enabled
          ? `[LAN] Hotspot proxy bridge active at ${updated.ip}:${updated.port}`
          : '[LAN] Hotspot proxy bridge disabled.'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onShowToast?.('error', msg);
    } finally {
      setToggling(false);
    }
  };

  const handleCopy = async (field: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => setCopiedField(null), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  const handleShareApk = async () => {
    if (sharingApk) return;
    setSharingApk(true);
    setError(null);
    try {
      const res = await shareInstalledApkNative();
      onLogEvent?.('INFO', `[APK] Shared offline installer ${res.file_name} (${res.size_bytes} bytes).`);
      onShowToast?.(
        'success',
        lang === 'fa' ? `فایل نصبی ${res.file_name} آماده ارسال شد.` : `Ready to share ${res.file_name}.`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onShowToast?.('error', msg);
    } finally {
      setSharingApk(false);
    }
  };

  return (
    <section
      data-testid="lan-share-card"
      className="rounded-xl border border-slate-200 dark:border-[#262A34] bg-[#14161B] text-slate-100 p-4 space-y-3"
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-2.5 min-w-0">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] text-emerald-400">
            <Wifi size={16} strokeWidth={1.75} />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-bold text-slate-100">{t(lang, 'lanShareTitle')}</h3>
            <p className="mt-0.5 text-[11px] leading-snug text-slate-400">
              {t(lang, 'lanShareDesc')}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          {(isAndroid || !isTauriRuntime()) && (
            <button
              type="button"
              disabled={sharingApk}
              data-testid="share-installed-apk-btn"
              onClick={() => void handleShareApk()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#262A34] bg-[#0B0C0F] hover:border-emerald-500/50 px-2.5 py-1.5 text-[11px] font-semibold text-slate-200 transition-colors duration-75"
            >
              {sharingApk ? <Loader2 size={13} className="animate-spin" /> : <Share2 size={13} className="text-emerald-400" />}
              <span>{t(lang, 'lanShareOfflineApkBtn')}</span>
            </button>
          )}

          <button
            type="button"
            role="switch"
            dir="ltr"
            disabled={toggling || (!isConnected && !info?.enabled)}
            data-testid="lan-share-toggle"
            aria-checked={Boolean(info?.enabled)}
            aria-label={t(lang, 'lanShareTitle')}
            onClick={() => void handleToggle()}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full disabled:opacity-40 transition-colors duration-75 ${
              info?.enabled ? 'bg-emerald-600' : 'bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 rounded-full bg-white ${
                info?.enabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>
      </div>

      {!isConnected && (
        <div className="rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-2 text-[11px] text-slate-400">
          {t(lang, 'lanShareNeedVpn')}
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

      {info?.enabled && (
        <div
          data-testid="lan-share-active-panel"
          className="grid grid-cols-1 sm:grid-cols-[164px_1fr] gap-4 border-t border-[#262A34] pt-3"
        >
          {qrSvg && (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-[#262A34] bg-white p-2.5">
              <svg
                viewBox={`0 0 ${qrSvg.viewBoxSize} ${qrSvg.viewBoxSize}`}
                className="h-36 w-36"
                role="img"
                aria-label="Sentra LAN Share QR"
              >
                <rect width={qrSvg.viewBoxSize} height={qrSvg.viewBoxSize} fill="#ffffff" />
                <path d={qrSvg.pathD} fill="#0b0c0f" />
              </svg>
            </div>
          )}

          <div className="space-y-2 text-xs">
            <div className="flex items-center justify-between rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3 py-1.5">
              <span className="inline-flex items-center gap-1.5 text-slate-400">
                <Users size={13} className="text-emerald-400" />
                <span>{t(lang, 'lanSharePeersLabel')}</span>
              </span>
              <span
                data-testid="lan-share-peers-count"
                className="font-mono font-bold tabular-nums text-emerald-400"
              >
                {info.peers_count}
              </span>
            </div>

            <div className="text-[11px] font-semibold text-slate-400">
              {t(lang, 'lanShareHttpSocksHint')}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 font-mono text-[11px] tabular-nums" dir="ltr">
              {[
                { key: 'addr', label: 'SOCKS5/HTTP', value: `${info.ip}:${info.port}` },
                { key: 'user', label: 'USER', value: info.username },
                { key: 'pass', label: 'PASS', value: info.password },
                { key: 'qr', label: 'URI', value: info.qr_payload },
              ].map((row) => (
                <button
                  key={row.key}
                  type="button"
                  onClick={() => void handleCopy(row.key, row.value)}
                  className="flex items-center justify-between gap-2 rounded-lg border border-[#262A34] bg-[#0B0C0F] px-2.5 py-1.5 text-left hover:border-emerald-500/40 transition-colors duration-75"
                >
                  <span className="truncate text-slate-300">
                    <span className="text-slate-500">{row.label}: </span>
                    {row.value}
                  </span>
                  {copiedField === row.key ? (
                    <Check size={12} className="shrink-0 text-emerald-400" />
                  ) : (
                    <Copy size={12} className="shrink-0 text-slate-500" />
                  )}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
