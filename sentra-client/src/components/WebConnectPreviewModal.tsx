import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  Globe,
  Link2,
  Smartphone,
  X,
} from 'lucide-react';
import type { ActiveServerSelection } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import { openExternalUrl, resolveWebSubscriptionLinks } from '../services/api';

interface WebConnectPreviewModalProps {
  lang: Language;
  open: boolean;
  connectCode?: string | null;
  planTier?: string | null;
  activeServer?: ActiveServerSelection | null;
  onClose: () => void;
}

export const WebConnectPreviewModal: React.FC<WebConnectPreviewModalProps> = ({
  lang,
  open,
  connectCode,
  planTier,
  activeServer,
  onClose,
}) => {
  const [copiedField, setCopiedField] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setCopiedField(null);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const links = resolveWebSubscriptionLinks({ connectCode, planTier });

  const handleCopy = async (field: string, value: string | null) => {
    if (!value) return;
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(field);
      window.setTimeout(() => {
        setCopiedField((prev) => (prev === field ? null : prev));
      }, 1800);
    } catch {
      // Clipboard may be unavailable in restricted contexts
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="web-connect-preview-title"
      data-testid="web-connect-preview-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 px-4 py-6"
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6 shadow-2xl space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/12 text-emerald-600 dark:text-emerald-400">
              <Globe size={20} />
            </div>
            <div className="min-w-0">
              <h2
                id="web-connect-preview-title"
                className="text-base font-bold text-slate-900 dark:text-white"
              >
                {t(lang, 'webConnectPreviewTitle')}
              </h2>
              <p className="mt-0.5 text-xs leading-5 text-slate-500 dark:text-slate-400">
                {t(lang, 'webConnectPreviewDesc')}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label={t(lang, 'closeModalAria')}
            className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X size={18} />
          </button>
        </div>

        {/* Active Server & 8-digit Code */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3.5 py-2.5">
            <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
              {t(lang, 'webConnectActiveServer')}
            </div>
            <div className="mt-0.5 truncate text-xs font-bold text-slate-900 dark:text-white">
              {activeServer ? `${activeServer.flag} ${activeServer.name}` : t(lang, 'autoSelect')}
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 px-3.5 py-2.5">
            <div className="min-w-0">
              <div className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                {t(lang, 'accountConnectCodeLabel')}
              </div>
              <div
                dir="ltr"
                className="font-mono text-sm font-bold tracking-widest text-slate-900 dark:text-white tabular-nums"
              >
                {links.connectCode || '—'}
              </div>
            </div>
            {links.connectCode && (
              <button
                type="button"
                onClick={() => void handleCopy('code', links.connectCode)}
                className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1.5 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50"
              >
                {copiedField === 'code' ? <Check size={13} className="text-emerald-500" /> : <Copy size={13} />}
                <span>{copiedField === 'code' ? t(lang, 'webConnectCopied') : t(lang, 'copy')}</span>
              </button>
            )}
          </div>
        </div>

        {/* Subscription & Hiddify / iOS Export Links */}
        {links.iosExportUrl ? (
          <div className="space-y-2.5 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40 p-3.5">
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-slate-200">
                  <Link2 size={14} className="text-emerald-500" />
                  <span>Hiddify / sing-box ({links.exportTier})</span>
                </span>
                <button
                  type="button"
                  data-testid="web-copy-hiddify-btn"
                  onClick={() => void handleCopy('hiddify', links.iosExportUrl)}
                  className="inline-flex items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50"
                >
                  {copiedField === 'hiddify' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                  <span>
                    {copiedField === 'hiddify'
                      ? t(lang, 'webConnectCopied')
                      : t(lang, 'webConnectCopyHiddify')}
                  </span>
                </button>
              </div>
              <div
                dir="ltr"
                className="truncate rounded-lg border border-slate-200/80 dark:border-slate-800 bg-white dark:bg-slate-900 px-2.5 py-1.5 font-mono text-[11px] text-slate-600 dark:text-slate-300"
              >
                {links.iosExportUrl}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1">
              {links.hiddifyImportUrl && (
                <a
                  href={links.hiddifyImportUrl}
                  className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 px-3 py-2 text-xs font-bold text-white"
                >
                  <ExternalLink size={14} />
                  <span>{t(lang, 'webConnectOpenHiddify')}</span>
                </a>
              )}
              {links.iosConnectPageUrl && (
                <button
                  type="button"
                  onClick={() => void openExternalUrl(links.iosConnectPageUrl!)}
                  className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 hover:border-emerald-500/50 px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200"
                >
                  <Smartphone size={14} />
                  <span>{t(lang, 'webConnectOpenIosSetup')}</span>
                </button>
              )}
            </div>

            {links.iosProfileUrl && (
              <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-200/70 dark:border-slate-800">
                <span className="truncate font-mono text-[11px] text-slate-500 dark:text-slate-400" dir="ltr">
                  {links.iosProfileUrl}
                </span>
                <button
                  type="button"
                  data-testid="web-copy-ios-profile-btn"
                  onClick={() => void handleCopy('ios', links.iosProfileUrl)}
                  className="inline-flex shrink-0 items-center gap-1 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-2.5 py-1 text-[11px] font-semibold text-slate-700 dark:text-slate-200 hover:border-emerald-500/50"
                >
                  {copiedField === 'ios' ? <Check size={12} className="text-emerald-500" /> : <Copy size={12} />}
                  <span>
                    {copiedField === 'ios'
                      ? t(lang, 'webConnectCopied')
                      : t(lang, 'webConnectCopyIosProfile')}
                  </span>
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-700 dark:text-amber-300">
            {t(lang, 'webConnectNeedCode')}
          </div>
        )}

        {/* Native App Download Buttons */}
        <div className="grid grid-cols-2 gap-2.5 pt-1">
          <button
            type="button"
            onClick={() => void openExternalUrl(links.windowsDownloadUrl)}
            className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 hover:border-emerald-500/50 px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200"
          >
            <Download size={14} />
            <span>{t(lang, 'webConnectDownloadWindows')}</span>
          </button>
          <button
            type="button"
            onClick={() => void openExternalUrl(links.androidDownloadUrl)}
            className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 hover:border-emerald-500/50 px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200"
          >
            <Download size={14} />
            <span>{t(lang, 'webConnectDownloadAndroid')}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
