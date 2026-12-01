import React, { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Crown, ExternalLink, KeyRound, Sparkles, X } from 'lucide-react';
import { type Language, t } from '../i18n/translations';
import { openExternalUrl } from '../services/api';

interface UpgradeModalProps {
  lang: Language;
  open: boolean;
  botUsername: string;
  currentPlanLabel?: string;
  onClose: () => void;
  onRedeemLicense: (licenseKey: string) => Promise<{ message?: string }>;
}

const LICENSE_KEY_REGEX = /^SENTRA-[A-Z0-9]{4}-[A-Z0-9]{4}$/;

export const UpgradeModal: React.FC<UpgradeModalProps> = ({
  lang,
  open,
  botUsername,
  currentPlanLabel,
  onClose,
  onRedeemLicense,
}) => {
  const [licenseKey, setLicenseKey] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setSuccessMsg(null);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const cleanBot = (botUsername || 'SentraVPNBot').replace(/^@/, '').trim() || 'SentraVPNBot';
  const telegramBotUrl = `https://t.me/${encodeURIComponent(cleanBot)}`;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);

    const normalized = licenseKey.trim().toUpperCase();
    if (!LICENSE_KEY_REGEX.test(normalized)) {
      setError(t(lang, 'licenseInvalidFormat'));
      return;
    }

    setSubmitting(true);
    try {
      const res = await onRedeemLicense(normalized);
      setLicenseKey('');
      setSuccessMsg(res.message || t(lang, 'licenseSuccessDefault'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t(lang, 'licenseInvalidFormat'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="upgrade-modal-title"
      data-testid="upgrade-modal"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/75 px-4 py-6"
    >
      <div className="animate-sentra-view w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 sm:p-6 shadow-2xl space-y-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-emerald-500/12 text-emerald-600 dark:text-emerald-400">
              <Crown size={20} />
            </div>
            <div className="min-w-0">
              <h2
                id="upgrade-modal-title"
                className="text-base font-bold text-slate-900 dark:text-white"
              >
                {t(lang, 'upgradeModalTitle')}
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {t(lang, 'upgradeModalSubtitle')}
                {currentPlanLabel ? ` · ${currentPlanLabel}` : ''}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label={t(lang, 'closeModalAria')}
            className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-xl text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 active:scale-95 transition"
          >
            <X size={18} />
          </button>
        </div>

        {/* Plan Comparison Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="rounded-xl border border-slate-200/90 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 p-4 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-bold text-slate-900 dark:text-white">Sentra Pro</span>
              <span className="font-mono text-xs font-bold text-emerald-600 dark:text-emerald-400 tabular-nums">
                {lang === 'fa' ? '۳۰۰,۰۰۰ ت' : 'Pro'}
              </span>
            </div>
            <p className="text-xs leading-5 text-slate-600 dark:text-slate-400">
              {t(lang, 'upgradeProSummary')}
            </p>
          </div>

          <div className="rounded-xl border border-slate-200/90 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 p-4 space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-bold text-slate-900 dark:text-white">Sentra Flow+</span>
              <span className="font-mono text-xs font-bold text-sky-600 dark:text-sky-400 tabular-nums">
                {lang === 'fa' ? '۱۵۰,۰۰۰ ت' : 'Flow+'}
              </span>
            </div>
            <p className="text-xs leading-5 text-slate-600 dark:text-slate-400">
              {t(lang, 'upgradeFlowSummary')}
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={() => void openExternalUrl(telegramBotUrl)}
          className="flex w-full min-h-[44px] items-center justify-center gap-2 rounded-xl bg-sky-600 hover:bg-sky-500 active:scale-[0.98] px-4 py-2.5 text-xs font-bold text-white transition"
        >
          <Sparkles size={15} />
          <span>{t(lang, 'upgradeInTelegramBtn')}</span>
          <ExternalLink size={14} className="opacity-80" />
        </button>

        {/* Integrated License Key Redemption inside Upgrade Modal */}
        <div className="border-t border-slate-200/80 dark:border-slate-800 pt-4 space-y-3">
          <div className="flex items-center gap-2">
            <KeyRound size={16} className="text-emerald-600 dark:text-emerald-400 shrink-0" />
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              {t(lang, 'licenseSectionTitle')}
            </h3>
          </div>
          <p className="text-xs leading-5 text-slate-500 dark:text-slate-400">
            {t(lang, 'licenseSectionDesc')}
          </p>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-700 dark:text-rose-300"
            >
              <AlertCircle size={15} className="mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div
              role="status"
              className="flex items-start gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-700 dark:text-emerald-300"
            >
              <CheckCircle2 size={15} className="mt-0.5 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3" noValidate>
            <input
              id="upgrade-license-key-input"
              data-testid="upgrade-license-input"
              type="text"
              dir="ltr"
              autoComplete="off"
              spellCheck={false}
              maxLength={32}
              value={licenseKey}
              onChange={(e) => setLicenseKey(e.target.value.toUpperCase())}
              placeholder={t(lang, 'licenseInputPlaceholder')}
              className="w-full min-h-[46px] rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 px-3.5 py-2.5 text-center font-mono text-sm uppercase tracking-widest text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
            />

            <button
              type="submit"
              data-testid="upgrade-license-submit"
              disabled={submitting}
              className="w-full min-h-[46px] rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] disabled:opacity-60 px-4 py-2.5 text-xs font-bold text-white shadow-sm shadow-emerald-600/20 transition"
            >
              {submitting ? t(lang, 'licenseSubmittingBtn') : t(lang, 'licenseSubmitBtn')}
            </button>
          </form>
        </div>
      </div>
    </div>
  );
};
