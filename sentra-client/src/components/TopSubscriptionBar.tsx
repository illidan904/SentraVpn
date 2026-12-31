import React from 'react';
import { Plus, RefreshCw } from 'lucide-react';
import type { BootstrapSubscription, ConnectionModeItem } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import { resolveDualQuotaSummary } from '../utils/dualQuota';
import { PWAInstallButton } from './PWAInstallButton';

interface TopSubscriptionBarProps {
  lang: Language;
  subscription: BootstrapSubscription | null;
  modes?: ConnectionModeItem[];
  syncing: boolean;
  onSync: () => void;
  onOpenAddConfig: () => void;
}

export const TopSubscriptionBar: React.FC<TopSubscriptionBarProps> = ({
  lang,
  subscription,
  syncing,
  onSync,
  onOpenAddConfig,
}) => {
  const summary = resolveDualQuotaSummary(subscription);
  const staticGb = Math.round(summary.staticQuotaBytes / (1024 * 1024 * 1024));
  const gamingGb = Math.round(summary.gamingQuotaBytes / (1024 * 1024 * 1024));

  return (
    <header className="sentra-topbar sticky top-0 z-20 flex items-center justify-between gap-3 border-b border-slate-200/80 dark:border-white/[0.07] bg-white/95 dark:bg-[#121419]/95 px-4 md:px-6 py-2.5">
      {/* Single Compact Subscription Summary (No Pills · Clean Hairline Typography) */}
      <div className="flex items-center gap-x-2.5 min-w-0 text-xs text-slate-600 dark:text-slate-400">
        <span className="font-semibold text-slate-900 dark:text-slate-100 truncate">
          {subscription
            ? lang === 'fa'
              ? summary.planLabelFa
              : summary.planLabelEn
            : t(lang, 'syncing')}
        </span>

        {subscription && (
          <>
            <span aria-hidden="true" className="hidden sm:inline text-slate-300 dark:text-slate-700">
              ·
            </span>
            <span className="hidden sm:inline tabular-nums whitespace-nowrap">
              {lang === 'fa'
                ? `${staticGb} GB آی‌پی ثابت / ${gamingGb} GB گیمینگ`
                : `${staticGb} GB Static IP / ${gamingGb} GB Gaming`}
            </span>

            <span aria-hidden="true" className="hidden lg:inline text-slate-300 dark:text-slate-700">
              ·
            </span>
            <span className="hidden lg:inline tabular-nums whitespace-nowrap">
              {lang === 'fa'
                ? `${summary.activeDevices} از ${summary.maxDevices} دستگاه`
                : `${summary.activeDevices} / ${summary.maxDevices} devices`}
            </span>

            <span aria-hidden="true" className="hidden md:inline text-slate-300 dark:text-slate-700">
              ·
            </span>
            <span className="hidden md:inline tabular-nums whitespace-nowrap text-slate-700 dark:text-slate-300">
              {lang === 'fa'
                ? `${summary.remainingDays} روز باقی‌مانده`
                : `${summary.remainingDays} days left`}
            </span>
          </>
        )}
      </div>

      {/* Minimal Action Controls */}
      <div className="flex items-center gap-2 shrink-0">
        <PWAInstallButton lang={lang} variant="compact" />
        <button
          type="button"
          onClick={onSync}
          disabled={syncing}
          aria-label={t(lang, 'refreshAria')}
          className="inline-flex h-8 w-8 sm:h-auto sm:w-auto items-center justify-center gap-1.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08] bg-white dark:bg-[#181B22] sm:px-3 sm:py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.06] disabled:opacity-60 whitespace-nowrap transition-colors duration-150"
        >
          <RefreshCw
            size={14}
            strokeWidth={1.6}
            className={syncing ? 'animate-spin text-emerald-500' : ''}
          />
          <span className="hidden sm:inline">{syncing ? t(lang, 'syncing') : t(lang, 'refresh')}</span>
        </button>

        <button
          type="button"
          onClick={onOpenAddConfig}
          aria-label={t(lang, 'addConfigAria')}
          className="inline-flex h-8 w-8 sm:h-auto sm:w-auto items-center justify-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 sm:px-3 sm:py-1.5 text-xs font-semibold text-white whitespace-nowrap transition-colors duration-150"
        >
          <Plus size={15} strokeWidth={1.75} />
          <span className="hidden sm:inline">{t(lang, 'addConfig')}</span>
        </button>
      </div>
    </header>
  );
};
