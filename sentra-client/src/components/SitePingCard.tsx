import React, { useState } from 'react';
import { Globe, Loader2, Radar } from 'lucide-react';
import { type Language, t } from '../i18n/translations';
import { checkSitePing } from '../services/api';
import {
  HOME_PING_SITES,
  type SitePingResult,
  formatSitePingDisplay,
  normalizeSitePingUrl,
} from '../utils/sitePing';

interface SitePingCardProps {
  lang: Language;
  onLogEvent?: (level: 'INFO' | 'WARN' | 'ERROR', message: string) => void;
}

function categorySurfaceClass(category: SitePingResult['category']): string {
  switch (category) {
    case 'reachable':
      return 'border-emerald-500/30 bg-emerald-500/[0.06] text-emerald-700 dark:text-emerald-300';
    case 'restricted':
      return 'border-amber-500/35 bg-amber-500/[0.06] text-amber-700 dark:text-amber-300';
    default:
      return 'border-rose-500/30 bg-rose-500/[0.06] text-rose-700 dark:text-rose-300';
  }
}

export const SitePingCard: React.FC<SitePingCardProps> = ({ lang, onLogEvent }) => {
  const [customInput, setCustomInput] = useState('');
  const [customError, setCustomError] = useState<string | null>(null);
  const [testingKey, setTestingKey] = useState<string | null>(null);
  const [presetResults, setPresetResults] = useState<Record<string, SitePingResult>>({});
  const [latestCustom, setLatestCustom] = useState<{ label: string; result: SitePingResult } | null>(
    null
  );

  const runProbe = async (key: string, label: string, rawUrl: string, isCustom: boolean) => {
    setCustomError(null);
    const validated = normalizeSitePingUrl(rawUrl);
    if (!validated.ok) {
      if (isCustom) {
        setCustomError(lang === 'fa' ? validated.error : t(lang, 'sitePingInvalidUrl'));
      }
      return;
    }

    setTestingKey(key);
    try {
      const result = await checkSitePing(validated.url);
      if (isCustom) {
        setLatestCustom({ label, result });
      } else {
        setPresetResults((prev) => ({ ...prev, [key]: result }));
      }
      onLogEvent?.(
        result.category === 'reachable' ? 'INFO' : 'WARN',
        `Site Ping [${label}]: ${formatSitePingDisplay(result, lang)}`
      );
    } catch {
      const fallback: SitePingResult = {
        url: validated.url,
        ok: false,
        status_code: null,
        latency_ms: null,
        category: 'unreachable',
        message: '',
      };
      if (isCustom) {
        setLatestCustom({ label, result: fallback });
      } else {
        setPresetResults((prev) => ({ ...prev, [key]: fallback }));
      }
    } finally {
      setTestingKey((curr) => (curr === key ? null : curr));
    }
  };

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = customInput.trim();
    if (!cleaned) {
      setCustomError(t(lang, 'sitePingEmptyUrl'));
      return;
    }
    void runProbe('custom', cleaned, cleaned, true);
  };

  return (
    <section
      data-testid="site-ping-card"
      className="rounded-2xl border border-slate-200/80 dark:border-white/[0.07] bg-white dark:bg-[#121419] p-4 sm:p-5 space-y-3.5"
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-slate-100 dark:bg-[#181B22] text-emerald-600 dark:text-emerald-400">
          <Radar size={15} strokeWidth={1.6} aria-hidden="true" />
        </span>
        <div className="min-w-0">
          <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
            {t(lang, 'sitePingTitle')}
          </h3>
          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            {t(lang, 'sitePingDesc')}
          </p>
        </div>
      </div>

      {/* 5 Focused Static-IP / Trading / AI Quick-Test Targets */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2">
        {HOME_PING_SITES.map((site) => {
          const isTesting = testingKey === site.id;
          const res = presetResults[site.id];
          return (
            <button
              key={site.id}
              type="button"
              data-testid={`site-ping-preset-${site.id}`}
              disabled={testingKey !== null}
              onClick={() => void runProbe(site.id, site.label, site.url, false)}
              className={`flex flex-col items-start justify-between gap-1 rounded-xl border px-3 py-2.5 text-start transition-colors duration-150 disabled:opacity-60 ${
                res
                  ? categorySurfaceClass(res.category)
                  : 'border-slate-200/80 dark:border-white/[0.07] bg-slate-50/70 dark:bg-[#181B22] text-slate-800 dark:text-slate-100 hover:border-slate-300 dark:hover:border-white/[0.16]'
              }`}
            >
              <div className="flex w-full items-center justify-between gap-1.5">
                <span className="truncate text-xs font-semibold" dir="ltr">
                  {site.label}
                </span>
                {isTesting ? (
                  <Loader2 size={12} className="shrink-0 animate-spin text-emerald-500" />
                ) : (
                  <Globe size={12} className="shrink-0 opacity-50" aria-hidden="true" />
                )}
              </div>
              <span className="w-full truncate text-[10px] font-medium tabular-nums opacity-85">
                {isTesting
                  ? t(lang, 'sitePingTesting')
                  : res
                  ? formatSitePingDisplay(res, lang)
                  : t(lang, 'sitePingTapToTest')}
              </span>
            </button>
          );
        })}
      </div>

      {/* Custom Domain Input */}
      <form onSubmit={handleCustomSubmit} className="flex items-center gap-2">
        <input
          type="text"
          dir="ltr"
          value={customInput}
          onChange={(e) => {
            setCustomInput(e.target.value);
            if (customError) setCustomError(null);
          }}
          placeholder={t(lang, 'sitePingInputPlaceholder')}
          aria-label={t(lang, 'sitePingInputAria')}
          className="min-w-0 flex-1 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50 dark:bg-[#0B0C0F] px-3 py-2 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none"
        />
        <button
          type="submit"
          data-testid="site-ping-custom-submit"
          disabled={testingKey !== null}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 px-3.5 py-2 text-xs font-semibold text-white whitespace-nowrap transition-colors duration-150"
        >
          {testingKey === 'custom' && <Loader2 size={13} className="animate-spin" />}
          <span>{t(lang, 'sitePingBtn')}</span>
        </button>
      </form>

      {customError && (
        <p role="alert" className="text-[11px] font-medium text-rose-600 dark:text-rose-400">
          {customError}
        </p>
      )}

      {latestCustom && (
        <div
          data-testid="site-ping-custom-result"
          className={`flex flex-wrap items-center justify-between gap-2 rounded-xl border px-3 py-2 text-xs font-medium ${categorySurfaceClass(
            latestCustom.result.category
          )}`}
        >
          <span className="truncate text-[11px]" dir="ltr">
            {latestCustom.label}
          </span>
          <span className="shrink-0 tabular-nums">{formatSitePingDisplay(latestCustom.result, lang)}</span>
        </div>
      )}
    </section>
  );
};
