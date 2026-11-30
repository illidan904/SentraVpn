import React from 'react';
import { ArrowUpRight, Sparkles, X } from 'lucide-react';
import type { LatestAppInfo } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import { APP_VERSION, isNewerVersion, isSafeReleaseUrl } from '../utils/proxyParser';
import { detectClientPlatform, openExternalUrl } from '../services/api';

export interface ReleaseUpdateInfo {
  version: string;
  url: string;
  name?: string;
}

const DEFAULT_RELEASES_URL = 'https://github.com/parsa904/SentraVpn/releases/latest';

function isSafeHttpsUrl(raw: string | undefined | null): raw is string {
  if (!raw || typeof raw !== 'string') return false;
  try {
    const parsed = new URL(raw.trim());
    return parsed.protocol === 'https:' && parsed.hostname.includes('.');
  } catch {
    return false;
  }
}

export function resolveBannerUpdate(
  update: ReleaseUpdateInfo | null,
  latestApp?: LatestAppInfo | null
): { version: string; url: string } | null {
  const platform = detectClientPlatform();
  const latestVersion = (latestApp?.version || '').trim();
  const hasNewerLatestApp = Boolean(
    latestVersion && isNewerVersion(APP_VERSION, latestVersion)
  );

  let version = '';
  if (update?.version && isNewerVersion(APP_VERSION, update.version)) {
    version = update.version.trim();
  }
  if (hasNewerLatestApp && (!version || isNewerVersion(version, latestVersion))) {
    version = latestVersion;
  }
  if (!version) return null;

  const platformDownloadUrl =
    platform === 'android'
      ? latestApp?.android?.download_url || latestApp?.download_url
      : platform === 'windows'
      ? latestApp?.windows?.download_url || latestApp?.download_url
      : latestApp?.download_url;

  const candidates = [
    platformDownloadUrl,
    latestApp?.release_url,
    update?.url,
    DEFAULT_RELEASES_URL,
  ];

  const resolvedUrl =
    candidates.find((c) => isSafeReleaseUrl(c || '') || isSafeHttpsUrl(c))?.trim() ||
    DEFAULT_RELEASES_URL;

  return { version, url: resolvedUrl };
}

interface UpdateBannerProps {
  lang: Language;
  update: ReleaseUpdateInfo | null;
  latestApp?: LatestAppInfo | null;
  onDismiss: (version: string) => void;
  onDownload?: (url: string) => void;
}

export const UpdateBanner: React.FC<UpdateBannerProps> = ({
  lang,
  update,
  latestApp,
  onDismiss,
  onDownload,
}) => {
  const resolved = resolveBannerUpdate(update, latestApp);
  if (!resolved) return null;

  const triggerDownload = () => {
    if (onDownload) {
      onDownload(resolved.url);
    } else {
      void openExternalUrl(resolved.url);
    }
  };

  return (
    <div
      role="status"
      data-testid="update-banner"
      onClick={triggerDownload}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          triggerDownload();
        }
      }}
      tabIndex={0}
      className="flex cursor-pointer items-center justify-between gap-3 border-b border-emerald-500/25 bg-emerald-500/[0.08] hover:bg-emerald-500/[0.13] dark:bg-emerald-500/[0.11] dark:hover:bg-emerald-500/[0.16] px-3.5 md:px-6 py-2 text-xs text-emerald-900 dark:text-emerald-200 transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-500/50"
    >
      <div className="flex items-center gap-2 min-w-0">
        <Sparkles size={14} className="shrink-0 text-emerald-600 dark:text-emerald-400" />
        <span className="font-semibold whitespace-nowrap">{t(lang, 'updateAvailable')}</span>
        <span className="text-emerald-700/70 dark:text-emerald-300/70" aria-hidden="true">
          ·
        </span>
        <span className="truncate tabular-nums text-[11px]">
          {t(lang, 'updateVersion', { version: resolved.version })}
        </span>
      </div>

      <div className="flex items-center gap-2 shrink-0">
        <button
          type="button"
          data-testid="update-banner-download-btn"
          onClick={(e) => {
            e.stopPropagation();
            triggerDownload();
          }}
          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 active:scale-[0.97] px-2.5 py-1 text-[11px] font-semibold text-white whitespace-nowrap transition-transform duration-150"
        >
          <span>{t(lang, 'downloadUpdate')}</span>
          <ArrowUpRight size={13} />
        </button>
        <button
          type="button"
          data-testid="update-banner-dismiss-btn"
          onClick={(e) => {
            e.stopPropagation();
            onDismiss(resolved.version);
          }}
          aria-label={t(lang, 'dismissUpdate')}
          className="inline-flex h-6 w-6 items-center justify-center rounded-md text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/15 active:scale-95 transition"
        >
          <X size={14} />
        </button>
      </div>
    </div>
  );
};
