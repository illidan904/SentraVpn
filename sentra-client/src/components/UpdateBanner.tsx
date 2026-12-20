import React, { useEffect, useState } from 'react';
import { ArrowUpRight, Download, Loader2, Sparkles, X } from 'lucide-react';
import type { LatestAppInfo } from '../types/sentra';
import { type Language, t } from '../i18n/translations';
import { isSafeReleaseUrl } from '../utils/proxyParser';
import {
  getCachedRuntimeAppVersion,
  isNewerVersion,
  normalizeVersion,
  resolveRuntimeAppVersion,
} from '../utils/appVersion';
import {
  type AppUpdateProgress,
  detectClientPlatform,
  openExternalUrl,
} from '../services/api';

export interface ReleaseUpdateInfo {
  version: string;
  url: string;
  name?: string;
  changelogFa?: string;
  minRequiredVersion?: string;
  forceUpdate?: boolean;
  androidUrl?: string;
  windowsUrl?: string;
}

const DEFAULT_RELEASES_URL = 'https://github.com/illidan904/SentraVpn/releases/latest';

export function formatReleaseBannerSummary(raw?: string | null, maxLength = 160): string {
  if (!raw || typeof raw !== 'string') return '';

  const cleanedLines = raw
    .replace(/\r\n?/g, '\n')
    .replace(/```[\s\S]*?```/g, (block) =>
      block.replace(/^```[^\n]*\n?/m, '').replace(/```$/m, '')
    )
    .replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/<[^>]+>/g, ' ')
    .split('\n')
    .map((line) =>
      line
        .replace(/^\s*[-*_]{3,}\s*$/g, '')
        .replace(/^\s*#{1,6}\s*/g, '')
        .replace(/^\s*>\s*/g, '')
        .replace(/^\s*(?:[-*+•]|\d+[.)])\s+/g, '')
        .replace(/`([^`]*)`/g, '$1')
        .replace(/\*\*([\s\S]*?)\*\*/g, '$1')
        .replace(/__([\s\S]*?)__/g, '$1')
        .replace(/~~([\s\S]*?)~~/g, '$1')
        .replace(/(^|\s)\*([^*\n]+)\*(?=\s|$|[.,!?;:])/g, '$1$2')
        .replace(/(^|\s)_([^_\n]+)_(?=\s|$|[.,!?;:])/g, '$1$2')
        .replace(/[*`#]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
    )
    .filter((line) => line.length > 0);

  const joined = cleanedLines.join(' · ').replace(/\s+/g, ' ').trim();
  if (!joined) return '';
  if (joined.length <= maxLength) return joined;
  return `${joined.slice(0, Math.max(1, maxLength - 1)).trimEnd()}…`;
}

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
  latestApp?: LatestAppInfo | null,
  currentVersion: string = getCachedRuntimeAppVersion()
): { version: string; url: string; changelogFa?: string; forceUpdate: boolean } | null {
  const installedVersion = normalizeVersion(currentVersion);
  if (!installedVersion) return null;

  const platform = detectClientPlatform();
  const latestVersion = normalizeVersion(latestApp?.version);
  const hasNewerLatestApp = Boolean(
    latestVersion && isNewerVersion(latestVersion, installedVersion)
  );

  let version = '';
  const updateVersion = normalizeVersion(update?.version);
  if (updateVersion && isNewerVersion(updateVersion, installedVersion)) {
    version = updateVersion;
  }
  if (hasNewerLatestApp && (!version || isNewerVersion(latestVersion, version))) {
    version = latestVersion;
  }
  if (!version) return null;

  const platformDownloadUrl =
    platform === 'android'
      ? update?.androidUrl || latestApp?.android?.download_url || latestApp?.download_url
      : platform === 'windows'
      ? update?.windowsUrl || latestApp?.windows?.download_url || latestApp?.download_url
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

  return {
    version,
    url: resolvedUrl,
    changelogFa: update?.changelogFa,
    forceUpdate: false,
  };
}

interface UpdateBannerProps {
  lang: Language;
  update: ReleaseUpdateInfo | null;
  latestApp?: LatestAppInfo | null;
  currentVersion?: string;
  progress?: AppUpdateProgress | null;
  isUpdating?: boolean;
  onDismiss: (version: string) => void;
  onDownload?: (url: string) => void;
}

export const UpdateBanner: React.FC<UpdateBannerProps> = ({
  lang,
  update,
  latestApp,
  currentVersion,
  progress,
  isUpdating = false,
  onDismiss,
  onDownload,
}) => {
  const [runtimeVersion, setRuntimeVersion] = useState<string>(
    () => normalizeVersion(currentVersion) || getCachedRuntimeAppVersion()
  );

  useEffect(() => {
    const explicit = normalizeVersion(currentVersion);
    if (explicit) {
      setRuntimeVersion(explicit);
      return;
    }
    let active = true;
    void resolveRuntimeAppVersion().then((ver) => {
      if (active && ver) setRuntimeVersion(ver);
    });
    return () => {
      active = false;
    };
  }, [currentVersion]);

  const resolved = resolveBannerUpdate(update, latestApp, runtimeVersion);
  if (!resolved) return null;

  const triggerDownload = () => {
    if (isUpdating) return;
    if (onDownload) {
      onDownload(resolved.url);
    } else {
      void openExternalUrl(resolved.url);
    }
  };

  const pct = Math.max(0, Math.min(100, Math.round(progress?.percent ?? 0)));
  const isDownloading =
    isUpdating &&
    (progress?.stage === 'starting' ||
      progress?.stage === 'downloading' ||
      progress?.stage === 'installing' ||
      progress?.stage === 'restarting');

  const cleanChangelog = formatReleaseBannerSummary(resolved.changelogFa);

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
      className="flex flex-col gap-1.5 cursor-pointer border-b border-emerald-500/25 bg-[#14161B] hover:bg-[#1C1F26] px-3.5 md:px-6 py-2 text-xs text-slate-100 transition-colors duration-150 focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-500/50"
    >
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2 min-w-0">
          <Sparkles size={14} strokeWidth={1.5} className="shrink-0 text-emerald-400" />
          <span className="font-semibold whitespace-nowrap text-slate-100">
            {lang === 'fa'
              ? 'نسخه جدید آماده است — نصب و راه‌اندازی مجدد'
              : 'New version ready — Install & Restart'}
          </span>
          <span className="text-slate-600" aria-hidden="true">
            ·
          </span>
          <span className="truncate font-mono tabular-nums text-[11px] text-emerald-400" dir="ltr">
            v{resolved.version}
          </span>
          {cleanChangelog && !isDownloading && (
            <span
              className="hidden sm:inline truncate text-[11px] text-slate-400"
              title={cleanChangelog}
            >
              — {cleanChangelog}
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={isUpdating}
            data-testid="update-banner-download-btn"
            onClick={(e) => {
              e.stopPropagation();
              triggerDownload();
            }}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-75 active:scale-[0.97] px-2.5 py-1 text-[11px] font-semibold text-white whitespace-nowrap transition-transform duration-150"
          >
            {isDownloading ? (
              <>
                <Loader2 size={13} strokeWidth={1.5} className="animate-spin" />
                <span className="tabular-nums">
                  {progress?.stage === 'installing' || progress?.stage === 'restarting'
                    ? lang === 'fa'
                      ? 'در حال نصب...'
                      : 'Installing...'
                    : `${pct}%`}
                </span>
              </>
            ) : (
              <>
                <Download size={13} strokeWidth={1.5} />
                <span>
                  {lang === 'fa' ? 'نصب و راه‌اندازی مجدد' : t(lang, 'downloadUpdate')}
                </span>
                <ArrowUpRight size={13} strokeWidth={1.5} />
              </>
            )}
          </button>
          {!isDownloading && (
            <button
              type="button"
              data-testid="update-banner-dismiss-btn"
              onClick={(e) => {
                e.stopPropagation();
                onDismiss(resolved.version);
              }}
              aria-label={t(lang, 'dismissUpdate')}
              className="inline-flex h-6 w-6 items-center justify-center rounded-md text-slate-400 hover:bg-white/10 hover:text-white active:scale-95 transition"
            >
              <X size={14} strokeWidth={1.5} />
            </button>
          )}
        </div>
      </div>

      {isDownloading && (
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-emerald-500/20">
          <div
            className="h-full rounded-full bg-emerald-500 transition-all duration-200"
            style={{ width: `${Math.max(4, pct)}%` }}
          />
        </div>
      )}
    </div>
  );
};
