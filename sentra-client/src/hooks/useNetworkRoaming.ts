import { useCallback, useEffect, useRef, useState } from 'react';
import { getIranIspById, type IranIspProfile } from '../../../shared/iranIsps.js';
import { detectNetworkIsp } from '../services/gamingAnalyzer.js';
import { loadCachedProfileV1, saveCachedProfileV1 } from '../utils/offlineCache';

export const DEFAULT_ROAMING_CHECK_INTERVAL_MS = 90_000;

export interface DetectedIspPayload {
  success?: boolean;
  id?: string | null;
  isp_id?: string | null;
  isp_name?: string | null;
  asn?: number | null;
  type?: string | null;
  tuning?: IranIspProfile['tuning'];
  recommendedDns?: string[];
  recommended_dns?: {
    dns_id?: string;
    avg_ping_ms?: number;
    success_count?: number;
  } | null;
  recommendations?: Array<{
    dns_id?: string;
    avg_ping_ms?: number;
    success_count?: number;
  }>;
  available_isps?: IranIspProfile[];
}

export interface UseNetworkRoamingOptions {
  gameId: string;
  ispOverride: string;
  intervalMs?: number;
  onIspChanged?: (next: DetectedIspPayload, previous: DetectedIspPayload | null, reason: string) => void;
}

export interface UseNetworkRoamingResult {
  ispInfo: DetectedIspPayload | null;
  ispLoading: boolean;
  roamingEventsCount: number;
  lastCheckedAt: string | null;
  refreshIsp: (reason?: string) => Promise<DetectedIspPayload | null>;
}

type NavigatorConnectionLike = {
  type?: string;
  effectiveType?: string;
  addEventListener?: (type: string, listener: () => void) => void;
  removeEventListener?: (type: string, listener: () => void) => void;
};

function resolveIspIdentity(payload: DetectedIspPayload | null): string {
  if (!payload) return '';
  const id = payload.id || payload.isp_id || '';
  const asn = payload.asn ? String(payload.asn) : '';
  const name = payload.isp_name || '';
  return `${id}|${asn}|${name}`.toLowerCase();
}

/**
 * Listens for browser/OS network transitions (`online`, `navigator.connection.change`,
 * and periodic lightweight IP/ASN refresh) so roaming between fixed Wi-Fi (e.g. TCI/Shatel)
 * and mobile data (e.g. Irancell/MCI) automatically refreshes ISP tuning & DNS recommendations,
 * while hydrating immediately from `sentra_cached_profile_v1` if offline.
 */
export function useNetworkRoaming({
  gameId,
  ispOverride,
  intervalMs = DEFAULT_ROAMING_CHECK_INTERVAL_MS,
  onIspChanged,
}: UseNetworkRoamingOptions): UseNetworkRoamingResult {
  const [ispInfo, setIspInfo] = useState<DetectedIspPayload | null>(() => {
    const cached = loadCachedProfileV1();
    if (!cached?.ispProfile) return null;
    return {
      success: true,
      id: cached.ispProfile.id,
      isp_id: cached.ispProfile.id,
      isp_name: cached.ispProfile.nameEn,
      asn: cached.ispProfile.asns?.[0] ?? null,
      type: cached.ispProfile.type,
      tuning: cached.ispProfile.tuning,
      recommendedDns: cached.ispProfile.recommendedDns,
    };
  });
  const [ispLoading, setIspLoading] = useState<boolean>(true);
  const [roamingEventsCount, setRoamingEventsCount] = useState<number>(0);
  const [lastCheckedAt, setLastCheckedAt] = useState<string | null>(null);

  const prevIspRef = useRef<DetectedIspPayload | null>(ispInfo);
  const onIspChangedRef = useRef(onIspChanged);
  onIspChangedRef.current = onIspChanged;
  const inFlightRef = useRef(false);

  const refreshIsp = useCallback(
    async (reason = 'manual'): Promise<DetectedIspPayload | null> => {
      if (inFlightRef.current && reason === 'periodic') {
        return prevIspRef.current;
      }
      inFlightRef.current = true;
      if (reason === 'init' || reason === 'manual') {
        setIspLoading(true);
      }

      const overrideParam = ispOverride && ispOverride !== 'auto' ? ispOverride : null;
      try {
        const res = (await detectNetworkIsp(gameId, overrideParam)) as DetectedIspPayload | null;
        if (res) {
          const prev = prevIspRef.current;
          const prevKey = resolveIspIdentity(prev);
          const nextKey = resolveIspIdentity(res);
          const changed = Boolean(prevKey && nextKey && prevKey !== nextKey);

          prevIspRef.current = res;
          setIspInfo(res);
          setLastCheckedAt(new Date().toISOString());

          const matchedProfile =
            (res.id ? getIranIspById(res.id) : null) ||
            (overrideParam ? getIranIspById(overrideParam) : null);
          if (matchedProfile) {
            saveCachedProfileV1({
              ispProfile: matchedProfile,
              ispDetectedAt: new Date().toISOString(),
            });
          }

          if (changed && reason !== 'init') {
            setRoamingEventsCount((c) => c + 1);
            onIspChangedRef.current?.(res, prev, reason);
          }
          return res;
        }
        return prevIspRef.current;
      } finally {
        inFlightRef.current = false;
        setIspLoading(false);
      }
    },
    [gameId, ispOverride]
  );

  // Initial fetch and re-fetch on game/override changes
  useEffect(() => {
    void refreshIsp('init');
  }, [refreshIsp]);

  // Network roaming listeners: `online`, `navigator.connection.change`, and periodic refresh
  useEffect(() => {
    if (typeof window === 'undefined') return;
    const nav = navigator as Navigator & { connection?: NavigatorConnectionLike };
    const conn = nav.connection;
    let debounceTimer: number | null = null;

    const triggerRoamingRefresh = (reason: string) => {
      if (debounceTimer) window.clearTimeout(debounceTimer);
      debounceTimer = window.setTimeout(() => {
        debounceTimer = null;
        if (typeof navigator !== 'undefined' && !navigator.onLine) return;
        void refreshIsp(reason);
      }, 650);
    };

    const handleOnline = () => triggerRoamingRefresh('online');
    const handleConnectionChange = () => triggerRoamingRefresh('connection_change');

    window.addEventListener('online', handleOnline);
    conn?.addEventListener?.('change', handleConnectionChange);

    const periodicTimer = window.setInterval(() => {
      if (document.visibilityState === 'visible' && navigator.onLine) {
        void refreshIsp('periodic');
      }
    }, Math.max(15_000, intervalMs));

    return () => {
      window.removeEventListener('online', handleOnline);
      conn?.removeEventListener?.('change', handleConnectionChange);
      window.clearInterval(periodicTimer);
      if (debounceTimer) window.clearTimeout(debounceTimer);
    };
  }, [refreshIsp, intervalMs]);

  return {
    ispInfo,
    ispLoading,
    roamingEventsCount,
    lastCheckedAt,
    refreshIsp,
  };
}
