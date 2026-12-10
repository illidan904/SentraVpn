export const DEFAULT_KILL_SWITCH_ENABLED = false;
export const FAILOVER_TOAST_MESSAGE_FA = 'اتصال به صورت خودکار به سرور پایدارتر منتقل شد';
export const FAILOVER_TOAST_MESSAGE_EN = 'Automatically switched to a more stable server';

export interface DiagnosticStepItem {
  id: 'clock_drift' | 'system_proxy' | 'tun_reset' | string;
  status: 'ok' | 'fixed' | 'warn' | 'error' | 'desktop_only';
  title_fa: string;
  title_en: string;
  detail_fa: string;
  detail_en: string;
  drift_seconds?: number | null;
}

export interface ConnectionDiagnosticsReport {
  ran_at: string;
  runtime: 'desktop' | 'web';
  all_healthy: boolean;
  steps: DiagnosticStepItem[];
}

export interface WatchdogClientDecision {
  nextConsecutiveFailures: number;
  shouldFailover: boolean;
  nextIndex: number;
}

const PROTOCOL_JARGON_REGEX =
  /\b(?:vless(?:[-_\s]?(?:reality|ws|grpc|xhttp|tcp|vision))?|vmess|trojan|hysteria2?|hy2|tuic|proxypass|shadowsocks|ss|wireguard|wg|xtls[-_\s]?rprx[-_\s]?vision|reality|grpc|xhttp|ws)\b/gi;

/**
 * Removes raw transport/protocol jargon (VLESS, Reality, Hysteria2, TUIC, ProxyPass, etc.)
 * from primary Home cards so users see clean, approachable location labels.
 */
export function stripProtocolJargon(rawLabel?: string | null, fallback = 'Smart Route'): string {
  const input = String(rawLabel || '').trim();
  if (!input) return fallback;

  const cleaned = input
    .replace(PROTOCOL_JARGON_REGEX, ' ')
    .replace(/\(\s*[-·/|]*\s*\)/g, ' ')
    .replace(/\[\s*[-·/|]*\s*\]/g, ' ')
    .replace(/\b\d{1,4}\s*ms\b/gi, ' ')
    .replace(/[·|•/]+/g, ' · ')
    .replace(/(?:^[\s·\-–—|]+)|(?:[\s·\-–—|]+$)/g, '')
    .replace(/\s*·\s*·\s*/g, ' · ')
    .replace(/\s{2,}/g, ' ')
    .trim();

  return cleaned || fallback;
}

/**
 * Pure mirror of the Rust 15-second tunnel watchdog failover state machine:
 * triggers hot-swap after 2 consecutive probe failures and rotates pool index.
 */
export function evaluateWatchdogFailover(
  consecutiveFailures: number,
  probeOk: boolean,
  poolSize: number,
  currentIndex: number
): WatchdogClientDecision {
  if (probeOk) {
    return {
      nextConsecutiveFailures: 0,
      shouldFailover: false,
      nextIndex: currentIndex,
    };
  }
  const nextFailures = consecutiveFailures + 1;
  if (nextFailures >= 2) {
    const safePool = Math.max(1, poolSize);
    const nextIndex = safePool > 1 ? (currentIndex + 1) % safePool : 0;
    return {
      nextConsecutiveFailures: 0,
      shouldFailover: true,
      nextIndex,
    };
  }
  return {
    nextConsecutiveFailures: nextFailures,
    shouldFailover: false,
    nextIndex: currentIndex,
  };
}

/**
 * Safe Web runtime fallback for `run_connection_diagnostics` when `!isTauriRuntime()`.
 * Verifies local system clock sanity and clearly informs the user that OS proxy & TUN
 * reset actions require the Sentra Desktop application.
 */
export function buildWebDiagnosticsFallback(
  driftSeconds: number | null = 0
): ConnectionDiagnosticsReport {
  const isDrifted = typeof driftSeconds === 'number' && Math.abs(driftSeconds) > 60;
  return {
    ran_at: new Date().toISOString(),
    runtime: 'web',
    all_healthy: !isDrifted,
    steps: [
      {
        id: 'clock_drift',
        status: isDrifted ? 'warn' : 'ok',
        title_fa: isDrifted ? 'اختلاف ساعت سیستم شناسایی شد' : 'ساعت سیستم دقیق است',
        title_en: isDrifted ? 'System Clock Drift Detected' : 'System Clock Synchronized',
        detail_fa: isDrifted
          ? `اختلاف ساعت حدود ${Math.abs(driftSeconds || 0)} ثانیه است و می‌تواند اتصال TLS را مختل کند.`
          : 'ساعت سیستم با زمان استاندارد هماهنگ است.',
        detail_en: isDrifted
          ? `Clock drift of ${Math.abs(driftSeconds || 0)}s detected (>60s breaks TLS handshakes).`
          : 'System clock is synchronized within safe bounds.',
        drift_seconds: driftSeconds,
      },
      {
        id: 'system_proxy',
        status: 'desktop_only',
        title_fa: 'پاکسازی پروکسی‌های باقی‌مانده سیستم',
        title_en: 'Stale System Proxy Cleanup',
        detail_fa: 'پاکسازی خودکار پروکسی ویندوز و مک در نسخه دسکتاپ Sentra فعال است.',
        detail_en: 'Automatic Windows/macOS proxy cleanup runs inside the Sentra Desktop app.',
        drift_seconds: null,
      },
      {
        id: 'tun_reset',
        status: 'desktop_only',
        title_fa: 'ریست هسته و رابط مجازی TUN',
        title_en: 'TUN & Core Process Reset',
        detail_fa: 'ریست رابط مجازی TUN و پردازش‌های معلق در نسخه دسکتاپ Sentra انجام می‌شود.',
        detail_en: 'Orphaned core termination and TUN interface reset require Sentra Desktop.',
        drift_seconds: null,
      },
    ],
  };
}
