/**
 * Intelligent Node Scoring (3-Test Moving Average) & Circuit Breaker Module
 *
 * Shared pure logic used by Cloudflare Worker (`routes.ts`, `snapshot.ts`) and
 * GitHub Actions `QualityEngine` (`.github/scripts/quality-check.ts`).
 */

export const SCORE_HISTORY_MAX_LENGTH = 3;
export const CLIENT_REPORT_WINDOW_SECONDS = 600; // 10 minutes in KV
export const CLIENT_REPORT_QUARANTINE_THRESHOLD = 5;
export const QUARANTINE_SHORT_HOURS = 2; // 2 hours (2-4 consecutive failures or 5+ client reports)
export const QUARANTINE_LONG_HOURS = 12; // 12 hours (5+ consecutive failures)
export const CLIENT_FAIL_REPORT_SCORE_PENALTY = 15; // Strong real-user failure penalty per unique report

export function clampScore(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(100, Math.round(value)));
}

/**
 * Computes a node's effective health score by applying a strong penalty for
 * real-world client failure reports so nodes experiencing ISP disruption drop
 * quickly in Top-5 country rankings even before quarantine triggers.
 */
export function computeEffectiveNodeScore(
  healthScore: number,
  clientFailReports?: number | null
): number {
  const base = clampScore(Number(healthScore) || 0);
  const fails = Math.max(0, Math.floor(Number(clientFailReports) || 0));
  if (fails <= 0) return base;
  return clampScore(base - fails * CLIENT_FAIL_REPORT_SCORE_PENALTY);
}

/**
 * Safely parses `score_history_json` from D1 into an array of up to 3 integer scores [0..100].
 */
export function parseScoreHistory(raw: string | null | undefined): number[] {
  if (!raw || typeof raw !== 'string') return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((item) => Number(item))
      .filter((n) => Number.isFinite(n))
      .map((n) => clampScore(n))
      .slice(0, SCORE_HISTORY_MAX_LENGTH);
  } catch {
    return [];
  }
}

/**
 * Prepends the latest score to `score_history_json` (keeping at most the last 3 runs)
 * and returns the rounded moving average across those runs.
 */
export function computeMovingAverageScore(
  rawHistory: string | null | undefined,
  latestScore: number
): {
  averageScore: number;
  history: number[];
  historyJson: string;
} {
  const prev = parseScoreHistory(rawHistory);
  const clamped = clampScore(latestScore);
  const history = [clamped, ...prev].slice(0, SCORE_HISTORY_MAX_LENGTH);
  const sum = history.reduce((acc, n) => acc + n, 0);
  const averageScore = Math.round(sum / history.length);
  return {
    averageScore,
    history,
    historyJson: JSON.stringify(history),
  };
}

/**
 * Computes an ISO-8601 UTC timestamp `hours` in the future for `quarantine_until`.
 */
export function computeQuarantineUntilIso(hours: number, nowMs: number = Date.now()): string {
  const safeHours = Math.max(1, hours);
  return new Date(nowMs + safeHours * 60 * 60 * 1000).toISOString();
}

/**
 * Returns true if a node's `quarantine_until` timestamp is still in the future.
 */
export function isNodeQuarantined(
  quarantineUntil: string | null | undefined,
  nowMs: number = Date.now()
): boolean {
  if (!quarantineUntil || typeof quarantineUntil !== 'string') return false;
  const trimmed = quarantineUntil.trim();
  if (!trimmed) return false;
  // Normalize SQLite 'YYYY-MM-DD HH:MM:SS' to ISO UTC if needed
  const normalized = trimmed.includes('T') ? trimmed : `${trimmed.replace(' ', 'T')}Z`;
  const untilMs = Date.parse(normalized);
  if (!Number.isFinite(untilMs)) return false;
  return untilMs > nowMs;
}

export interface CircuitBreakerEvaluation {
  healthScore: number;
  scoreHistoryJson: string;
  consecutiveFailures: number;
  clientFailReports: number;
  quarantineUntil: string | null;
  quarantineHours: number;
  isQuarantined: boolean;
}

/**
 * Applies the Moving Average + Circuit Breaker state transition for a QualityEngine probe result:
 *  - Healthy probe: resets `consecutive_failures = 0`, `client_fail_reports = 0`,
 *    `quarantine_until = null` (auto-recovers quarantined nodes), updates 3-run moving average.
 *  - Failed probe: increments `consecutive_failures`; sets `quarantine_until` to +2h at 2..4
 *    failures and +12h at 5+ failures instead of permanently deleting the node.
 */
export function evaluateCircuitBreakerOnQualityResult(params: {
  isHealthy: boolean;
  currentConsecutiveFailures: number;
  currentScoreHistoryJson?: string | null;
  currentClientFailReports?: number;
  latestRawScore: number;
  nowMs?: number;
}): CircuitBreakerEvaluation {
  const nowMs = params.nowMs ?? Date.now();
  const movingAvg = computeMovingAverageScore(
    params.currentScoreHistoryJson,
    params.isHealthy ? params.latestRawScore : 0
  );

  if (params.isHealthy) {
    return {
      healthScore: movingAvg.averageScore,
      scoreHistoryJson: movingAvg.historyJson,
      consecutiveFailures: 0,
      clientFailReports: 0,
      quarantineUntil: null,
      quarantineHours: 0,
      isQuarantined: false,
    };
  }

  const nextFailures = Math.max(0, Math.floor(params.currentConsecutiveFailures || 0)) + 1;
  let quarantineHours = 0;
  let quarantineUntil: string | null = null;
  if (nextFailures >= 5) {
    quarantineHours = QUARANTINE_LONG_HOURS;
    quarantineUntil = computeQuarantineUntilIso(QUARANTINE_LONG_HOURS, nowMs);
  } else if (nextFailures >= 2) {
    quarantineHours = QUARANTINE_SHORT_HOURS;
    quarantineUntil = computeQuarantineUntilIso(QUARANTINE_SHORT_HOURS, nowMs);
  }

  const clientFails = Math.max(0, Math.floor(params.currentClientFailReports || 0));
  return {
    healthScore: computeEffectiveNodeScore(movingAvg.averageScore, clientFails),
    scoreHistoryJson: movingAvg.historyJson,
    consecutiveFailures: nextFailures,
    clientFailReports: clientFails,
    quarantineUntil,
    quarantineHours,
    isQuarantined: quarantineUntil !== null,
  };
}
