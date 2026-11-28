export const AUTO_RECONNECT_STORAGE_KEY = 'sentra_auto_reconnect_v1';
export const SLEEP_WAKE_GAP_MS = 15_000;
export const RECONNECT_DEBOUNCE_MS = 1_500;
export const RECONNECT_BASE_DELAY_MS = 1_500;
export const MAX_RECONNECT_ATTEMPTS = 3;

export type ReconnectReason = 'network_switch' | 'device_wake';

export interface NetworkConnectionSnapshot {
  type?: string;
  effectiveType?: string;
  downlink?: number;
  rtt?: number;
}

export interface AutoReconnectDecisionParams {
  autoReconnectEnabled: boolean;
  userWantsConnected: boolean;
  isOnline: boolean;
  isAuthenticated: boolean;
  isReconnecting: boolean;
  attemptsUsed: number;
  maxAttempts?: number;
}

/**
 * Returns true when wall-clock time jumped forward significantly past the expected
 * heartbeat tick interval, indicating the OS/device woke from sleep or Doze.
 */
export function detectSleepWakeJump(
  lastTickMs: number,
  nowMs: number,
  thresholdMs: number = SLEEP_WAKE_GAP_MS
): boolean {
  if (!Number.isFinite(lastTickMs) || !Number.isFinite(nowMs)) return false;
  if (thresholdMs <= 0) return false;
  return nowMs - lastTickMs >= thresholdMs;
}

/**
 * Bounded exponential backoff schedule (1.5s -> 3s -> 6s -> capped at 12s).
 */
export function computeReconnectBackoffMs(
  attempt: number,
  baseDelayMs: number = RECONNECT_BASE_DELAY_MS
): number {
  const safeAttempt = Math.max(1, Math.floor(attempt));
  const safeBase = Math.max(250, baseDelayMs);
  return Math.min(safeBase * Math.pow(2, safeAttempt - 1), 12_000);
}

/**
 * Produces a stable network interface fingerprint from NetworkInformation API + online state
 * so Wi-Fi <-> Cellular <-> Ethernet switches or offline -> online recovery can be detected.
 */
export function buildNetworkFingerprint(
  conn?: NetworkConnectionSnapshot | null,
  online: boolean = true
): string {
  const state = online ? 'online' : 'offline';
  const type = (conn?.type || 'unknown').toLowerCase().trim();
  const effective = (conn?.effectiveType || 'unknown').toLowerCase().trim();
  return `${state}|${type}|${effective}`;
}

/**
 * Central pure gate determining whether Sentra should automatically re-establish
 * the VPN tunnel after a network change or wake-from-sleep trigger.
 */
export function shouldTriggerAutoReconnect(params: AutoReconnectDecisionParams): boolean {
  const limit = params.maxAttempts ?? MAX_RECONNECT_ATTEMPTS;
  if (!params.autoReconnectEnabled) return false;
  if (!params.userWantsConnected) return false;
  if (!params.isAuthenticated) return false;
  if (!params.isOnline) return false;
  if (params.isReconnecting) return false;
  if (params.attemptsUsed >= limit) return false;
  return true;
}

export function getInitialAutoReconnect(): boolean {
  try {
    const saved = localStorage.getItem(AUTO_RECONNECT_STORAGE_KEY);
    if (saved === 'false') return false;
    if (saved === 'true') return true;
  } catch {
    // ignore storage errors
  }
  return true;
}

export function persistAutoReconnect(enabled: boolean): void {
  try {
    localStorage.setItem(AUTO_RECONNECT_STORAGE_KEY, enabled ? 'true' : 'false');
  } catch {
    // ignore storage errors
  }
}

export const BATTERY_WARNING_DISMISSED_KEY = 'sentra_battery_opt_dismissed_v1';

export interface BatteryOptimizationStatus {
  isAndroid: boolean;
  isOptimized: boolean;
  canOpenSettings: boolean;
}

export interface BatteryWarningVisibilityParams {
  status: BatteryOptimizationStatus | null;
  autoReconnectEnabled: boolean;
  dismissed: boolean;
}

/**
 * Shows the Android battery optimization warning banner only on Android devices
 * where battery optimization is currently enabled, auto-reconnect is active,
 * and the user has not dismissed the banner.
 */
export function shouldShowBatteryOptimizationWarning(
  params: BatteryWarningVisibilityParams
): boolean {
  if (!params.status) return false;
  if (!params.status.isAndroid) return false;
  if (!params.status.isOptimized) return false;
  if (!params.autoReconnectEnabled) return false;
  if (params.dismissed) return false;
  return true;
}

export function getInitialBatteryWarningDismissed(): boolean {
  try {
    return localStorage.getItem(BATTERY_WARNING_DISMISSED_KEY) === 'true';
  } catch {
    return false;
  }
}

export function persistBatteryWarningDismissed(dismissed: boolean): void {
  try {
    if (dismissed) {
      localStorage.setItem(BATTERY_WARNING_DISMISSED_KEY, 'true');
    } else {
      localStorage.removeItem(BATTERY_WARNING_DISMISSED_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

// ============================================================================
// Phase 3: Lightweight Per-Node Failure Reporting Cooldown (15-min anti-spam)
// ============================================================================

export const NODE_FAILURE_REPORT_COOLDOWN_MS = 15 * 60_000;
export const NODE_FAILURE_COOLDOWN_STORAGE_KEY = 'sentra_node_fail_cooldowns_v1';
const MAX_STORED_COOLDOWN_ENTRIES = 100;

const inMemoryNodeCooldowns = new Map<string, number>();

function readStoredCooldowns(): Record<string, number> {
  try {
    if (typeof localStorage === 'undefined') return {};
    const raw = localStorage.getItem(NODE_FAILURE_COOLDOWN_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const result: Record<string, number> = {};
    for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
        result[key] = value;
      }
    }
    return result;
  } catch {
    return {};
  }
}

function writeStoredCooldowns(map: Record<string, number>, nowMs: number): void {
  try {
    if (typeof localStorage === 'undefined') return;
    const pruned: Array<[string, number]> = Object.entries(map)
      .filter(([, ts]) => nowMs - ts < NODE_FAILURE_REPORT_COOLDOWN_MS)
      .sort((a, b) => b[1] - a[1])
      .slice(0, MAX_STORED_COOLDOWN_ENTRIES);
    localStorage.setItem(
      NODE_FAILURE_COOLDOWN_STORAGE_KEY,
      JSON.stringify(Object.fromEntries(pruned))
    );
  } catch {
    // ignore storage quota/privacy mode errors
  }
}

/**
 * Extracts a positive integer server node ID from values like `42`, `'42'`, or `'donated_42'`.
 * Returns `null` for personal/custom configs so they are never reported centrally.
 */
export function parseServerNodeId(rawId: string | number | null | undefined): number | null {
  if (typeof rawId === 'number') {
    return Number.isInteger(rawId) && rawId > 0 ? rawId : null;
  }
  if (typeof rawId !== 'string') return null;
  const trimmed = rawId.trim();
  if (!trimmed || trimmed.startsWith('personal_')) return null;
  const cleaned = trimmed.replace(/^donated_/i, '');
  if (!/^\d+$/.test(cleaned)) return null;
  const parsed = Number.parseInt(cleaned, 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

/**
 * Returns true if this node has NOT been reported within the last 15 minutes.
 */
export function shouldReportNodeFailure(
  nodeId: string | number,
  nowMs: number = Date.now(),
  cooldownMs: number = NODE_FAILURE_REPORT_COOLDOWN_MS
): boolean {
  const numericId = parseServerNodeId(nodeId);
  if (numericId === null) return false;
  const key = String(numericId);

  const memTs = inMemoryNodeCooldowns.get(key);
  if (typeof memTs === 'number' && nowMs - memTs < cooldownMs) {
    return false;
  }

  const stored = readStoredCooldowns();
  const storedTs = stored[key];
  if (typeof storedTs === 'number' && nowMs - storedTs < cooldownMs) {
    inMemoryNodeCooldowns.set(key, storedTs);
    return false;
  }

  return true;
}

/**
 * Records the timestamp of a sent node-failure report both in memory and localStorage.
 */
export function markNodeFailureReported(
  nodeId: string | number,
  nowMs: number = Date.now()
): void {
  const numericId = parseServerNodeId(nodeId);
  if (numericId === null) return;
  const key = String(numericId);

  if (inMemoryNodeCooldowns.size >= MAX_STORED_COOLDOWN_ENTRIES && !inMemoryNodeCooldowns.has(key)) {
    const oldest = inMemoryNodeCooldowns.keys().next().value;
    if (oldest !== undefined) inMemoryNodeCooldowns.delete(oldest);
  }
  inMemoryNodeCooldowns.set(key, nowMs);

  const stored = readStoredCooldowns();
  stored[key] = nowMs;
  writeStoredCooldowns(stored, nowMs);
}

export function resetNodeFailureCooldownsForTests(): void {
  inMemoryNodeCooldowns.clear();
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.removeItem(NODE_FAILURE_COOLDOWN_STORAGE_KEY);
    }
  } catch {
    // ignore
  }
}

/**
 * Maps a VPN connection error message to a compact, safe error_code for telemetry.
 * Returns `null` for non-node errors (e.g., web preview unsupported, auth expired, user cancel).
 */
export function classifyNodeConnectionError(error: unknown): string | null {
  const msg = (error instanceof Error ? error.message : String(error || '')).trim();
  if (!msg) return null;
  const lower = msg.toLowerCase();

  // Never report non-node errors (browser preview notice, expired auth, permission denied)
  if (
    lower.includes('auth_expired') ||
    lower.includes('فقط در نسخه نصبی') ||
    lower.includes('محیط بومی tauri در دسترس نیست') ||
    lower.includes('permission denied') ||
    lower.includes('cancelled') ||
    lower.includes('canceled')
  ) {
    return null;
  }

  if (lower.includes('timeout') || lower.includes('timed out') || lower.includes('تایم‌اوت') || lower.includes('تایماوت')) {
    return 'CONNECT_TIMEOUT';
  }
  if (
    lower.includes('handshake') ||
    lower.includes('tls') ||
    lower.includes('reality') ||
    lower.includes('certificate') ||
    lower.includes('eof') ||
    lower.includes('هندشیک')
  ) {
    return 'HANDSHAKE_FAILED';
  }
  if (lower.includes('refused') || lower.includes('reset')) {
    return 'CONNECTION_RESET';
  }
  if (lower.includes('unreachable') || lower.includes('no route') || lower.includes('dns')) {
    return 'NODE_UNREACHABLE';
  }
  return 'CONNECT_FAILED';
}

