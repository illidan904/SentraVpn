import {
  MAX_FAILED_AUTH_ATTEMPTS_PER_MIN,
  checkAuthFailureRateLimit,
  clearAuthFailures,
  hashPassword,
  normalizeLoginIdentifier,
  recordAuthFailure,
  validateOptionalEmail,
  validateUnifiedPassword,
  validateUnifiedUsername,
  verifyPassword,
} from './auth.ts';
import {
  FREE_SUB_PROFILE_TITLE,
  FREE_SUB_WEB_PAGE_URL,
  buildOpenBridgeLinks,
  isValidOpenBridgeToken,
  normalizeOpenBridgeApp,
  renderOpenBridgeHtmlResponse,
} from './openBridge.ts';
import {
  constantTimeEquals,
  extractAuthToken,
  extractBearerOrHeaderSecret,
  generateNumericCode,
  generateSubscriptionToken,
  generateUniqueConnectCode,
  isValidEightDigitConnectCode,
  validateExternalHttpsUrl,
  validateSentraClientRequest,
} from './security.ts';
import {
  auditOutboundSecurity,
  fetchAndParseSubscriptionUrl,
  parseOutboundInput,
  parseSubscriptionPayload,
  validateSingboxOutboundStrict,
  type ParsedProxy,
} from './outboundAnalyzer.ts';
import {
  buildClientRuntimeParams,
  canPlanAccessIosExportTier,
  compileIosSingboxProfile,
  compileIosTierExportConfig,
  computeConfigShortHash,
  createUniqueTagAllocator,
  getIosExportTierMeta,
  normalizeClientPlatform,
  normalizeIosExportTier,
  renameUriNonDestructively,
  resolvePlanTier,
  subscriptionCanAccessSpecialMode,
  type IosExportTier,
} from './singboxCompiler.ts';
import { buildIosV2BoxSubscription, encodeBase64Utf8 } from './iosV2Box.ts';
import {
  CODE_LOGIN_DISABLED_CODE,
  CODE_LOGIN_DISABLED_MESSAGE_FA,
  SUBSCRIPTION_REQUIRED_CODE,
  SUBSCRIPTION_REQUIRED_MESSAGE_FA,
  isActivePaidSubscription,
} from './paidAccess.ts';
import {
  applyLowJitterGamingOutboundToConfig,
  buildLowJitterGamingOutbound,
  getVerifiedGamingUdpPoolCached,
  handleGetGamingUdpPool,
  resolveActiveWarpAccount,
  validatePreferredWarpEndpoint,
} from './gamingUdpPool.ts';
import {
  GAMING_WG_QUOTA_BYTES,
  STATIC_IP_QUOTA_BYTES,
  SUPPORTED_PAID_APP_MODES,
  UNIFIED_PLAN_DISPLAY_FA,
  UNIFIED_PLAN_TIER,
  normalizePaidAppMode,
  resolveDualQuotaSnapshot,
  resolveStrictMaxDevices,
  resolveUnifiedPlanDisplay,
  toSingboxConnectionMode,
} from './unifiedPlan.ts';
import {
  handlePasswordResetConfirm,
  handlePasswordResetRequest,
} from './passwordReset.ts';
import { handleAdminNodesPurge } from './adminNodePurge.ts';
import {
  handleAdminCreatePanel,
  handleAdminDeletePanel,
  handleAdminListPanels,
  handleAdminUsageSummary,
  handleProvisionedUsageEndpoint,
  tryHandleProvisionedSubRequest,
} from './donatedSubService.ts';
import { handleGetIntelligence, handlePostIntelligenceUpdate } from './intelligence.ts';
import {
  handleGetGamingRecommendations,
  handlePostGamingTelemetry,
} from './gamingTelemetry.ts';
import {
  buildValidatedCoreNode,
  buildValidatedSubscriptionNode,
  buildValidatedSubscriptionNodeDetailed,
  compileClashYamlSubscription,
  negotiateSubscriptionFormat,
  type ValidatedSubscriptionNode,
} from './subscriptionFormatter.ts';
import {
  IOS_SUBSCRIPTION_NODE_CAP,
  balanceNodesDeterministicallyForUser,
  computeElasticFreeNodeCap,
  detectIosSubscriptionClient,
  hashSubscriptionSeedShort,
  optimizeSingboxConfigForIos,
  selectElasticFreeNodes,
} from './subscriptionOptimizer.ts';
import {
  FREE_POOL_EDGE_TTL_SECONDS,
  FREE_POOL_ISOLATE_TTL_MS,
  FREE_SUB_EDGE_TTL_SECONDS,
  FREE_SUB_PROFILE_UPDATE_INTERVAL_HOURS,
  buildFreeSubEdgeCachePath,
  buildFreeSubNotModifiedResponse,
  buildFreeSubWeakEtag,
  buildFreeTokenBurstLimitResponse,
  checkFreeTokenBurstLimit,
  isKnownFreeTokenHash,
  markKnownFreeTokenHash,
  matchFreeSubEdgeCache,
  storeFreeSubEdgeCache,
} from './freeTierOptimization.ts';
import {
  hasAdminPermission,
  redeemLicenseKeyAtomic,
  resolveAdminAccess,
} from './adminFeatures.ts';
import {
  assertDeviceSessionNotRevoked,
  cleanupStaleLegacyDevices,
  extractDeviceMetadataFromRequest,
  formatCooldownRemainingPersian,
  getDeviceResetCooldownStatus,
  isDeviceTrustedForSubscription,
  listSubscriptionDevices,
  registerOrUpdateDeviceSession,
  resetSubscriptionDevices,
  type IncomingDeviceMetadata,
} from './deviceSessions.ts';
import { sanitizeTelegramPayload } from './telegramUtf8.ts';
import {
  checkUpstashRateLimit,
  getCachedSubPayloadRedis,
  getSubCacheEpochRedis,
  peekUpstashRateLimit,
  recordAndGetFreeActiveLoad,
  setCachedSubPayloadRedis,
} from './upstash.ts';
import { applyIspTuningToSingboxConfig } from '../../shared/iranIsps.js';
import {
  detectRequestIsp,
  handleGamingTelemetryPost,
  handleNetworkIspRequest,
  serializeIspProfileSummary,
} from './gamingIsp.ts';
import {
  evaluateGamingDnsAccess,
  handleGamingActivateSession,
  handleGamingWgNodesRequest,
  isWgGamingEnabled,
} from './gamingAccess.ts';
import {
  getActiveFirefoxEdgeOutbounds,
  injectFirefoxOutboundsIntoSingboxConfig,
} from './firefoxRelay.ts';
import {
  handleListTelegramSources,
  handleSyncHarvestedNodes,
  handleUpsertTelegramSources,
} from './harvestedNodesSync.ts';
import { invalidateActiveNodesKvCache } from './kvCache.ts';
import { handleVolunteerBridgeRoute } from './volunteerBridge.ts';
import { handleTelegramWebhook } from './telegramWebhook.ts';
import {
  dispatchErrorAlert,
  escapeTelegramHtml,
  getFreeQuotaSettings,
  sendQuietTelegramDm,
  type FreeQuotaSettings,
} from './telegramTopics.ts';
import {
  checkIngestionRateAndDedup,
  dispatchUnifiedError,
  parseExternalErrorPayload,
  parseSentryWebhookPayload,
  reportWorkerError,
  verifySentryWebhookSignature,
} from './errorReporter.ts';
import { logTelemetryToTurso } from './tursoClient.ts';
import {
  dispatchTursoBackgroundWrite,
  logSecurityAuditToTurso,
} from './turso.ts';
import {
  EDGE_CACHE_PATHS,
  EDGE_SWR_PUBLIC_NODES_SECONDS,
  EDGE_TTL_METADATA_SECONDS,
  EDGE_TTL_NODES_SECONDS,
  EDGE_TTL_PUBLIC_NODES_SECONDS,
  SINGBOX_RULE_SETS,
  buildNotModifiedResponse,
  buildProtocolAwareCachePath,
  buildRevisionEtag,
  buildVersionedCachePath,
  computeDeterministicPayloadEtag,
  invalidateEdgeNodesCache,
  invalidateEdgeVersionCache,
  matchesWeakEtag,
  withEdgeCache,
} from './edgeCache.ts';
import {
  PUBLIC_NODES_MAX_CAP,
  filterCompatibleProtocols,
  filterSingboxConfigByProtocols,
  parseClientProtocolCapabilities,
  selectDiverseLowestLatencyNodes,
} from './nodeFilters.ts';
import {
  ensureMiniAppUserAndSubscription,
  verifyTelegramInitData,
} from './miniAppAuth.ts';
import {
  GITHUB_LATEST_RELEASE_PAGE_URL,
  getLatestGithubRelease,
  isAllowedGithubDownloadUrl,
  sanitizeDownloadFilename,
} from './githubReleases.ts';
import {
  CLIENT_REPORT_QUARANTINE_THRESHOLD,
  CLIENT_REPORT_WINDOW_SECONDS,
  QUARANTINE_SHORT_HOURS,
  computeEffectiveNodeScore,
  computeQuarantineUntilIso,
  evaluateCircuitBreakerOnQualityResult,
  isNodeQuarantined,
  parseScoreHistory,
} from './circuitBreaker.ts';
import {
  assignStandardizedNodeNames,
  getOrBuildNodesSnapshot,
  rebuildNodesSnapshot,
  selectSnapshotTierForPlan,
} from './snapshot.ts';
import {
  bumpSubscriptionAccountRev,
  creditReferralIfEligible,
  ensureSchemaColumns,
} from './supportSessions.ts';
import {
  checkNodeReportRateLimit,
  checkPublicIpRateLimit,
  checkUsageSyncRateLimit,
  computeWeakEtag,
  executeD1Batch,
  extractClientIp,
  getCachedActiveNodesPool,
  getCachedAppReleaseVersions,
  getCachedCompiledSingbox,
  getCachedHasActiveGaming,
  getCachedLocations,
  getCachedPrecompiledPlanConfig,
  invalidateAppReleaseVersionsCache,
  invalidateNodesCache,
  matchesIfNoneMatch,
} from './workerCache.ts';
import {
  handleInternalNodesCandidates,
  handleInternalNodesSync,
} from './internalQualitySync.ts';
import {
  buildUnifiedClientNodesList,
  buildUnifiedClientNodesListWithFunnel,
  buildValidatedPanelNodesList,
  collectActivePanelExtraNodes,
  mergePanelOutboundsIntoSingboxConfig,
} from './unifiedNodes.ts';
import type {
  ConnectionMode,
  DonatedOutboundRow,
  Env,
  HealthReportPayload,
  PendingLoginRow,
  SubscriptionRow,
  SubscriptionSourceRow,
  UserRow,
} from './types.ts';

const STATIC_IP_MONTHLY_QUOTA_MB = 30720;
const GIB_BYTES = 1024 * 1024 * 1024;
const MIB_BYTES = 1024 * 1024;
const IOS_APP_STORE_URL = 'https://apps.apple.com/app/sing-box-vt/id6673731168';
const HIDDIFY_APP_STORE_URL = 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532';
const DEFAULT_WORKER_PUBLIC_ORIGIN = 'https://pol.cyberservice.sbs';

function encodeUtf8Base64(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function resolveEdgeSubVersion(env: Env): Promise<string | undefined> {
  if (!env.UPSTASH_REDIS_REST_URL || !env.UPSTASH_REDIS_REST_TOKEN) {
    return undefined;
  }
  return await getSubCacheEpochRedis(env).catch(() => undefined);
}

function buildIosSubscriptionHeaders(params: {
  titleLabel: string;
  usedBytes: number;
  quotaBytes: number;
  expiresAt?: string | null;
  downloadFilename?: string | null;
  unlimited?: boolean;
  updateIntervalHours?: number;
  webPageUrl?: string | null;
}): Record<string, string> {
  const isUnlimited =
    params.unlimited === true ||
    (Math.max(0, Math.floor(Number(params.quotaBytes) || 0)) === 0 && !params.expiresAt);
  const safeUsed = isUnlimited ? 0 : Math.max(0, Math.floor(Number(params.usedBytes) || 0));
  const safeTotal = isUnlimited ? 0 : Math.max(0, Math.floor(Number(params.quotaBytes) || 0));
  const expiresMs = !isUnlimited && params.expiresAt ? Date.parse(params.expiresAt) : NaN;
  const expireUnixSeconds =
    Number.isFinite(expiresMs) && expiresMs > 0 ? Math.floor(expiresMs / 1000) : 0;
  const interval = Math.max(1, Math.floor(Number(params.updateIntervalHours) || 2));

  const headers: Record<string, string> = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, no-cache, must-revalidate',
    Pragma: 'no-cache',
    'Profile-Title': `base64:${encodeUtf8Base64(params.titleLabel)}`,
    'Profile-Update-Interval': String(interval),
    'Subscription-Userinfo': `upload=0; download=${safeUsed}; total=${safeTotal}; expire=${expireUnixSeconds}`,
  };

  if (params.webPageUrl) {
    headers['Profile-Web-Page-Url'] = params.webPageUrl;
  }

  if (params.downloadFilename) {
    headers['Content-Disposition'] = `attachment; filename="${params.downloadFilename}"`;
  }

  return headers;
}

function buildSubTierHeaderParams(params: {
  isFreeTier: boolean;
  tierLabel: string;
  usedBytes: number;
  quotaBytes: number;
  expiresAt?: string | null;
}): Parameters<typeof buildIosSubscriptionHeaders>[0] {
  return {
    titleLabel: params.isFreeTier ? FREE_SUB_PROFILE_TITLE : `SentraVPN - ${params.tierLabel}`,
    usedBytes: params.usedBytes,
    quotaBytes: params.quotaBytes,
    expiresAt: params.expiresAt,
    unlimited: params.isFreeTier,
    updateIntervalHours: params.isFreeTier ? FREE_SUB_PROFILE_UPDATE_INTERVAL_HOURS : 2,
    webPageUrl: params.isFreeTier ? FREE_SUB_WEB_PAGE_URL : undefined,
  };
}

function resolvePublicWorkerOrigin(env: Env): string {
  const configured = (env.PUBLIC_BASE_URL || '').trim();
  if (configured) {
    try {
      const parsed = new URL(configured);
      if (parsed.protocol === 'https:') {
        return parsed.origin;
      }
    } catch {
      // Fallback to canonical worker origin
    }
  }
  return DEFAULT_WORKER_PUBLIC_ORIGIN;
}

function renderIosConnectPageHtml(params: {
  code?: string;
  origin?: string;
  profileUrl?: string;
  deepLink?: string;
  activeTier?: IosExportTier | null;
  activeApp?: 'hiddify' | 'singbox' | null;
  userPlanTier?: 'free' | 'pro' | 'flow_plus' | null;
  errorMessage?: string;
}): Response {
  const hasValidProfile = Boolean(params.code && params.profileUrl && params.deepLink && params.origin);
  const safeError = params.errorMessage
    ? escapeTelegramHtml(params.errorMessage)
    : 'کد اتصال ۸ رقمی معتبر ارسال نشده است. لطفاً این صفحه را از طریق دکمه «اتصال آیفون (iOS)» در ربات تلگرام باز کنید.';

  const tierCardsHtml = hasValidProfile
    ? (['lite', 'pro', 'flow_plus'] as const)
        .map((tier) => {
          const meta = getIosExportTierMeta(tier);
          const unlocked =
            !params.userPlanTier || canPlanAccessIosExportTier(params.userPlanTier, tier);
          const isHighlighted = params.activeTier === tier;
          const exportUrl = `${params.origin!}/api/v1/ios/export?code=${params.code!}&tier=${tier}`;
          const hiddifyLink = `hiddify://import/${exportUrl}#SentraVPN`;
          const singboxLink = `sing-box://import-remote-profile?url=${exportUrl}#SentraVPN`;
          const downloadUrl = `${exportUrl}&download=1`;
          const badgeText = unlocked ? 'فعال · آپدیت خودکار ۲ ساعته' : 'نیازمند ارتقای اشتراک';
          const badgeClass = unlocked ? 'tier-badge' : 'tier-badge locked';
          const cardClass = isHighlighted ? 'tier-card highlighted' : 'tier-card';
          return `
        <div class="${cardClass}">
          <div class="tier-head">
            <strong>${escapeTelegramHtml(meta.displayFa)}</strong>
            <span class="${badgeClass}">${badgeText}</span>
          </div>
          <div class="tier-actions">
            <a class="btn-tier-primary" href="${escapeTelegramHtml(hiddifyLink)}">🚀 افزودن به Hiddify (خودآپدیت)</a>
            <a class="btn-tier-singbox" href="${escapeTelegramHtml(singboxLink)}">⚡ افزودن به sing-box (خودآپدیت)</a>
            <a class="btn-tier-backup" href="${escapeTelegramHtml(downloadUrl)}" download="${escapeTelegramHtml(meta.filename)}">📥 فایل آفلاین پشتیبان (${escapeTelegramHtml(meta.filename)})</a>
          </div>
        </div>`;
        })
        .join('')
    : '';

  const autoLaunchUrl = hasValidProfile
    ? params.activeTier
      ? params.activeApp === 'singbox'
        ? `sing-box://import-remote-profile?url=${params.origin!}/api/v1/ios/export?code=${params.code!}&tier=${params.activeTier}#SentraVPN`
        : `hiddify://import/${params.origin!}/api/v1/ios/export?code=${params.code!}&tier=${params.activeTier}#SentraVPN`
      : params.deepLink!
    : '';

  const html = hasValidProfile
    ? `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
  <title>اتصال هوشمند SentraVPN برای آیفون (iOS)</title>
  <style>
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Tahoma, sans-serif;
      background: radial-gradient(circle at top, #132145 0%, #090e1c 65%);
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .card {
      width: 100%;
      max-width: 560px;
      background: rgba(17, 25, 45, 0.94);
      border: 1px solid rgba(148, 163, 184, 0.22);
      border-radius: 20px;
      padding: 24px 20px;
      box-shadow: 0 24px 48px rgba(0, 0, 0, 0.45);
    }
    .badge {
      display: inline-block;
      font-size: 12px;
      font-weight: 700;
      color: #7dd3fc;
      background: rgba(14, 165, 233, 0.14);
      border: 1px solid rgba(56, 189, 248, 0.28);
      border-radius: 10px;
      padding: 4px 12px;
      margin-bottom: 12px;
    }
    h1 { font-size: 20px; margin: 0 0 8px; line-height: 1.4; }
    h2 { font-size: 15px; margin: 18px 0 10px; color: #e2e8f0; }
    p { font-size: 13.5px; line-height: 1.75; color: #cbd5e1; margin: 0 0 16px; }
    .btn-primary {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-height: 50px;
      padding: 13px 18px;
      border-radius: 14px;
      background: linear-gradient(135deg, #0ea5e9, #2563eb);
      color: #ffffff;
      text-decoration: none;
      font-size: 15px;
      font-weight: 800;
      text-align: center;
      margin-bottom: 10px;
      box-shadow: 0 10px 24px rgba(37, 99, 235, 0.35);
    }
    .store-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 10px;
      margin-bottom: 14px;
    }
    .btn-secondary {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 100%;
      min-height: 46px;
      padding: 11px 14px;
      border-radius: 12px;
      background: rgba(30, 41, 59, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.28);
      color: #e2e8f0;
      text-decoration: none;
      font-size: 13px;
      font-weight: 700;
      text-align: center;
    }
    .tier-list { display: flex; flex-direction: column; gap: 12px; margin-bottom: 16px; }
    .tier-card {
      background: rgba(15, 23, 42, 0.85);
      border: 1px solid rgba(148, 163, 184, 0.2);
      border-radius: 14px;
      padding: 14px;
    }
    .tier-card.highlighted {
      border-color: rgba(56, 189, 248, 0.65);
      box-shadow: 0 0 0 1px rgba(56, 189, 248, 0.25);
    }
    .tier-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      margin-bottom: 10px;
      font-size: 13.5px;
    }
    .tier-badge {
      font-size: 11px;
      color: #6ee7b7;
      font-weight: 700;
    }
    .tier-badge.locked { color: #fbbf24; }
    .tier-actions { display: flex; flex-direction: column; gap: 8px; }
    .btn-tier-primary, .btn-tier-singbox, .btn-tier-backup {
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      padding: 10px 12px;
      border-radius: 11px;
      text-decoration: none;
      font-size: 13px;
      font-weight: 700;
      text-align: center;
    }
    .btn-tier-primary {
      background: #0284c7;
      color: #ffffff;
    }
    .btn-tier-singbox {
      background: rgba(37, 99, 235, 0.24);
      border: 1px solid rgba(59, 130, 246, 0.45);
      color: #dbeafe;
    }
    .btn-tier-backup {
      background: rgba(30, 41, 59, 0.7);
      border: 1px solid rgba(148, 163, 184, 0.2);
      color: #cbd5e1;
      font-size: 12px;
      font-weight: 600;
    }
    .copy-wrap {
      background: rgba(15, 23, 42, 0.9);
      border: 1px solid rgba(148, 163, 184, 0.2);
      border-radius: 12px;
      padding: 12px;
    }
    .copy-label { font-size: 12px; color: #94a3b8; margin-bottom: 6px; display: block; }
    .url-box {
      width: 100%;
      background: transparent;
      border: 0;
      color: #93c5fd;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 11.5px;
      direction: ltr;
      text-align: left;
      outline: none;
      margin-bottom: 10px;
    }
    .btn-copy {
      width: 100%;
      min-height: 44px;
      border: 1px solid rgba(56, 189, 248, 0.35);
      background: rgba(14, 165, 233, 0.14);
      color: #e0f2fe;
      border-radius: 10px;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
    }
    .note { font-size: 12px; color: #94a3b8; margin-top: 14px; text-align: center; }
  </style>
</head>
<body>
  <main class="card">
    <span class="badge">SentraVPN · iOS Auto-Update (2h)</span>
    <h1>اتصال تک‌کلیکی آیفون (iOS)</h1>
    <p>
      پروفایل هوشمند و خودآپدیت SentraVPN برای کد اتصال
      <strong dir="ltr">${escapeTelegramHtml(params.code!)}</strong>
      آماده است. این پروفایل هر <strong>۲ ساعت</strong> به‌صورت خودکار نودهای سالم را دریافت کرده و حجم و اعتبار حساب شما را در بالای برنامه نمایش می‌دهد:
    </p>

    <a id="btn-ios-auto-import" class="btn-primary" href="${escapeTelegramHtml(params.deepLink!)}">
      🚀 افزودن خودکار به برنامه sing-box
    </a>

    <div class="store-grid">
      <a id="btn-ios-hiddify-appstore" class="btn-secondary" href="${HIDDIFY_APP_STORE_URL}" target="_blank" rel="noopener noreferrer">
        📥 دانلود Hiddify از App Store
      </a>
      <a id="btn-ios-appstore" class="btn-secondary" href="${IOS_APP_STORE_URL}" target="_blank" rel="noopener noreferrer">
        📥 دانلود sing-box از App Store
      </a>
    </div>

    <h2>بخش‌های اشتراک (افزودن خودآپدیت در Hiddify و sing-box)</h2>
    <div class="tier-list">
      ${tierCardsHtml}
    </div>

    <div class="copy-wrap">
      <label class="copy-label" for="v2box-url-input">لینک اشتراک مخصوص V2Box آیفون (با نام‌گذاری تمیز لوکیشن‌ها):</label>
      <input id="v2box-url-input" class="url-box" type="text" readonly value="${escapeTelegramHtml(`${params.origin!}/sub/${params.code!}?platform=ios&client=v2box`)}" />
      <div class="store-grid" style="margin-bottom:0">
        <a id="btn-ios-v2box-import" class="btn-tier-primary" href="${escapeTelegramHtml(`v2box://install-sub?url=${encodeURIComponent(`${params.origin!}/sub/${params.code!}?platform=ios&client=v2box`)}&name=SentraVPN`)}">📱 افزودن به V2Box</a>
        <button id="btn-copy-v2box" class="btn-copy" type="button">📋 کپی لینک V2Box</button>
      </div>
    </div>

    <div class="copy-wrap" style="margin-top:12px">
      <label class="copy-label" for="profile-url-input">آدرس پروفایل هوشمند (برای افزودن دستی در Hiddify یا sing-box):</label>
      <input id="profile-url-input" class="url-box" type="text" readonly value="${escapeTelegramHtml(params.profileUrl!)}" />
      <button id="btn-copy-profile" class="btn-copy" type="button">📋 کپی آدرس پروفایل</button>
    </div>

    <p class="note">نکته: ابتدا یکی از برنامه‌های V2Box، Hiddify یا sing-box را از App Store نصب کنید.</p>
  </main>

  <script>
    (function () {
      var deepLink = ${JSON.stringify(autoLaunchUrl)};
      var profileUrl = ${JSON.stringify(params.profileUrl!)};
      var v2boxUrl = ${JSON.stringify(`${params.origin!}/sub/${params.code!}?platform=ios&client=v2box`)};
      function bindCopy(btnId, inputId, value, defaultLabel, doneLabel) {
        var btn = document.getElementById(btnId);
        if (!btn) return;
        btn.addEventListener('click', function () {
          var done = function () {
            btn.textContent = doneLabel;
            setTimeout(function () { btn.textContent = defaultLabel; }, 2200);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(value).then(done).catch(function () {
              var input = document.getElementById(inputId);
              if (input) { input.select(); document.execCommand('copy'); done(); }
            });
          } else {
            var input = document.getElementById(inputId);
            if (input) { input.select(); document.execCommand('copy'); done(); }
          }
        });
      }
      bindCopy('btn-copy-profile', 'profile-url-input', profileUrl, '📋 کپی آدرس پروفایل', '✅ آدرس پروفایل کپی شد');
      bindCopy('btn-copy-v2box', 'v2box-url-input', v2boxUrl, '📋 کپی لینک V2Box', '✅ لینک V2Box کپی شد');
      setTimeout(function () {
        try { window.location.href = deepLink; } catch (_) {}
      }, 150);
    })();
  </script>
</body>
</html>`
    : `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>اتصال آیفون SentraVPN</title>
  <style>
    body {
      margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
      padding: 20px; background: #090e1c; color: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Tahoma, sans-serif;
    }
    .card {
      max-width: 420px; width: 100%; background: #11192d;
      border: 1px solid rgba(148, 163, 184, 0.25); border-radius: 18px; padding: 24px;
      text-align: center;
    }
    a {
      display: inline-block; margin-top: 10px; padding: 12px 18px; border-radius: 12px;
      background: #1d4ed8; color: #fff; text-decoration: none; font-weight: 700; font-size: 14px;
    }
  </style>
</head>
<body>
  <main class="card">
    <h1>⚠️ خطا در لینک اتصال آیفون</h1>
    <p>${safeError}</p>
    <a href="${HIDDIFY_APP_STORE_URL}" target="_blank" rel="noopener noreferrer">📥 دانلود Hiddify از App Store</a>
    <a href="${IOS_APP_STORE_URL}" target="_blank" rel="noopener noreferrer">📥 دانلود sing-box از App Store</a>
  </main>
</body>
</html>`;

  return new Response(html, {
    status: hasValidProfile ? 200 : 400,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
    },
  });
}

function isMissingSchemaElementError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err || '');
  return /no such column|has no column named|no such table/i.test(msg);
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      ...extraHeaders,
    },
  });
}

function errorResponse(status: number, message: string, code?: string): Response {
  return jsonResponse(
    {
      success: false,
      error: message,
      message,
      ...(code ? { code } : {}),
    },
    status
  );
}

const SUB_SELECT_COLS =
  'id, user_id, tier, plan_tier, plan_type, gaming_trial_started_at, gaming_dns_expires_at, connect_code, token, status, upload_bytes, download_bytes, used_bytes, quota_bytes, used_static_bytes, quota_static_bytes, used_gaming_bytes, quota_gaming_bytes, traffic_limit_bytes, speed_limit_bps, max_concurrent_devices, web_browsing_used_mb, download_used_mb, static_ip_used_mb, web_used_bytes, download_used_bytes, special_quota_bytes, special_used_bytes, has_used_special_trial, account_rev, quota_exceeded_warned_at, last_devices_reset_at, panel_id, core_username, core_sub_url, expires_at';
const SUB_SELECT_COLS_LEGACY =
  'id, user_id, tier, plan_tier, connect_code, token, status, upload_bytes, download_bytes, traffic_limit_bytes, speed_limit_bps, max_concurrent_devices, web_browsing_used_mb, download_used_mb, static_ip_used_mb, web_used_bytes, download_used_bytes, special_quota_bytes, special_used_bytes, has_used_special_trial, expires_at';
const USER_SELECT_COLS =
  'id, user_uuid, telegram_id, username, email, password_hash, first_name, last_name, role, status, outbound_reward_banned, referred_by, referral_count, referral_bonus_days, panel_id, core_username, core_sub_url';
const USER_SELECT_COLS_LEGACY =
  'id, user_uuid, telegram_id, username, email, password_hash, first_name, last_name, role, status, outbound_reward_banned';

async function selectUserByIdSafe(db: D1Database, userId: number): Promise<UserRow | null> {
  try {
    return await db
      .prepare(`SELECT ${USER_SELECT_COLS} FROM users WHERE id = ? LIMIT 1`)
      .bind(userId)
      .first<UserRow>();
  } catch (err) {
    if (!isMissingSchemaElementError(err)) throw err;
    try {
      await ensureSchemaColumns(db);
      return await db
        .prepare(`SELECT ${USER_SELECT_COLS} FROM users WHERE id = ? LIMIT 1`)
        .bind(userId)
        .first<UserRow>();
    } catch {
      return await db
        .prepare(`SELECT ${USER_SELECT_COLS_LEGACY} FROM users WHERE id = ? LIMIT 1`)
        .bind(userId)
        .first<UserRow>();
    }
  }
}

async function selectSubscriptionSafe(
  db: D1Database,
  whereCol: 'token' | 'connect_code',
  value: string
): Promise<SubscriptionRow | null> {
  try {
    return await db
      .prepare(`SELECT ${SUB_SELECT_COLS} FROM subscriptions WHERE ${whereCol} = ? LIMIT 1`)
      .bind(value)
      .first<SubscriptionRow>();
  } catch (err) {
    if (!isMissingSchemaElementError(err)) throw err;
    try {
      await ensureSchemaColumns(db);
      return await db
        .prepare(`SELECT ${SUB_SELECT_COLS} FROM subscriptions WHERE ${whereCol} = ? LIMIT 1`)
        .bind(value)
        .first<SubscriptionRow>();
    } catch {
      return await db
        .prepare(`SELECT ${SUB_SELECT_COLS_LEGACY} FROM subscriptions WHERE ${whereCol} = ? LIMIT 1`)
        .bind(value)
        .first<SubscriptionRow>();
    }
  }
}

async function getSubscriptionWithUser(
  db: D1Database,
  token: string
): Promise<{ user: UserRow; sub: SubscriptionRow } | null> {
  const sub = await selectSubscriptionSafe(db, 'token', token);
  if (!sub) return null;
  const user = await selectUserByIdSafe(db, sub.user_id);
  if (!user) return null;
  return { user, sub };
}

async function getSubscriptionWithUserByConnectCode(
  db: D1Database,
  connectCode: string
): Promise<{ user: UserRow; sub: SubscriptionRow } | null> {
  const cleanCode = connectCode.trim();
  if (!isValidEightDigitConnectCode(cleanCode)) return null;
  const sub = await selectSubscriptionSafe(db, 'connect_code', cleanCode);
  if (!sub) return null;
  const user = await selectUserByIdSafe(db, sub.user_id);
  if (!user) return null;
  return { user, sub };
}

function normalizeConnectCodeCandidate(raw: unknown): {
  normalizedCode: string;
  tokenInCodeField: string | null;
} {
  if (typeof raw !== 'string') {
    return { normalizedCode: '', tokenInCodeField: null };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { normalizedCode: '', tokenInCodeField: null };
  }
  if (/^(?:jwt_)?sentra_/i.test(trimmed)) {
    return {
      normalizedCode: '',
      tokenInCodeField: trimmed.replace(/^jwt_sentra_/, ''),
    };
  }
  const normalizedCode = trimmed
    .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
    .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
    .replace(/[\s\-_]+/g, '');
  return { normalizedCode, tokenInCodeField: null };
}

async function resolveClientDeviceSubscription(
  request: Request,
  url: URL,
  db: D1Database,
  body?: Record<string, unknown>
): Promise<
  | { ok: true; found: { user: UserRow; sub: SubscriptionRow } }
  | { ok: false; status: number; error: string; code: string }
> {
  const rawQueryToken = (url.searchParams.get('token') || '').trim().replace(/^jwt_sentra_/, '');
  let token =
    extractAuthToken(request, body?.token ?? body?.auth_token ?? body?.subscription_token) ||
    (rawQueryToken || null);

  const rawCodeSource =
    (typeof body?.subscription_code === 'string' && body.subscription_code) ||
    (typeof body?.connect_code === 'string' && body.connect_code) ||
    (typeof body?.code === 'string' && body.code) ||
    request.headers.get('X-Connect-Code') ||
    request.headers.get('X-Subscription-Code') ||
    url.searchParams.get('subscription_code') ||
    url.searchParams.get('connect_code') ||
    url.searchParams.get('code') ||
    '';

  const { normalizedCode, tokenInCodeField } = normalizeConnectCodeCandidate(rawCodeSource);
  if (!token && tokenInCodeField) {
    token = tokenInCodeField;
  }

  let found: { user: UserRow; sub: SubscriptionRow } | null = null;
  if (token) {
    found = await getSubscriptionWithUser(db, token);
    if (!found) {
      return {
        ok: false,
        status: 401,
        error: 'توکن معتبر نیست.',
        code: 'INVALID_TOKEN',
      };
    }
  } else if (normalizedCode) {
    if (!isValidEightDigitConnectCode(normalizedCode)) {
      return {
        ok: false,
        status: 400,
        error: 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.',
        code: 'INVALID_CONNECT_CODE',
      };
    }
    found = await getSubscriptionWithUserByConnectCode(db, normalizedCode);
    if (!found) {
      return {
        ok: false,
        status: 401,
        error: 'کد اتصال ۸ رقمی نامعتبر است.',
        code: 'INVALID_CONNECT_CODE',
      };
    }
  } else {
    return {
      ok: false,
      status: 401,
      error: 'توکن احراز هویت یا کد اتصال ۸ رقمی ارسال نشده است.',
      code: 'MISSING_CREDENTIALS',
    };
  }

  if (found.user.status !== 'active' || found.sub.status !== 'active') {
    return {
      ok: false,
      status: 403,
      error: 'حساب یا اشتراک شما غیرفعال است.',
      code: 'ACCOUNT_SUSPENDED',
    };
  }

  return { ok: true, found };
}

function normalizeMode(raw: string | null | undefined): ConnectionMode {
  return toSingboxConnectionMode(raw);
}

function getEffectiveWebUsedBytes(sub: SubscriptionRow): number {
  return Math.max(Number(sub.web_used_bytes || 0), Number(sub.web_browsing_used_mb || 0) * MIB_BYTES);
}

function getEffectiveDownloadUsedBytes(sub: SubscriptionRow): number {
  return Math.max(Number(sub.download_used_bytes || 0), Number(sub.download_used_mb || 0) * MIB_BYTES);
}

function getEffectiveSpecialUsedBytes(sub: SubscriptionRow): number {
  return Math.max(Number(sub.special_used_bytes || 0), Number(sub.static_ip_used_mb || 0) * MIB_BYTES);
}

function resolveUnifiedQuotaSnapshot(
  sub: SubscriptionRow,
  _freeQuotas: FreeQuotaSettings
): {
  usedBytes: number;
  quotaBytes: number;
  remainingBytes: number;
  quotaExceeded: boolean;
} {
  const planTier = resolvePlanTier(sub);
  const usedBytes = Math.max(
    0,
    Math.max(
      Number(sub.used_bytes || 0),
      Number(sub.upload_bytes || 0) + Number(sub.download_bytes || 0)
    )
  );
  // Free tier has zero data and zero time limits — never report depleted or exceeded.
  if (planTier === 'free') {
    return { usedBytes, quotaBytes: 0, remainingBytes: 0, quotaExceeded: false };
  }
  const quotaBytes = Math.max(0, Number(sub.quota_bytes || 0));
  const remainingBytes = quotaBytes > 0 ? Math.max(0, quotaBytes - usedBytes) : 0;
  const quotaExceeded = quotaBytes > 0 && usedBytes >= quotaBytes;
  return { usedBytes, quotaBytes, remainingBytes, quotaExceeded };
}

async function validateSubscriptionDeliveryAccess(
  env: Env,
  found: { user: UserRow; sub: SubscriptionRow }
): Promise<
  | { ok: false; response: Response }
  | {
      ok: true;
      planTier: ReturnType<typeof resolvePlanTier>;
      isFreeTier: boolean;
      freeQuotas: FreeQuotaSettings;
      quotaSnap: ReturnType<typeof resolveUnifiedQuotaSnapshot>;
    }
> {
  const planTier = resolvePlanTier(found.sub);
  const isFreeTier = planTier === 'free';
  if (
    found.user.status !== 'active' ||
    found.sub.status === 'disabled' ||
    (!isFreeTier && found.sub.status !== 'active')
  ) {
    return {
      ok: false,
      response: errorResponse(
        403,
        'حساب کاربری یا اشتراک شما غیرفعال است.',
        'SUBSCRIPTION_INACTIVE'
      ),
    };
  }

  if (!isFreeTier) {
    const expiresMs = Date.parse(found.sub.expires_at);
    if (Number.isFinite(expiresMs) && expiresMs <= Date.now()) {
      return {
        ok: false,
        response: errorResponse(
          403,
          'اشتراک شما منقضی شده است. لطفاً از ربات تلگرام اشتراک خود را تمدید کنید.',
          'SUBSCRIPTION_EXPIRED'
        ),
      };
    }
  }

  if (isFreeTier) {
    // Free tier is unlimited: skip system_settings KV/D1 reads so cold Free requests
    // perform zero KV.put writes and minimal D1 reads.
    return {
      ok: true,
      planTier,
      isFreeTier: true,
      freeQuotas: {
        webQuotaGb: 0,
        downloadQuotaGb: 0,
        webQuotaBytes: 0,
        downloadQuotaBytes: 0,
        totalQuotaBytes: 0,
      },
      quotaSnap: {
        usedBytes: 0,
        quotaBytes: 0,
        remainingBytes: 0,
        quotaExceeded: false,
      },
    };
  }

  const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);
  const quotaSnap = resolveUnifiedQuotaSnapshot(found.sub, freeQuotas);
  if (quotaSnap.quotaExceeded) {
    return {
      ok: false,
      response: errorResponse(
        403,
        'حجم اشتراک شما به پایان رسیده است. لطفاً از ربات تلگرام اشتراک خود را تمدید یا حجم اضافه کنید.',
        'QUOTA_EXCEEDED'
      ),
    };
  }

  return { ok: true, planTier, isFreeTier, freeQuotas, quotaSnap };
}

function generatePendingLoginId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function resolveOwnerTelegramIdForUser(
  db: D1Database,
  user: Pick<UserRow, 'telegram_id' | 'email'>
): Promise<number | null> {
  if (user.telegram_id && Number.isFinite(Number(user.telegram_id)) && Number(user.telegram_id) > 0) {
    return Number(user.telegram_id);
  }
  if (user.email && user.email.trim()) {
    try {
      const matched = await db
        .prepare(
          `SELECT telegram_id FROM users WHERE LOWER(email) = LOWER(?) AND telegram_id IS NOT NULL ORDER BY id ASC LIMIT 1`
        )
        .bind(user.email.trim())
        .first<{ telegram_id: number | null }>();
      if (matched?.telegram_id && Number(matched.telegram_id) > 0) {
        return Number(matched.telegram_id);
      }
    } catch {
      return null;
    }
  }
  return null;
}

async function sendCredentialSecurityAlertTelegram(params: {
  env: Env;
  ctx?: ExecutionContext;
  telegramId: number;
  userId: number;
  sessionRowId?: number;
  deviceMeta: IncomingDeviceMetadata;
  country: string;
  isRegister?: boolean;
}): Promise<void> {
  const botToken = (params.env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!botToken || !params.telegramId) return;

  const title = params.isRegister
    ? '🛡️ <b>هشدار امنیتی: ثبت‌نام حساب جدید مرتبط با ایمیل شما</b>'
    : '🛡️ <b>هشدار امنیتی: ورود جدید به حساب شما</b>';
  const bodyText =
    `${title}\n\n` +
    `یک دستگاه با نام کاربری و رمز عبور وارد حساب SentraVPN شما شد:\n` +
    `📱 <b>دستگاه:</b> ${escapeTelegramHtml(params.deviceMeta.deviceName)}\n` +
    `💻 <b>سیستم‌عامل:</b> ${escapeTelegramHtml(params.deviceMeta.os)}\n` +
    `🌐 <b>IP / کشور:</b> <code>${escapeTelegramHtml(params.deviceMeta.ipAddress)}</code> (${escapeTelegramHtml(params.country)})\n` +
    `🕒 <b>زمان (UTC):</b> <code>${escapeTelegramHtml(new Date().toISOString().replace('T', ' ').slice(0, 19))}</code>\n\n` +
    `اگر این ورود توسط شما انجام نشده است، همین الان دستگاه را مسدود کنید:`;

  const replyMarkup =
    params.sessionRowId && params.sessionRowId > 0
      ? {
          inline_keyboard: [
            [
              {
                text: '🚫 رد و مسدودسازی دستگاه | Reject & Revoke',
                callback_data: `revoke_device:${params.userId}:${params.sessionRowId}`,
              },
            ],
          ],
        }
      : undefined;

  const task = sendQuietTelegramDm(params.env, params.telegramId, bodyText, replyMarkup);
  if (params.ctx && typeof params.ctx.waitUntil === 'function') {
    params.ctx.waitUntil(task);
  } else {
    await task;
  }
}

async function sendTelegram2faPrompt(params: {
  env: Env;
  telegramId: number;
  pendingId: string;
  connectCode: string;
  deviceMeta: IncomingDeviceMetadata;
  country: string;
}): Promise<number | null> {
  const botToken = (params.env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!botToken || !params.telegramId) return null;

  const text =
    `🔐 <b>درخواست ورود جدید (تأیید دو مرحله‌ای)</b>\n\n` +
    `یک دستگاه قصد ورود با کد اتصال ۸ رقمی شما را دارد:\n` +
    `📱 <b>دستگاه:</b> ${escapeTelegramHtml(params.deviceMeta.deviceName)}\n` +
    `💻 <b>سیستم‌عامل:</b> ${escapeTelegramHtml(params.deviceMeta.os)} (v${escapeTelegramHtml(params.deviceMeta.appVersion)})\n` +
    `🌐 <b>IP / کشور:</b> <code>${escapeTelegramHtml(params.deviceMeta.ipAddress)}</code> (${escapeTelegramHtml(params.country)})\n` +
    `🔑 <b>کد اتصال:</b> <code>${escapeTelegramHtml(params.connectCode)}</code>\n` +
    `⏳ <b>مهلت تأیید:</b> ۲ دقیقه\n\n` +
    `آیا این ورود را تأیید می‌کنید؟`;

  try {
    const res = await fetch(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(
        sanitizeTelegramPayload(
          {
            chat_id: params.telegramId,
            text,
            parse_mode: 'HTML',
            disable_web_page_preview: true,
            reply_markup: {
              inline_keyboard: [
                [
                  { text: '✅ تایید ورود | Approve Login', callback_data: `approve_login:${params.pendingId}` },
                  { text: '❌ رد ورود | Deny Login', callback_data: `deny_login:${params.pendingId}` },
                ],
              ],
            },
          },
          'sendMessage'
        )
      ),
    });
    if (!res.ok) return null;
    const json = (await res.json().catch(() => null)) as {
      ok?: boolean;
      result?: { message_id?: number };
    } | null;
    return json?.ok && typeof json.result?.message_id === 'number' ? json.result.message_id : null;
  } catch {
    return null;
  }
}

export async function routeRequest(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const method = request.method.toUpperCase();

  // 1a. Lightweight Edge Health Check (Zero D1 queries — used by domain rotation & client ApiEndpointResolver)
  if (method === 'GET' && path === '/api/v1/health') {
    return jsonResponse(
      {
        status: 'ok',
      },
      200,
      {
        'Cache-Control': 'no-store, no-cache, must-revalidate',
      }
    );
  }

  // 1a-ii. Public Edge-Cached Active Nodes Pool (`GET /nodes` & `GET /api/v1/nodes/snapshot`)
  // Hits Cloudflare Edge Cache (`caches.default`) BEFORE touching Upstash Redis or Turso/D1.
  // Caps at 50 diverse lowest-latency healthy nodes, attaches deterministic ETag (`304 Not Modified`),
  // and caches for 60s with `stale-while-revalidate=300`.
  if (method === 'GET' && (path === '/nodes' || path === '/api/v1/nodes/snapshot')) {
    const caps = parseClientProtocolCapabilities(request);
    const subVersion = await resolveEdgeSubVersion(env);
    const cachePath = buildVersionedCachePath(
      path === '/api/v1/nodes/snapshot' ? EDGE_CACHE_PATHS.NODES_SNAPSHOT : EDGE_CACHE_PATHS.PUBLIC_NODES,
      subVersion,
      caps.canonicalKey
    );

    return await withEdgeCache({
      cachePath,
      ttlSeconds: EDGE_TTL_PUBLIC_NODES_SECONDS,
      staleWhileRevalidateSeconds: EDGE_SWR_PUBLIC_NODES_SECONDS,
      origin: request,
      request,
      ctx,
      producer: async () => {
        const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env, {
          skipKvWrite: true,
          isolateTtlMs: FREE_POOL_ISOLATE_TTL_MS,
          edgeCacheTtlSec: FREE_POOL_EDGE_TTL_SECONDS,
          edgeOrigin: request,
          ctx,
        });
        const effectiveSubV = pool.subEpoch || subVersion || 'v1';
        const funnelRes = await buildUnifiedClientNodesListWithFunnel(env, pool, caps, {
          maxCap: PUBLIC_NODES_MAX_CAP,
          diversePublicSelect: true,
        });
        const publicNodes = funnelRes.nodes;

        const headers: Record<string, string> = {
          'Content-Type': 'application/json; charset=utf-8',
          'X-Sentra-Nodes-Count': String(publicNodes.length),
          'X-Sentra-Sub-Version': effectiveSubV,
        };

        if (publicNodes.length === 0) {
          headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
          headers['X-Sentra-Cache'] = 'BYPASS-EMPTY';
          console.warn(
            '[Sentra Node Funnel Drop]',
            JSON.stringify({
              route: path,
              pool_donated: pool.donated.length,
              pool_core: pool.core.length,
              source_count: funnelRes.sourceCount,
              compatible_count: funnelRes.compatibleCount,
              selected_count: funnelRes.selectedCount,
              formatter_skip_reasons: funnelRes.formatterSkipReasons,
              final_served_to_app: 0,
            })
          );
        }

        const bodyJson = JSON.stringify({
          success: true,
          schema_version: 1,
          nodes_rev: pool.version,
          sub_v: effectiveSubV,
          generated_at: new Date().toISOString(),
          count: publicNodes.length,
          total: publicNodes.length,
          max_cap: PUBLIC_NODES_MAX_CAP,
          nodes: publicNodes,
          outbounds: publicNodes,
        });
        if (publicNodes.length > 0) {
          headers.ETag = computeDeterministicPayloadEtag(`${effectiveSubV}:${bodyJson}`);
        }

        return new Response(bodyJson, {
          status: 200,
          headers,
        });
      },
    });
  }

  // 1a-iii. Versioned Routing, Smart DNS, Iranian ISP & Game Intelligence Snapshot (`GET /v1/intelligence`)
  if (method === 'GET' && (path === '/v1/intelligence' || path === '/api/v1/intelligence')) {
    return await handleGetIntelligence(request, env, ctx);
  }

  // 1a-iv. Volunteer WebRTC Bridge Signaling (`POST /v1/bridge/volunteer/offer`, `/v1/bridge/peer/match`, `GET /v1/bridge/volunteer/poll`, `GET /v1/bridge/targets`)
  if (path.startsWith('/v1/bridge/') || path.startsWith('/api/v1/bridge/')) {
    const bridgeResp = await handleVolunteerBridgeRoute(request, url, env);
    if (bridgeResp) return bridgeResp;
  }

  // 1b. Iranian ISP ASN Detection & Crowdsourced Gaming DNS Telemetry (20 Iranian Operators)
  if (
    method === 'GET' &&
    (path === '/api/network/isp' ||
      path === '/api/v1/network/isp' ||
      path === '/api/network/isps' ||
      path === '/api/v1/network/isps')
  ) {
    return await handleNetworkIspRequest(request, url, env);
  }
  if (
    method === 'GET' &&
    (path === '/api/v1/gaming/recommendations' || path === '/api/gaming/recommendations')
  ) {
    return await handleGetGamingRecommendations(url, env);
  }
  if (method === 'POST' && path === '/api/v1/gaming/telemetry') {
    const cloned = request.clone();
    let probeObj: Record<string, unknown> | null = null;
    try {
      const parsed = (await cloned.json()) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        probeObj = parsed as Record<string, unknown>;
      }
    } catch {
      probeObj = null;
    }
    if (probeObj && ('target_id' in probeObj || 'isp_key' in probeObj || 'mode' in probeObj)) {
      return await handlePostGamingTelemetry(request, env, extractClientIp(request));
    }
    return await handleGamingTelemetryPost(request, env, ctx);
  }
  if (method === 'POST' && path === '/api/gaming/telemetry') {
    return await handleGamingTelemetryPost(request, env, ctx);
  }
  if (
    method === 'POST' &&
    (path === '/api/gaming/activate-session' || path === '/api/v1/gaming/activate-session')
  ) {
    let body: Record<string, unknown> = {};
    try {
      const raw = await request.text();
      if (raw.trim().length > 0 && raw.length <= 4096) {
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
        }
      }
    } catch {
      // Ignore malformed optional body; auth headers/query still apply
    }
    const auth = await resolveClientDeviceSubscription(request, url, env.DB, body);
    if (!auth.ok) {
      return errorResponse(auth.status, auth.error, auth.code);
    }
    return await handleGamingActivateSession(env, auth.found.sub);
  }
  if (
    method === 'GET' &&
    (path === '/api/gaming/wg-nodes' || path === '/api/v1/gaming/wg-nodes')
  ) {
    const auth = await resolveClientDeviceSubscription(request, url, env.DB);
    return await handleGamingWgNodesRequest(
      request,
      url,
      env,
      auth.ok ? auth.found.sub : null
    );
  }
  if (
    method === 'GET' &&
    (path === '/api/v1/gaming/udp-pool' || path === '/api/gaming/udp-pool')
  ) {
    const auth = await resolveClientDeviceSubscription(request, url, env.DB);
    return await handleGetGamingUdpPool(env, auth.ok ? auth.found.sub : null);
  }

  // 1. Health Check (with D1 connectivity probe)
  if (method === 'GET' && path === '/health') {
    try {
      await env.DB.prepare('SELECT 1 AS ok').first();
      return jsonResponse({
        status: 'ok',
        service: 'sentra-cloudflare-worker',
        runtime: 'cloudflare-workers-d1',
        singbox_schema: '1.14+',
        timestamp: new Date().toISOString(),
      });
    } catch (err) {
      console.error('[Sentra Health D1 Error]', err);
      await dispatchErrorAlert(env, ctx, 'routes.ts (/health D1)', err);
      return errorResponse(503, 'اتصال به دیتابیس D1 برقرار نشد.');
    }
  }

  // 2. Telegram Webhook (await full processing + Telegram API replies before returning 200 OK)
  if (method === 'POST' && path === '/api/v1/telegram/webhook') {
    return await handleTelegramWebhook(request, env, ctx);
  }

  // 2b. Unified AI-Ready Error Telemetry Ingestion (GitHub Actions, Android, Windows)
  if (
    method === 'POST' &&
    (path === '/api/v1/telemetry/error' ||
      path === '/api/v1/errors/report' ||
      path === '/api/v1/logs/report')
  ) {
    const ipLimit = checkPublicIpRateLimit('logs', extractClientIp(request));
    if (!ipLimit.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد درخواست‌های ارسال خطا از این آی‌پی بیش از حد مجاز است.',
          message: 'Rate limit exceeded',
          code: 'RATE_LIMITED',
        },
        429,
        { 'Retry-After': String(ipLimit.retryAfterSec) }
      );
    }

    let rawBody = '';
    try {
      rawBody = await request.text();
    } catch {
      return errorResponse(400, 'خواندن بدنه درخواست ناموفق بود.');
    }

    if (rawBody.length > 16_384) {
      return errorResponse(413, 'حجم گزارش خطا بیش از حد مجاز (۱۶ کیلوبایت) است.');
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return errorResponse(400, 'فرمت JSON گزارش خطا نامعتبر است.');
    }

    const parsed = parseExternalErrorPayload(parsedJson);
    if (!parsed.ok) {
      return errorResponse(400, parsed.error);
    }

    const report = parsed.report;

    // GitHub Actions / QualityEngine / Client CI build reports require QUALITY_ENGINE_SECRET
    const isCiReportPlatform =
      report.platform === 'github-actions' ||
      report.platform === 'android-build' ||
      report.platform === 'windows-build';
    if (isCiReportPlatform) {
      if (!env.QUALITY_ENGINE_SECRET) {
        return errorResponse(503, 'کلید امنیتی QualityEngine پیکربندی نشده است.');
      }
      const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
      if (!provided || !(await constantTimeEquals(provided, env.QUALITY_ENGINE_SECRET))) {
        return errorResponse(401, 'دسترسی ارسال گزارش خطای QualityEngine مجاز نیست.', 'UNAUTHORIZED_QUALITY_ENGINE');
      }
    }

    if (report.platform === 'sentry' && (env.SENTRY_WEBHOOK_SECRET || env.QUALITY_ENGINE_SECRET)) {
      const expected = env.SENTRY_WEBHOOK_SECRET || env.QUALITY_ENGINE_SECRET || '';
      const providedHeader =
        extractBearerOrHeaderSecret(request, 'X-Sentry-Webhook-Secret') ||
        extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
      if (!providedHeader || !(await constantTimeEquals(providedHeader, expected))) {
        return errorResponse(401, 'احراز هویت ارسال خطای Sentry نامعتبر است.', 'UNAUTHORIZED_SENTRY');
      }
    }

    // Optional subscription tier enrichment for Android/Windows (without ever logging the token)
    let authStatus = isCiReportPlatform
      ? 'quality_secret_verified'
      : report.platform === 'sentry'
      ? 'sentry_verified'
      : 'anonymous';
    if (report.platform === 'android' || report.platform === 'windows') {
      const subToken = extractAuthToken(request);
      if (subToken) {
        try {
          const found = await getSubscriptionWithUser(env.DB, subToken);
          if (found) {
            authStatus = `authenticated (${found.sub.tier})`;
          }
        } catch {
          // Never fail error ingestion if D1 lookup fails
        }
      }
    }

    const clientIp =
      request.headers.get('CF-Connecting-IP') ||
      request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ||
      request.headers.get('X-Device-Id') ||
      report.platform;
    const throttleKey = `${report.platform}:${clientIp}`;

    const verdict = checkIngestionRateAndDedup(report, throttleKey);
    if (!verdict.allowed) {
      if (verdict.reason === 'rate_limited') {
        return errorResponse(429, 'تعداد گزارش‌های خطا در دقیقه بیش از حد مجاز است.', 'RATE_LIMITED');
      }
      return jsonResponse(
        {
          success: true,
          accepted: true,
          deduplicated: true,
        },
        202
      );
    }

    const enrichedReport = {
      ...report,
      context: {
        ...(report.context || {}),
        auth_status: authStatus,
      },
    };

    await dispatchUnifiedError(env, ctx, enrichedReport);

    return jsonResponse(
      {
        success: true,
        accepted: true,
        deduplicated: false,
      },
      202
    );
  }

  // 2c. Lightweight Crowd-Sourced Node Failure Telemetry (POST /api/v1/telemetry/node-report)
  // Aggregates unique client reports in SENTRA_KV (10-min TTL) inside ctx.waitUntil(...) and
  // quarantines the node in D1 + rebuilds SENTRA_NODES_SNAPSHOT only once >= 5 unique reports arrive.
  if (method === 'POST' && path === '/api/v1/telemetry/node-report') {
    const clientIp = extractClientIp(request);

    let rawBody = '';
    try {
      rawBody = await request.text();
    } catch {
      return errorResponse(400, 'خواندن بدنه درخواست ناموفق بود.');
    }
    if (rawBody.length > 2_048) {
      return errorResponse(413, 'حجم بدنه گزارش نود بیش از حد مجاز است.');
    }

    let body: Record<string, unknown>;
    try {
      const parsed = JSON.parse(rawBody);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return errorResponse(400, 'فرمت JSON گزارش نود معتبر نیست.');
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'فرمت JSON گزارش نود معتبر نیست.');
    }

    const connectCodeHeader =
      (request.headers.get('X-Connect-Code') || '').trim() ||
      (typeof body.connect_code === 'string' ? body.connect_code.trim() : '');
    const rateLimitKey = connectCodeHeader ? `code:${connectCodeHeader}` : `ip:${clientIp}`;
    const reportLimit = await checkNodeReportRateLimit(env.SENTRA_KV, rateLimitKey);
    if (!reportLimit.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد گزارش‌های خطا بیش از حد مجاز (حداکثر ۳ گزارش در دقیقه) است.',
          code: 'RATE_LIMITED',
        },
        429,
        { 'Retry-After': String(reportLimit.retryAfterSec) }
      );
    }

    const rawNodeId = body.node_id;
    let nodeId = 0;
    if (typeof rawNodeId === 'number' && Number.isInteger(rawNodeId) && rawNodeId > 0) {
      nodeId = rawNodeId;
    } else if (typeof rawNodeId === 'string') {
      const match = /^(?:donated_)?(\d+)$/.exec(rawNodeId.trim());
      if (match) {
        nodeId = Number(match[1]);
      }
    }
    if (!Number.isInteger(nodeId) || nodeId <= 0) {
      return errorResponse(400, 'شناسه نود (node_id) معتبر نیست.', 'INVALID_NODE_ID');
    }

    const errorCode =
      typeof body.error_code === 'string' && body.error_code.trim()
        ? body.error_code.trim().slice(0, 64)
        : '';
    if (!errorCode) {
      return errorResponse(400, 'کد خطا (error_code) الزامی است.', 'INVALID_ERROR_CODE');
    }

    const deviceIdHeader = (request.headers.get('X-Device-Id') || '').trim();
    const authToken = extractAuthToken(request);
    const reporterIdentityRaw = connectCodeHeader
      ? `code:${connectCodeHeader}`
      : authToken
      ? `tok:${authToken.slice(0, 16)}`
      : deviceIdHeader
      ? `dev:${deviceIdHeader.slice(0, 32)}:${clientIp}`
      : `ip:${clientIp}`;
    const reporterKey = computeWeakEtag([reporterIdentityRaw]).replace(/^W\/"|"$/g, '');

    const processReportAsync = async (): Promise<void> => {
      try {
        const kvKey = `node_fail_agg:${nodeId}`;
        interface NodeFailAggregate {
          count: number;
          reporters: string[];
          quarantined: boolean;
          last_error_code: string;
          updated_at: string;
        }

        let agg: NodeFailAggregate = {
          count: 0,
          reporters: [],
          quarantined: false,
          last_error_code: errorCode,
          updated_at: new Date().toISOString(),
        };

        if (env.SENTRA_KV) {
          const stored = await env.SENTRA_KV.get(kvKey, 'json').catch(() => null);
          if (stored && typeof stored === 'object') {
            const parsedStored = stored as Partial<NodeFailAggregate>;
            agg = {
              count: Number(parsedStored.count) || 0,
              reporters: Array.isArray(parsedStored.reporters)
                ? parsedStored.reporters.filter((r): r is string => typeof r === 'string').slice(0, 64)
                : [],
              quarantined: Boolean(parsedStored.quarantined),
              last_error_code: errorCode,
              updated_at: new Date().toISOString(),
            };
          }
        }

        // Prevent duplicate counting of the same IP/user within the 10-minute KV window
        if (agg.reporters.includes(reporterKey)) {
          return;
        }

        agg.reporters.push(reporterKey);
        agg.count = agg.reporters.length;
        agg.last_error_code = errorCode;
        agg.updated_at = new Date().toISOString();

        const shouldQuarantineNow =
          agg.count >= CLIENT_REPORT_QUARANTINE_THRESHOLD && !agg.quarantined;

        if (shouldQuarantineNow) {
          agg.quarantined = true;
        }

        if (env.SENTRA_KV) {
          await env.SENTRA_KV.put(kvKey, JSON.stringify(agg), {
            expirationTtl: CLIENT_REPORT_WINDOW_SECONDS,
          });
        }

        await ensureSchemaColumns(env.DB);
        if (shouldQuarantineNow) {
          const quarantineUntilIso = computeQuarantineUntilIso(QUARANTINE_SHORT_HOURS);
          const updateRes = await env.DB.prepare(
            `UPDATE donated_outbounds
             SET quarantine_until = ?,
                 consecutive_failures = COALESCE(consecutive_failures, 0) + 1,
                 client_fail_reports = COALESCE(client_fail_reports, 0) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(quarantineUntilIso, nodeId)
            .run();

          if ((updateRes.meta?.changes ?? 0) > 0) {
            await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
            await rebuildNodesSnapshot(env, request);
          }
        } else {
          // Immediately record real-user failure report so weighted scoring drops the node in Top-5
          const updateRes = await env.DB.prepare(
            `UPDATE donated_outbounds
             SET client_fail_reports = COALESCE(client_fail_reports, 0) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(nodeId)
            .run();
          if ((updateRes.meta?.changes ?? 0) > 0) {
            await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
            await rebuildNodesSnapshot(env, request);
          }
        }
      } catch (err) {
        console.warn('[Sentra Node Telemetry Error]', err);
      }
    };

    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(processReportAsync());
    } else {
      await processReportAsync();
    }

    return jsonResponse(
      {
        success: true,
        accepted: true,
        node_id: nodeId,
      },
      202
    );
  }

  // 2c. Dedicated Sentry Webhook Endpoint (Routes to Telegram Logs Topic with #Sentry_Error | 🚨 [SENTRY])
  if (
    method === 'POST' &&
    (path === '/api/v1/webhooks/sentry' || path === '/api/v1/sentry/webhook')
  ) {
    const ipLimit = checkPublicIpRateLimit('logs', extractClientIp(request));
    if (!ipLimit.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد درخواست‌های وب‌هوک Sentry بیش از حد مجاز است.',
          code: 'RATE_LIMITED',
        },
        429,
        { 'Retry-After': String(ipLimit.retryAfterSec) }
      );
    }

    let rawBody = '';
    try {
      rawBody = await request.text();
    } catch {
      return errorResponse(400, 'خواندن بدنه وب‌هوک Sentry ناموفق بود.');
    }

    if (rawBody.length > 65_536) {
      return errorResponse(413, 'حجم بدنه وب‌هوک Sentry بیش از حد مجاز (۶۴ کیلوبایت) است.');
    }

    // Verify Sentry HMAC-SHA256 signature (`Sentry-Hook-Signature`) or shared secret when configured
    const configuredSecret = (env.SENTRY_WEBHOOK_SECRET || '').trim();
    if (configuredSecret) {
      const hmacSig = request.headers.get('Sentry-Hook-Signature') || '';
      const sharedHeader = extractBearerOrHeaderSecret(request, 'X-Sentry-Webhook-Secret');
      const hmacValid = hmacSig
        ? await verifySentryWebhookSignature(rawBody, hmacSig, configuredSecret)
        : false;
      const sharedValid = sharedHeader
        ? await constantTimeEquals(sharedHeader, configuredSecret)
        : false;
      if (!hmacValid && !sharedValid) {
        return errorResponse(401, 'امضای وب‌هوک Sentry نامعتبر است.', 'INVALID_SENTRY_SIGNATURE');
      }
    }

    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawBody);
    } catch {
      return errorResponse(400, 'فرمت JSON وب‌هوک Sentry نامعتبر است.');
    }

    const parsed = parseSentryWebhookPayload(parsedJson);
    if (!parsed.ok) {
      return errorResponse(400, parsed.error);
    }

    const report = parsed.report;
    const throttleKey = `sentry:${report.sentryProject || 'default'}`;
    const verdict = checkIngestionRateAndDedup(report, throttleKey);
    if (!verdict.allowed) {
      if (verdict.reason === 'rate_limited') {
        return errorResponse(429, 'تعداد گزارش‌های Sentry در دقیقه بیش از حد مجاز است.', 'RATE_LIMITED');
      }
      return jsonResponse(
        {
          success: true,
          accepted: true,
          source: 'sentry',
          deduplicated: true,
        },
        200
      );
    }

    await dispatchUnifiedError(env, ctx, report);
    return jsonResponse(
      {
        success: true,
        accepted: true,
        source: 'sentry',
        deduplicated: false,
      },
      200
    );
  }

  // 2.5. GitHub Actions Quality Engine Internal Endpoints (Bearer QUALITY_SECRET)
  if (method === 'GET' && path === '/api/v1/internal/nodes/candidates') {
    return await handleInternalNodesCandidates(request, env, ctx);
  }
  if (method === 'POST' && path === '/api/v1/internal/nodes/sync') {
    return await handleInternalNodesSync(request, env, ctx);
  }
  if (method === 'POST' && (path === '/admin/nodes/purge' || path === '/api/admin/nodes/purge')) {
    return await handleAdminNodesPurge(request, env, ctx);
  }
  if (method === 'GET' && (path === '/admin/panels' || path === '/api/admin/panels')) {
    return await handleAdminListPanels(request, env);
  }
  if (method === 'POST' && (path === '/admin/panels' || path === '/api/admin/panels')) {
    return await handleAdminCreatePanel(request, env);
  }
  if (method === 'DELETE' && /^\/(?:api\/)?admin\/panels\/([^/]+)$/.test(path)) {
    const panelIdRaw = /^\/(?:api\/)?admin\/panels\/([^/]+)$/.exec(path)![1];
    return await handleAdminDeletePanel(request, env, panelIdRaw);
  }
  if (method === 'GET' && (path === '/admin/usage/summary' || path === '/api/admin/usage/summary')) {
    return await handleAdminUsageSummary(request, env);
  }
  if (method === 'POST' && (path === '/admin/intelligence' || path === '/api/admin/intelligence')) {
    return await handlePostIntelligenceUpdate(request, env);
  }
  if (method === 'POST' && path === '/api/admin/sync-harvested-nodes') {
    return await handleSyncHarvestedNodes(request, env, ctx);
  }
  if (method === 'GET' && path === '/api/admin/telegram-sources') {
    return await handleListTelegramSources(request, env);
  }
  if (method === 'POST' && path === '/api/admin/telegram-sources') {
    return await handleUpsertTelegramSources(request, env);
  }
  if (method === 'POST' && path === '/api/v1/internal/devices/cleanup-legacy') {
    const secret = env.QUALITY_SECRET || env.QUALITY_ENGINE_SECRET || '';
    if (!secret) {
      return errorResponse(503, 'کلید داخلی سرویس پیکربندی نشده است.');
    }
    const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
    if (!provided || !(await constantTimeEquals(provided, secret))) {
      return errorResponse(401, 'دسترسی داخلی مجاز نیست.', 'UNAUTHORIZED_INTERNAL');
    }
    let body: Record<string, unknown> = {};
    try {
      const raw = await request.text();
      if (raw.trim()) body = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      body = {};
    }
    const subIdRaw = Number(body.subscription_id);
    const targetSubId = Number.isSafeInteger(subIdRaw) && subIdRaw > 0 ? subIdRaw : undefined;
    const cleanup = await cleanupStaleLegacyDevices(env.DB, targetSubId);
    return jsonResponse({
      success: true,
      removed_count: cleanup.removedCount,
      affected_subscriptions: cleanup.affectedSubscriptions,
    });
  }

  // 3. QualityEngine — Fetch Active/Candidate Nodes (Protected by QUALITY_ENGINE_SECRET)
  if (method === 'GET' && path === '/api/v1/nodes/active') {
    if (!env.QUALITY_ENGINE_SECRET) {
      return errorResponse(503, 'کلید امنیتی QualityEngine پیکربندی نشده است.');
    }
    const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
    if (!provided || !(await constantTimeEquals(provided, env.QUALITY_ENGINE_SECRET))) {
      return errorResponse(401, 'دسترسی QualityEngine مجاز نیست.', 'UNAUTHORIZED_QUALITY_ENGINE');
    }

    const caps = parseClientProtocolCapabilities(request);
    const subVersion = await resolveEdgeSubVersion(env);

    return await withEdgeCache({
      cachePath: buildVersionedCachePath(EDGE_CACHE_PATHS.NODES_ACTIVE, subVersion, caps.canonicalKey),
      ttlSeconds: EDGE_TTL_NODES_SECONDS,
      origin: request,
      request,
      ctx,
      producer: async () => {
        try {
          await ensureSchemaColumns(env.DB);
          let nodeRows: DonatedOutboundRow[] = [];
          let subSourceRows: SubscriptionSourceRow[] = [];
          let schemaFallbackUsed = false;

      try {
        const [rowsRes, subSourcesRes] = await executeD1Batch<Record<string, unknown>>(env.DB, [
          env.DB.prepare(
            `SELECT id, tag, protocol, server_address, server_port, config_json,
                    compiled_outbound_json, validation_error,
                    country_code, status, fail_count,
                    consecutive_failures, quarantine_until, score_history_json, client_fail_reports,
                    is_official, allocation_mode,
                    assigned_tier, allow_web, allow_download, allow_gaming, allow_static_ip,
                    bypass_conditions, fingerprint_sha256
             FROM donated_outbounds
             WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) IN ('active', 'inactive')
             ORDER BY is_official DESC, id ASC
             LIMIT 200`
          ),
          env.DB.prepare(
            `SELECT id, category, sub_url, tag, total_nodes, healthy_nodes, bypass_conditions, last_sync_at
             FROM subscription_sources
             WHERE status = 'active'
             ORDER BY id ASC
             LIMIT 50`
          ),
        ]);

        nodeRows = ((rowsRes?.results || []) as unknown) as DonatedOutboundRow[];
        subSourceRows = ((subSourcesRes?.results || []) as unknown) as SubscriptionSourceRow[];
      } catch (batchErr) {
        if (!isMissingSchemaElementError(batchErr)) {
          throw batchErr;
        }
        schemaFallbackUsed = true;

        // Report pending D1 migration warning non-blockingly so admin knows migrations need applying
        await reportWorkerError(env, ctx, {
          moduleOrFile: 'cloudflare-worker/src/routes.ts',
          actionOrRoute: 'GET /api/v1/nodes/active (schema-fallback)',
          error: batchErr,
          context: {
            fallback_activated: true,
            hint: 'Run wrangler d1 migrations apply sentra-db --remote (migrations 003/004/008)',
          },
        });

        // Fallback 1: Query donated_outbounds using pre-004 base columns (with ultra-safe minimal retry)
        try {
          const fallbackNodes = await env.DB.prepare(
            `SELECT id, tag, protocol, server_address, server_port, config_json,
                    country_code, status, fail_count, is_official, allocation_mode,
                    assigned_tier, allow_web, allow_download, allow_gaming, allow_static_ip,
                    fingerprint_sha256
             FROM donated_outbounds
             WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) IN ('active', 'inactive')
             ORDER BY is_official DESC, id ASC
             LIMIT 200`
          ).all<Record<string, unknown>>();
          nodeRows = ((fallbackNodes?.results || []) as unknown) as DonatedOutboundRow[];
        } catch (nodesErr) {
          if (!isMissingSchemaElementError(nodesErr)) {
            throw nodesErr;
          }
          const minimalNodes = await env.DB.prepare(
            `SELECT id, tag, protocol, server_address, server_port, config_json, status, fail_count
             FROM donated_outbounds
             WHERE LOWER(COALESCE(NULLIF(TRIM(status), ''), 'active')) IN ('active', 'inactive')
             ORDER BY id ASC
             LIMIT 200`
          ).all<Record<string, unknown>>();
          nodeRows = ((minimalNodes?.results || []) as unknown) as DonatedOutboundRow[];
        }

        // Fallback 2: Query subscription_sources without requiring migration-003 `status` column
        try {
          const fallbackSubs = await env.DB.prepare(
            `SELECT id, category, sub_url, tag, total_nodes, healthy_nodes, last_sync_at
             FROM subscription_sources
             ORDER BY id ASC
             LIMIT 50`
          ).all<Record<string, unknown>>();
          subSourceRows = ((fallbackSubs?.results || []) as unknown) as SubscriptionSourceRow[];
        } catch (subsErr) {
          if (!isMissingSchemaElementError(subsErr)) {
            throw subsErr;
          }
          subSourceRows = [];
        }
      }

      const filteredNodeRows = caps.isRestricted
        ? filterCompatibleProtocols(nodeRows, caps.allowedProtocols)
        : nodeRows;

      return jsonResponse({
        ok: true,
        success: true,
        schema_fallback: schemaFallbackUsed,
        count: filteredNodeRows.length,
        nodes: filteredNodeRows.map((row) => ({
          id: row.id,
          tag: row.tag,
          protocol: row.protocol,
          server_address: row.server_address,
          server_port: row.server_port,
          config_json: row.compiled_outbound_json || row.config_json,
          compiled_outbound_json: row.compiled_outbound_json || null,
          country_code: row.country_code || 'XX',
          status: row.status,
          fail_count: Number(row.fail_count || 0),
          consecutive_failures: Number(row.consecutive_failures || 0),
          quarantine_until: row.quarantine_until || null,
          score_history_json: row.score_history_json || '[]',
          client_fail_reports: Number(row.client_fail_reports || 0),
          is_official: Number(row.is_official || 0) === 1,
          allocation_mode: row.allocation_mode || 'auto',
          assigned_tier: row.assigned_tier || 'web_browsing',
          allow_web: row.allow_web ?? 1,
          allow_download: row.allow_download ?? 1,
          allow_gaming: row.allow_gaming ?? 0,
          allow_static_ip: row.allow_static_ip ?? 0,
          bypass_conditions: Number(row.bypass_conditions || 0) === 1,
          fingerprint_sha256: row.fingerprint_sha256 || null,
        })),
        subscription_sources: subSourceRows.map((src) => ({
          id: src.id,
          category: src.category,
          sub_url: src.sub_url,
          tag: src.tag,
          total_nodes: Number(src.total_nodes || 0),
          healthy_nodes: Number(src.healthy_nodes || 0),
          bypass_conditions: Number(src.bypass_conditions || 0) === 1,
          last_sync_at: src.last_sync_at || null,
        })),
      }, 200, {
        'X-Sentra-Sub-Version': subVersion || 'v1',
        ETag: buildRevisionEtag([
          'nodes-active',
          ...(subVersion ? [subVersion] : []),
          filteredNodeRows.length,
          subSourceRows.length,
          filteredNodeRows.map((n) => `${n.id}:${n.status}:${n.fail_count ?? 0}`).join(',').slice(0, 40),
          ...(caps.canonicalKey ? [caps.canonicalKey] : []),
        ]),
      });
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err || 'Unknown D1/KV error');
      await reportWorkerError(env, ctx, {
        moduleOrFile: 'cloudflare-worker/src/routes.ts',
        actionOrRoute: 'GET /api/v1/nodes/active',
        error: err,
        context: { endpoint: '/api/v1/nodes/active' },
      });
          return jsonResponse(
            {
              ok: false,
              success: false,
              error: errMessage,
            },
            500
          );
        }
      },
    });
  }

  // 5. QualityEngine — Receive Health Report (POST /api/v1/nodes/health-report)
  // Uses a single batched read + Diff-Only Writes + db.batch() to stay well below D1 write limits.
  if (method === 'POST' && path === '/api/v1/nodes/health-report') {
    if (!env.QUALITY_ENGINE_SECRET) {
      return errorResponse(503, 'کلید امنیتی QualityEngine پیکربندی نشده است.');
    }
    const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
    if (!provided || !(await constantTimeEquals(provided, env.QUALITY_ENGINE_SECRET))) {
      return errorResponse(401, 'دسترسی QualityEngine مجاز نیست.', 'UNAUTHORIZED_QUALITY_ENGINE');
    }

    let payload: HealthReportPayload;
    try {
      payload = (await request.json()) as HealthReportPayload;
    } catch {
      return errorResponse(400, 'بدنه JSON گزارش سلامت معتبر نیست.');
    }

    const nodeResults = Array.isArray(payload.results) ? payload.results.slice(0, 250) : [];
    const subReports = Array.isArray(payload.subscription_reports)
      ? payload.subscription_reports.slice(0, 50)
      : [];

    if (nodeResults.length === 0 && subReports.length === 0) {
      return errorResponse(400, 'آرایه results و subscription_reports خالی است.');
    }

    try {
      await ensureSchemaColumns(env.DB);

    const nodeIds = Array.from(
      new Set(
        nodeResults
          .map((item) => Number(item.outbound_id))
          .filter((id) => Number.isInteger(id) && id > 0)
      )
    );
    const sourceIds = Array.from(
      new Set(
        subReports
          .map((src) => Number(src.source_id))
          .filter((id) => Number.isInteger(id) && id > 0)
      )
    );
    const discoveredFps = Array.from(
      new Set(
        subReports.flatMap((src) =>
          (Array.isArray(src.discovered_nodes) ? src.discovered_nodes.slice(0, 50) : [])
            .map((n) => String(n.fingerprint_sha256 || '').trim())
            .filter(Boolean)
        )
      )
    );

    // 1. Single initial batched read using PRIMARY KEY / UNIQUE INDEX lookups
    const readStmts: D1PreparedStatement[] = [];
    let nodeReadIdx = -1;
    let sourceReadIdx = -1;
    let fpReadIdx = -1;

    if (nodeIds.length > 0) {
      nodeReadIdx = readStmts.length;
      const placeholders = nodeIds.map(() => '?').join(', ');
      readStmts.push(
        env.DB.prepare(
          `SELECT id, tag, protocol, status, health_score, fail_count,
                  consecutive_failures, quarantine_until, score_history_json, client_fail_reports,
                  gemini_ok, trading_safe, allow_static_ip, offline_since, allocation_mode,
                  compiled_outbound_json, validation_error
           FROM donated_outbounds
           WHERE id IN (${placeholders})`
        ).bind(...nodeIds)
      );
    }

    if (sourceIds.length > 0) {
      sourceReadIdx = readStmts.length;
      const placeholders = sourceIds.map(() => '?').join(', ');
      readStmts.push(
        env.DB.prepare(
          `SELECT id, total_nodes, healthy_nodes
           FROM subscription_sources
           WHERE id IN (${placeholders})`
        ).bind(...sourceIds)
      );
    }

    if (discoveredFps.length > 0) {
      fpReadIdx = readStmts.length;
      const placeholders = discoveredFps.map(() => '?').join(', ');
      readStmts.push(
        env.DB.prepare(
          `SELECT id, status, health_score, fail_count, gemini_ok, trading_safe,
                  fingerprint_sha256, compiled_outbound_json
           FROM donated_outbounds
           WHERE fingerprint_sha256 IN (${placeholders})`
        ).bind(...discoveredFps)
      );
    }

    const readResults = await executeD1Batch<Record<string, unknown>>(env.DB, readStmts);

    interface ExistingHealthNode {
      id: number;
      tag: string;
      protocol: string;
      status: string;
      health_score: number;
      fail_count: number;
      consecutive_failures?: number;
      quarantine_until?: string | null;
      score_history_json?: string | null;
      client_fail_reports?: number;
      gemini_ok: number;
      trading_safe: number;
      allow_static_ip: number;
      offline_since: string | null;
      allocation_mode: string;
      compiled_outbound_json: string | null;
      validation_error: string | null;
    }
    interface ExistingSubSource {
      id: number;
      total_nodes: number;
      healthy_nodes: number;
    }
    interface ExistingFpNode {
      id: number;
      status: string;
      health_score: number;
      fail_count: number;
      gemini_ok: number;
      trading_safe: number;
      fingerprint_sha256: string;
      compiled_outbound_json: string | null;
    }

    const existingNodesById = new Map<number, ExistingHealthNode>();
    if (nodeReadIdx >= 0) {
      for (const row of (readResults[nodeReadIdx]?.results || []) as unknown as ExistingHealthNode[]) {
        existingNodesById.set(Number(row.id), row);
      }
    }

    const existingSourcesById = new Map<number, ExistingSubSource>();
    if (sourceReadIdx >= 0) {
      for (const row of (readResults[sourceReadIdx]?.results || []) as unknown as ExistingSubSource[]) {
        existingSourcesById.set(Number(row.id), row);
      }
    }

    const existingNodesByFp = new Map<string, ExistingFpNode>();
    if (fpReadIdx >= 0) {
      for (const row of (readResults[fpReadIdx]?.results || []) as unknown as ExistingFpNode[]) {
        if (row.fingerprint_sha256) {
          existingNodesByFp.set(String(row.fingerprint_sha256), row);
        }
      }
    }

    const writeStatements: D1PreparedStatement[] = [];
    let updated = 0;
    let writesSkipped = 0;
    let deactivated = 0;
    let quarantinedCount = 0;
    let geminiReady = 0;
    let subscriptionSourcesUpdated = 0;
    let discoveredNodesAdded = 0;
    const quarantinedNodesSummary: Array<{
      id: number;
      tag: string;
      protocol: string;
      reason: string;
    }> = [];
    const deactivatedNodeTags: string[] = [];

    let nodesChanged = false;

    // 2. Diff-Only Writes for evaluated DB nodes
    for (const item of nodeResults) {
      const nodeId = Number(item.outbound_id);
      if (!Number.isInteger(nodeId) || nodeId <= 0) continue;

      const existing = existingNodesById.get(nodeId);
      if (!existing) continue;

      const latencyMs = Math.max(0, Math.min(9999, Math.round(Number(item.latency_ms) || 9999)));
      const jitterMs = Math.max(0, Math.min(9999, Math.round(Number(item.jitter_ms) || 0)));
      const speedMbps = Math.max(0, Number(item.speed_mbps) || 0);
      const speedScore = Math.max(0, Math.min(100, Math.round(Number(item.speed_score) || 0)));
      const healthScore = Math.max(0, Math.min(100, Math.round(Number(item.health_score) || speedScore)));
      const geminiOk = item.gemini_ok ? 1 : 0;
      const tradingSafe = item.trading_safe ? 1 : 0;

      // Stage-1 sing-box check / strict schema failure -> Quarantine (logged to Turso, zero Telegram spam)
      if (item.quarantined) {
        const validationError = String(
          item.validation_error || item.error_msg || 'Failed sing-box 1.14+ schema validation'
        ).slice(0, 500);
        if (
          existing.status !== 'quarantined' ||
          existing.validation_error !== validationError ||
          Number(existing.health_score) !== 0
        ) {
          writeStatements.push(
            env.DB.prepare(
              `UPDATE donated_outbounds
               SET status = 'quarantined', validation_error = ?, rejection_reason = ?,
                   health_score = 0, gemini_ok = 0, trading_safe = 0,
                   last_checked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
               WHERE id = ?`
            ).bind(validationError, validationError, nodeId)
          );
          nodesChanged = true;
          deactivated += 1;
        } else {
          writesSkipped += 1;
        }
        quarantinedCount += 1;
        quarantinedNodesSummary.push({
          id: nodeId,
          tag: existing.tag,
          protocol: existing.protocol,
          reason: validationError,
        });
        updated += 1;
        continue;
      }

      if (!item.security_passed) {
        const rejectReason = String(item.validation_error || item.error_msg || 'Failed security audit').slice(0, 500);
        if (
          existing.status !== 'rejected' ||
          existing.validation_error !== rejectReason ||
          Number(existing.health_score) !== 0
        ) {
          writeStatements.push(
            env.DB.prepare(
              `UPDATE donated_outbounds
               SET status = 'rejected', rejection_reason = ?, validation_error = ?, health_score = 0,
                   last_checked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
               WHERE id = ?`
            ).bind(rejectReason, rejectReason, nodeId)
          );
          nodesChanged = true;
          deactivated += 1;
        } else {
          writesSkipped += 1;
        }
        quarantinedCount += 1;
        quarantinedNodesSummary.push({
          id: nodeId,
          tag: existing.tag,
          protocol: existing.protocol,
          reason: rejectReason,
        });
        updated += 1;
        continue;
      }

      const rawScoreInput = Math.max(
        0,
        Math.min(
          100,
          Math.round(
            item.raw_score !== undefined && Number.isFinite(Number(item.raw_score))
              ? Number(item.raw_score)
              : Number(item.health_score) || speedScore
          )
        )
      );

      if (item.is_healthy) {
        if (geminiOk === 1) geminiReady += 1;
        const autoStatic =
          existing.allocation_mode === 'auto' && geminiOk === 1 && tradingSafe === 1 ? 1 : null;
        const nextAllowStatic = autoStatic ?? Number(existing.allow_static_ip || 0);
        const compiledJson =
          typeof item.compiled_outbound_json === 'string' &&
          item.compiled_outbound_json.trim().startsWith('{')
            ? item.compiled_outbound_json.trim()
            : null;

        const existingHistory = parseScoreHistory(existing.score_history_json);
        const cb = evaluateCircuitBreakerOnQualityResult({
          isHealthy: true,
          currentConsecutiveFailures: Math.max(
            Number(existing.consecutive_failures || 0),
            Number(existing.fail_count || 0)
          ),
          currentScoreHistoryJson: existing.score_history_json,
          currentClientFailReports: Number(existing.client_fail_reports || 0),
          latestRawScore: rawScoreInput,
        });

        const scoreHistoryChanged =
          existingHistory.length > 0 &&
          cb.scoreHistoryJson !== (existing.score_history_json || '[]') &&
          existingHistory[0] !== rawScoreInput;

        const changed =
          existing.status !== 'active' ||
          Number(existing.health_score) !== cb.healthScore ||
          scoreHistoryChanged ||
          Number(existing.fail_count || 0) !== 0 ||
          Number(existing.consecutive_failures || 0) !== 0 ||
          Number(existing.client_fail_reports || 0) !== 0 ||
          Boolean(existing.quarantine_until) ||
          Number(existing.gemini_ok || 0) !== geminiOk ||
          Number(existing.trading_safe || 0) !== tradingSafe ||
          Number(existing.allow_static_ip || 0) !== nextAllowStatic ||
          existing.validation_error !== null ||
          (compiledJson !== null && existing.compiled_outbound_json !== compiledJson);

        if (changed) {
          writeStatements.push(
            env.DB.prepare(
              `UPDATE donated_outbounds
               SET latency_ms = ?, jitter_ms = ?, speed_mbps = ?, speed_score = ?,
                   health_score = ?, score_history_json = ?,
                   gemini_ok = ?, trading_safe = ?,
                   status = 'active', fail_count = 0,
                   consecutive_failures = 0, client_fail_reports = 0,
                   quarantine_until = NULL, offline_since = NULL,
                   validation_error = NULL,
                   compiled_outbound_json = COALESCE(?, compiled_outbound_json),
                   allow_static_ip = COALESCE(?, allow_static_ip),
                   last_online_at = CURRENT_TIMESTAMP, last_checked_at = CURRENT_TIMESTAMP,
                   updated_at = CURRENT_TIMESTAMP
               WHERE id = ?`
            ).bind(
              latencyMs,
              jitterMs,
              speedMbps,
              speedScore,
              cb.healthScore,
              cb.scoreHistoryJson,
              geminiOk,
              tradingSafe,
              compiledJson,
              autoStatic,
              nodeId
            )
          );
          nodesChanged = true;
        } else {
          writesSkipped += 1;
        }
      } else {
        const wasQuarantined = isNodeQuarantined(existing.quarantine_until);
        const cb = evaluateCircuitBreakerOnQualityResult({
          isHealthy: false,
          currentConsecutiveFailures: Math.max(
            Number(existing.consecutive_failures || 0),
            Number(existing.fail_count || 0)
          ),
          currentScoreHistoryJson: existing.score_history_json,
          currentClientFailReports: Number(existing.client_fail_reports || 0),
          latestRawScore: 0,
        });

        // Keep status = 'active' (temporary quarantine via quarantine_until instead of permanent removal)
        const nextStatus = existing.status === 'inactive' ? 'inactive' : 'active';
        if (cb.isQuarantined && !wasQuarantined) {
          deactivated += 1;
          if (deactivatedNodeTags.length < 8) {
            deactivatedNodeTags.push(
              `${existing.tag} (${String(item.error_msg || 'offline').slice(0, 60)})`
            );
          }
        }

        const changed =
          existing.status !== nextStatus ||
          Number(existing.fail_count || 0) !== cb.consecutiveFailures ||
          Number(existing.consecutive_failures || 0) !== cb.consecutiveFailures ||
          (existing.quarantine_until || null) !== cb.quarantineUntil ||
          Number(existing.health_score) !== cb.healthScore ||
          (existing.score_history_json || '[]') !== cb.scoreHistoryJson ||
          Number(existing.gemini_ok || 0) !== 0 ||
          Number(existing.trading_safe || 0) !== 0;

        if (changed) {
          writeStatements.push(
            env.DB.prepare(
              `UPDATE donated_outbounds
               SET latency_ms = ?, jitter_ms = ?, speed_mbps = 0, speed_score = 0,
                   health_score = ?, score_history_json = ?,
                   gemini_ok = 0, trading_safe = 0,
                   status = ?, fail_count = ?, consecutive_failures = ?,
                   quarantine_until = ?,
                   offline_since = COALESCE(offline_since, CURRENT_TIMESTAMP),
                   last_checked_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
               WHERE id = ?`
            ).bind(
              latencyMs,
              jitterMs,
              cb.healthScore,
              cb.scoreHistoryJson,
              nextStatus,
              cb.consecutiveFailures,
              cb.consecutiveFailures,
              cb.quarantineUntil,
              nodeId
            )
          );
          nodesChanged = true;
        } else {
          writesSkipped += 1;
        }
      }

      updated += 1;
    }

    // 3. Diff-Only Writes for subscription_sources & discovered nodes
    const seenNewFps = new Set<string>();
    for (const srcReport of subReports) {
      const sourceId = Number(srcReport.source_id);
      if (!Number.isInteger(sourceId) || sourceId <= 0) continue;

      const totalNodes = Math.max(0, Math.round(Number(srcReport.total_nodes) || 0));
      const healthyNodes = Math.max(0, Math.round(Number(srcReport.healthy_nodes) || 0));

      const existingSrc = existingSourcesById.get(sourceId);
      if (
        !existingSrc ||
        Number(existingSrc.total_nodes) !== totalNodes ||
        Number(existingSrc.healthy_nodes) !== healthyNodes
      ) {
        writeStatements.push(
          env.DB.prepare(
            `UPDATE subscription_sources
             SET total_nodes = ?, healthy_nodes = ?, last_sync_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          ).bind(totalNodes, healthyNodes, sourceId)
        );
      } else {
        writesSkipped += 1;
      }
      subscriptionSourcesUpdated += 1;

      const category = String(srcReport.category || 'web_browsing').trim().toLowerCase();
      const allowWeb = category === 'web_browsing' || category === 'download' ? 1 : 0;
      const allowDownload = category === 'download' || category === 'web_browsing' ? 1 : 0;
      const allowGaming = category === 'gaming' ? 1 : 0;
      const allowStaticIp = category === 'static_ip' ? 1 : 0;
      const assignedTier =
        category === 'gaming'
          ? 'gaming'
          : category === 'static_ip'
          ? 'static_ip'
          : category === 'download'
          ? 'download'
          : 'web_browsing';

      const discovered = Array.isArray(srcReport.discovered_nodes)
        ? srcReport.discovered_nodes.slice(0, 50)
        : [];
      for (const node of discovered) {
        const fp = String(node.fingerprint_sha256 || '').trim();
        if (!fp || !node.server_address || !node.protocol) continue;

        let compiledJson = String(node.compiled_outbound_json || node.config_json || '{}');
        try {
          const parsedCandidate = JSON.parse(compiledJson) as Record<string, unknown>;
          const checked = validateSingboxOutboundStrict(parsedCandidate);
          if (!checked.ok) {
            quarantinedCount += 1;
            quarantinedNodesSummary.push({
              id: 0,
              tag: String(node.tag || 'SubNode').slice(0, 64),
              protocol: String(node.protocol),
              reason: checked.error,
            });
            continue;
          }
          compiledJson = checked.compiledJson;
        } catch {
          quarantinedCount += 1;
          continue;
        }

        const existingNode = existingNodesByFp.get(fp);
        const lat = Math.max(0, Math.min(9999, Math.round(Number(node.latency_ms) || 120)));
        const jit = Math.max(0, Math.min(9999, Math.round(Number(node.jitter_ms) || 0)));
        const spd = Math.max(0, Number(node.speed_mbps) || 0);
        const spdScore = Math.max(0, Math.min(100, Math.round(Number(node.speed_score) || 60)));
        const hScore = Math.max(0, Math.min(100, Math.round(Number(node.health_score) || spdScore)));
        const gOk = node.gemini_ok ? 1 : 0;
        const tSafe = node.trading_safe ? 1 : 0;
        if (gOk === 1) geminiReady += 1;

        if (existingNode) {
          const changed =
            existingNode.status !== 'active' ||
            Number(existingNode.health_score) !== hScore ||
            Number(existingNode.fail_count || 0) !== 0 ||
            Number(existingNode.gemini_ok || 0) !== gOk ||
            Number(existingNode.trading_safe || 0) !== tSafe ||
            existingNode.compiled_outbound_json !== compiledJson;
          if (changed) {
            writeStatements.push(
              env.DB.prepare(
                `UPDATE donated_outbounds
                 SET latency_ms = ?, jitter_ms = ?, speed_mbps = ?, speed_score = ?,
                     health_score = ?, gemini_ok = ?, trading_safe = ?, status = 'active',
                     fail_count = 0, offline_since = NULL, validation_error = NULL,
                     compiled_outbound_json = ?,
                     last_online_at = CURRENT_TIMESTAMP, last_checked_at = CURRENT_TIMESTAMP,
                     updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?`
              ).bind(lat, jit, spd, spdScore, hScore, gOk, tSafe, compiledJson, existingNode.id)
            );
            nodesChanged = true;
          } else {
            writesSkipped += 1;
          }
        } else if (!seenNewFps.has(fp)) {
          seenNewFps.add(fp);
          writeStatements.push(
            env.DB.prepare(
              `INSERT INTO donated_outbounds (
                 donor_user_id, tag, protocol, server_address, server_port, config_json,
                 compiled_outbound_json, validation_error,
                 latency_ms, jitter_ms, speed_mbps, speed_score, assigned_tier, health_score,
                 status, fail_count, raw_link, fingerprint_sha256, is_official, label,
                 country_code, country_name, allow_web, allow_download, allow_gaming, allow_static_ip,
                 gemini_ok, trading_safe, allocation_mode, last_online_at, last_checked_at
               ) VALUES (NULL, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
            ).bind(
              String(node.tag || 'SubNode').slice(0, 64),
              String(node.protocol),
              String(node.server_address),
              Math.max(1, Math.min(65535, Math.round(Number(node.server_port) || 443))),
              compiledJson,
              compiledJson,
              lat,
              jit,
              spd,
              spdScore,
              assignedTier,
              hScore,
              String(node.raw_link || ''),
              fp,
              String(node.tag || 'SubNode').slice(0, 64),
              String(node.country_code || 'XX').slice(0, 4),
              String(node.country_name || 'Global 🌐').slice(0, 40),
              allowWeb,
              allowDownload,
              allowGaming,
              allowStaticIp,
              gOk,
              tSafe,
              category
            )
          );
          nodesChanged = true;
          discoveredNodesAdded += 1;
        }
      }
    }

    // 4. Execute all changed writes in chunked db.batch() and invalidate L1+L2 KV + Edge Cache + Snapshot
    if (writeStatements.length > 0) {
      await executeD1Batch(env.DB, writeStatements);
      if (nodesChanged) {
        await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
        await rebuildNodesSnapshot(env, request);
      } else {
        await invalidateEdgeNodesCache(request);
        if (subscriptionSourcesUpdated > 0) {
          await rebuildNodesSnapshot(env, request);
        }
      }
    } else if (subscriptionSourcesUpdated > 0) {
      await invalidateEdgeNodesCache(request);
    }

    // 5. Inspect remaining healthy capacity per plan tier (single lightweight aggregate query)
    let activePoolCount = 1;
    let freeTierActive = 1;
    let proTierActive = 1;
    let flowPlusTierActive = 1;
    if (writeStatements.length > 0 || quarantinedCount > 0 || updated > 0 || subscriptionSourcesUpdated > 0) {
      try {
        const capRow = await env.DB.prepare(
          `SELECT
             COUNT(*) AS cnt,
             COALESCE(SUM(CASE WHEN allow_web = 1 OR allow_download = 1 THEN 1 ELSE 0 END), 0) AS free_cnt,
             COALESCE(SUM(CASE WHEN allow_web = 1 OR allow_download = 1 OR allow_static_ip = 1 THEN 1 ELSE 0 END), 0) AS pro_cnt,
             COALESCE(SUM(CASE WHEN allow_web = 1 OR allow_download = 1 OR allow_static_ip = 1 OR allow_gaming = 1 THEN 1 ELSE 0 END), 0) AS flow_cnt
           FROM donated_outbounds
           WHERE status = 'active'
             AND (quarantine_until IS NULL OR datetime(quarantine_until) <= datetime('now'))`
        ).first<{
          cnt: number;
          free_cnt: number;
          pro_cnt: number;
          flow_cnt: number;
        }>();
        activePoolCount = Number(capRow?.cnt ?? 0);
        freeTierActive = Number(capRow?.free_cnt ?? 0);
        proTierActive = Number(capRow?.pro_cnt ?? 0);
        flowPlusTierActive = Number(capRow?.flow_cnt ?? 0);
      } catch {
        activePoolCount = 1;
      }
    }

    const bundleChecks = Array.isArray(payload.bundle_checks) ? payload.bundle_checks : [];
    const failedBundles = bundleChecks.filter((b) => b && b.passed === false);
    const depletedPlans: string[] = [];
    if (updated > 0 || subscriptionSourcesUpdated > 0) {
      if (freeTierActive === 0) depletedPlans.push('Free');
      if (proTierActive === 0) depletedPlans.push('Pro');
      if (flowPlusTierActive === 0) depletedPlans.push('Flow+');
    }

    // Alert Telegram topic_logs_id ONLY on complete plan capacity depletion or Stage-2 bundle check failure
    // (Individual quarantined nodes are recorded in Turso telemetry_logs without spamming Telegram)
    if (depletedPlans.length > 0 || failedBundles.length > 0) {
      const summaryLines: string[] = [
        `Checked: ${updated} | Writes: ${writeStatements.length} | Skipped: ${writesSkipped} | Quarantined: ${quarantinedCount} | Active Pool: ${activePoolCount}`,
      ];
      if (depletedPlans.length > 0) {
        summaryLines.push(
          `CRITICAL: Plan capacity reached 0 healthy nodes for: ${depletedPlans.join(', ')}`
        );
      }
      if (deactivatedNodeTags.length > 0) {
        summaryLines.push(`Affected Nodes: ${deactivatedNodeTags.slice(0, 5).join(', ')}`);
      }
      if (quarantinedNodesSummary.length > 0) {
        summaryLines.push(
          `Quarantined Nodes: ${quarantinedNodesSummary
            .slice(0, 5)
            .map((q) => `${q.tag} (${q.reason.slice(0, 60)})`)
            .join(', ')}`
        );
      }
      for (const b of failedBundles) {
        summaryLines.push(
          `CRITICAL: Stage-2 sing-box check failed for plan "${b.plan_tier}" (${b.node_count} nodes): ${String(
            b.error || 'unknown error'
          ).slice(0, 180)}`
        );
      }

      await dispatchErrorAlert(env, ctx, 'QualityEngine (plan-capacity-alert)', summaryLines.join('\n'));
    }

    // Offload QualityEngine health + quarantine history to Turso telemetry_logs (zero D1 Row Writes, zero Telegram noise)
    const tursoHealthWrite = logTelemetryToTurso(env, {
      platform: 'github-actions',
      eventType: quarantinedCount > 0 ? 'node_quarantine_and_health_report' : 'node_health_report',
      details: {
        runner: payload.runner || 'quality-engine',
        checked_at: payload.checked_at || new Date().toISOString(),
        checked_nodes: updated,
        d1_writes: writeStatements.length,
        d1_writes_skipped: writesSkipped,
        deactivated,
        quarantined_count: quarantinedCount,
        quarantined_nodes: quarantinedNodesSummary.slice(0, 40),
        bundle_checks: bundleChecks,
        tier_capacity: {
          total_active: activePoolCount,
          free: freeTierActive,
          pro: proTierActive,
          flow_plus: flowPlusTierActive,
        },
        gemini_ready: geminiReady,
        subscription_sources_updated: subscriptionSourcesUpdated,
        discovered_nodes_added: discoveredNodesAdded,
        nodes_sample: nodeResults.slice(0, 30).map((n) => ({
          id: Number(n.outbound_id),
          healthy: Boolean(n.is_healthy),
          quarantined: Boolean(n.quarantined),
          latency_ms: Math.round(Number(n.latency_ms) || 0),
          health_score: Math.round(Number(n.health_score) || 0),
          gemini_ok: Boolean(n.gemini_ok),
        })),
      },
    }).then(() => undefined);

    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(tursoHealthWrite);
    } else {
      await tursoHealthWrite;
    }

    return jsonResponse({
      ok: true,
      success: true,
      updated,
      db_writes: writeStatements.length,
      writes_skipped: writesSkipped,
      deactivated,
      quarantined: quarantinedCount,
      gemini_ready: geminiReady,
      subscription_sources_updated: subscriptionSourcesUpdated,
      discovered_nodes_added: discoveredNodesAdded,
      tier_capacity: {
        total_active: activePoolCount,
        free: freeTierActive,
        pro: proTierActive,
        flow_plus: flowPlusTierActive,
      },
      recorded_at: new Date().toISOString(),
    });
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err || 'Unknown D1/KV error');
      await reportWorkerError(env, ctx, {
        moduleOrFile: 'cloudflare-worker/src/routes.ts',
        actionOrRoute: 'POST /api/v1/nodes/health-report',
        error: err,
        context: {
          endpoint: '/api/v1/nodes/health-report',
          results_count: nodeResults.length,
          sub_reports_count: subReports.length,
        },
      });
      return jsonResponse(
        {
          ok: false,
          success: false,
          error: errMessage,
        },
        500
      );
    }
  }

  // 5b. Automated GitHub Releases Sync Endpoint: POST /api/v1/releases/sync (or /api/v1/internal/releases/sync)
  if (
    method === 'POST' &&
    (path === '/api/v1/releases/sync' || path === '/api/v1/internal/releases/sync')
  ) {
    if (!env.QUALITY_ENGINE_SECRET) {
      return errorResponse(503, 'کلید امنیتی QualityEngine پیکربندی نشده است.');
    }
    const provided = extractBearerOrHeaderSecret(request, 'X-Quality-Secret');
    if (!provided || !(await constantTimeEquals(provided, env.QUALITY_ENGINE_SECRET))) {
      return errorResponse(401, 'دسترسی همگام‌سازی انتشار مجاز نیست.', 'UNAUTHORIZED_RELEASE_SYNC');
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'بدنه JSON همگام‌سازی نسخه معتبر نیست.');
    }

    const platformRaw = String(body.platform || '').trim().toLowerCase();
    if (platformRaw !== 'android' && platformRaw !== 'windows') {
      return errorResponse(400, 'فیلد platform باید android یا windows باشد.');
    }

    const version = String(body.version || '').trim().slice(0, 48);
    if (!version) {
      return errorResponse(400, 'فیلد version الزامی است.');
    }

    const rawGithubUrl = String(body.github_url || '').trim();
    let parsedUrl: URL;
    try {
      parsedUrl = validateExternalHttpsUrl(rawGithubUrl);
      if (parsedUrl.protocol !== 'https:') {
        return errorResponse(400, 'آدرس github_url باید با https:// شروع شود.');
      }
    } catch {
      return errorResponse(400, 'آدرس github_url نامعتبر است.');
    }

    const telegramFileId =
      typeof body.telegram_file_id === 'string' && body.telegram_file_id.trim().length > 0
        ? body.telegram_file_id.trim().slice(0, 256)
        : null;

    await ensureSchemaColumns(env.DB);
    await env.DB.prepare(
      `INSERT INTO app_release_files (platform, version, github_url, telegram_file_id, updated_at)
       VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT(platform) DO UPDATE SET
         version = excluded.version,
         github_url = excluded.github_url,
         telegram_file_id = COALESCE(
           excluded.telegram_file_id,
           CASE
             WHEN excluded.version = app_release_files.version THEN app_release_files.telegram_file_id
             ELSE NULL
           END
         ),
         updated_at = CURRENT_TIMESTAMP`
    )
      .bind(platformRaw, version, parsedUrl.toString(), telegramFileId)
      .run();

    invalidateAppReleaseVersionsCache(env.DB);
    await invalidateEdgeVersionCache(request);

    return jsonResponse({
      success: true,
      platform: platformRaw,
      version,
      github_url: parsedUrl.toString(),
      has_telegram_file_id: Boolean(telegramFileId),
      updated_at: new Date().toISOString(),
    });
  }

  // 6. Standard-Compliant Multi-Format Subscription Endpoint (`/sub/:code`)
  //    Supports valid 8-digit connect codes across Base64 URIs (V2Box/V2Ray/v2rayN),
  //    raw URIs (`?format=raw`), Clash/Mihomo YAML (`?format=clash` or Clash UA),
  //    and Hiddify / sing-box JSON (`?format=singbox` or Hiddify/sing-box UA).
  // 6a. HTTPS-to-DeepLink Bridge for Telegram inline buttons: GET /open/:app/:token
  const openBridgeMatch = /^\/open\/([^/?#]+)\/([^/?#]+)\/?$/.exec(path);
  if (openBridgeMatch) {
    if (method !== 'GET' && method !== 'HEAD') {
      return errorResponse(405, 'فقط متد GET پشتیبانی می‌شود.', 'METHOD_NOT_ALLOWED');
    }
    let decodedApp = '';
    let decodedToken = '';
    try {
      decodedApp = decodeURIComponent(openBridgeMatch[1] || '');
      decodedToken = decodeURIComponent(openBridgeMatch[2] || '').trim();
    } catch {
      return errorResponse(400, 'توکن یا کد اشتراک نامعتبر است.', 'INVALID_TOKEN');
    }
    const app = normalizeOpenBridgeApp(decodedApp);
    if (!app) {
      return errorResponse(
        400,
        'برنامه انتخاب‌شده نامعتبر است. فقط hiddify یا singbox پشتیبانی می‌شود.',
        'INVALID_APP'
      );
    }
    if (!isValidOpenBridgeToken(decodedToken)) {
      return errorResponse(400, 'توکن یا کد اشتراک نامعتبر است.', 'INVALID_TOKEN');
    }
    const bridgeOrigin =
      url.protocol === 'https:' ? url.origin : resolvePublicWorkerOrigin(env);
    let links: { subUrl: string; deepLink: string };
    try {
      links = buildOpenBridgeLinks(bridgeOrigin, app, decodedToken);
    } catch {
      return errorResponse(400, 'آدرس یا توکن اشتراک نامعتبر است.', 'INVALID_TOKEN');
    }
    if (method === 'HEAD') {
      return new Response(null, {
        status: 200,
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        },
      });
    }
    return renderOpenBridgeHtmlResponse({ app, subUrl: links.subUrl, deepLink: links.deepLink });
  }

  //    Legacy non-8-digit public token routes remain disabled (403 PUBLIC_SUB_DISABLED).
  const subMatch = /^\/(?:api\/v1\/)?sub(?:\/([^/?#]+))?\/?$/.exec(path);
  if (subMatch) {
    const rawPathCode = subMatch[1] ? decodeURIComponent(subMatch[1]) : '';
    if (rawPathCode) {
      const provisionedResponse = await tryHandleProvisionedSubRequest(
        request,
        url,
        env,
        rawPathCode
      );
      if (provisionedResponse) {
        return provisionedResponse;
      }
    }

    const subClient = (url.searchParams.get('client') || '').trim().toLowerCase();
    const subPlatform = (url.searchParams.get('platform') || '').trim().toLowerCase();
    const subFormat = (url.searchParams.get('format') || '').trim().toLowerCase();
    const subMode = (url.searchParams.get('mode') || '').trim().toLowerCase();
    const userAgent = request.headers.get('User-Agent') || '';
    const rawCode = (
      rawPathCode ||
      url.searchParams.get('code') ||
      url.searchParams.get('connect_code') ||
      ''
    )
      .trim()
      .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
      .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
      .replace(/[\s\-_]+/g, '');

    const isIosV2BoxRequest =
      subClient === 'v2box' || subClient === 'ios' || subPlatform === 'ios';
    const hasValidEightDigitCode = isValidEightDigitConnectCode(rawCode);
    const hasExplicitSubFormat = Boolean(
      subFormat || subClient || subPlatform === 'ios' || url.searchParams.get('raw') === '1'
    );
    const hasProxyClientUserAgent =
      /v2box|clash|mihomo|hiddify|sing-box|singbox|v2ray|shadowrocket|streisand|nekoray|nekobox|karing|loon|surge|quantumult|stash|shadowsocks|flclash|mahsa|fair|wingx|(?:^|[\s(])sf[iamt]\//i.test(
        userAgent
      );
    const isAuthorizedSubClientRequest = hasExplicitSubFormat || hasProxyClientUserAgent;

    if (!isAuthorizedSubClientRequest || (!isIosV2BoxRequest && !hasValidEightDigitCode)) {
      return errorResponse(
        403,
        'دریافت لینک اشتراک عمومی (V2Ray/Subscription) غیرفعال شده است. لطفاً کد اتصال ۸ رقمی خود را از ربات تلگرام دریافت کرده و فقط در اپلیکیشن رسمی SentraVPN وارد کنید.',
        'PUBLIC_SUB_DISABLED'
      );
    }

    if (method !== 'GET' && method !== 'HEAD') {
      return errorResponse(405, 'فقط متد GET پشتیبانی می‌شود.', 'METHOD_NOT_ALLOWED');
    }

    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    if (!hasValidEightDigitCode) {
      return errorResponse(400, 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.', 'INVALID_CONNECT_CODE');
    }

    // Soft anti-leak burst guard for known Free-tier tokens BEFORE hitting D1/Turso or compiling.
    // Paid tokens are never added to `knownFreeTokenExpiry` and never throttled by this guard.
    const preLookupCodeHash = hashSubscriptionSeedShort(rawCode);
    let freeBurstChecked = false;
    if (isKnownFreeTokenHash(preLookupCodeHash)) {
      const burst = checkFreeTokenBurstLimit(preLookupCodeHash);
      freeBurstChecked = true;
      if (!burst.allowed) {
        return buildFreeTokenBurstLimitResponse(burst.retryAfterSec);
      }
    }

    const found = await getSubscriptionWithUserByConnectCode(env.DB, rawCode);
    if (!found) {
      return errorResponse(403, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
    }

    const access = await validateSubscriptionDeliveryAccess(env, found);
    if (!access.ok) return access.response;
    const { planTier, isFreeTier, quotaSnap } = access;

    if (isFreeTier && !freeBurstChecked) {
      markKnownFreeTokenHash(preLookupCodeHash);
      const burst = checkFreeTokenBurstLimit(preLookupCodeHash);
      if (!burst.allowed) {
        return buildFreeTokenBurstLimitResponse(burst.retryAfterSec);
      }
    }

    const tierLabel = planTier === 'flow_plus' ? 'Flow+' : planTier === 'pro' ? 'Pro' : 'Lite';
    const wantRaw = subFormat === 'raw' || url.searchParams.get('raw') === '1';
    const negotiatedFormat = negotiateSubscriptionFormat({
      format: subFormat,
      client: subClient,
      platform: subPlatform,
      raw: wantRaw,
      userAgent,
    });
    const isIosClient = detectIosSubscriptionClient({
      userAgent,
      platform: subPlatform,
      client: subClient,
    });
    const clientVariant = isIosClient ? 'ios' : 'std';
    const userBalanceSeed = String(found.sub.token || rawCode);
    const userEtagHash = hashSubscriptionSeedShort(userBalanceSeed);
    const hourBucket = Math.floor(Date.now() / 3_600_000);
    let freeActiveLoad = 0;
    let elasticFreeNodeCap = 0;
    if (isFreeTier) {
      const loadSnap = await recordAndGetFreeActiveLoad(env, userEtagHash);
      freeActiveLoad = loadSnap.activeLoad;
      elasticFreeNodeCap = computeElasticFreeNodeCap(freeActiveLoad, { isIos: isIosClient });
    }
    const cacheKeySuffix = isFreeTier
      ? `${rawCode}:${negotiatedFormat}:${subMode || 'default'}:${clientVariant}:free:h${hourBucket}:c${elasticFreeNodeCap}`
      : `${rawCode}:${negotiatedFormat}:${subMode || 'default'}:${clientVariant}`;
    const subEpoch = await getSubCacheEpochRedis(env).catch(() => 'v1');
    const freeDiagHeaders: Record<string, string> = isFreeTier
      ? {
          'X-Sentra-Free-Load': String(freeActiveLoad),
          'X-Sentra-Node-Cap': String(elasticFreeNodeCap),
        }
      : {};

    if (!isFreeTier) {
      const cachedSub = await getCachedSubPayloadRedis(env, cacheKeySuffix);
      if (cachedSub) {
        return new Response(method === 'HEAD' ? null : cachedSub.body, {
          status: 200,
          headers: {
            ...cachedSub.headers,
            'Cache-Control': 'no-store, no-cache, must-revalidate',
            Pragma: 'no-cache',
            'X-Sentra-Sub-Version': subEpoch,
            'X-Sentra-Cache': 'HIT',
            'X-Sentra-Sub-Cache': 'HIT',
          },
        });
      }
    }

    const pool = isFreeTier
      ? await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env, {
          skipKvWrite: true,
          isolateTtlMs: FREE_POOL_ISOLATE_TTL_MS,
          edgeCacheTtlSec: FREE_POOL_EDGE_TTL_SECONDS,
          edgeOrigin: request,
          ctx,
        })
      : await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const effectiveSubEpoch = pool.subEpoch || subEpoch;

    let freeWeakEtag = '';
    let freeEdgeCachePath = '';
    if (isFreeTier) {
      freeWeakEtag = buildFreeSubWeakEtag({
        poolRevision: `${effectiveSubEpoch}_${pool.version}`,
        hourBucket,
        nodeCap: elasticFreeNodeCap,
        format: negotiatedFormat,
        clientVariant,
        tokenHash8: userEtagHash,
      });
      if (matchesWeakEtag(request.headers.get('If-None-Match'), freeWeakEtag)) {
        return buildFreeSubNotModifiedResponse(freeWeakEtag, {
          ...freeDiagHeaders,
          'X-Sentra-Sub-Format': negotiatedFormat,
          'X-Sentra-Sub-Version': effectiveSubEpoch,
        });
      }
      freeEdgeCachePath = buildFreeSubEdgeCachePath({
        subEpoch: effectiveSubEpoch,
        tokenHash8: userEtagHash,
        format: negotiatedFormat,
        mode: subMode || 'default',
        clientVariant,
        hourBucket,
        nodeCap: elasticFreeNodeCap,
      });
      const edgeHit = await matchFreeSubEdgeCache({
        request,
        cachePath: freeEdgeCachePath,
        method,
        expectedEtag: freeWeakEtag,
        extraHeaders: {
          ...freeDiagHeaders,
          'X-Sentra-Sub-Version': effectiveSubEpoch,
        },
        ctx,
      });
      if (edgeHit) {
        return edgeHit;
      }
    }

    const sortedDonated = isFreeTier
      ? selectElasticFreeNodes(
          pool.donated,
          userBalanceSeed,
          hourBucket,
          elasticFreeNodeCap,
          freeActiveLoad
        )
      : balanceNodesDeterministicallyForUser(pool.donated, userBalanceSeed);

    const panelExtra = await collectActivePanelExtraNodes(env, 4);

    if (negotiatedFormat === 'singbox') {
      const exportTier: IosExportTier =
        subMode === 'gaming' || planTier === 'flow_plus'
          ? 'flow_plus'
          : planTier === 'pro'
          ? 'pro'
          : 'lite';
      const compiled = compileIosTierExportConfig(pool.core, sortedDonated, {
        tier: exportTier,
        preserveOrder: true,
      });
      const withPanels = mergePanelOutboundsIntoSingboxConfig(
        compiled.config,
        panelExtra.outbounds,
        compiled.nodeCount
      );
      // Strictly exclude Firefox HTTP ProxyPass outbounds from Gaming mode.
      // For Free tier, omit SENTRA_KV so cold settings lookups never invoke KV.put.
      const firefoxOutbounds =
        subMode === 'gaming'
          ? []
          : await getActiveFirefoxEdgeOutbounds(
              isFreeTier ? { ...env, SENTRA_KV: undefined } : env
            );
      const { config: mergedConfig } = injectFirefoxOutboundsIntoSingboxConfig(
        withPanels.config,
        firefoxOutbounds
      );
      let finalSingboxConfig = mergedConfig;
      let totalSingboxNodes = withPanels.totalNodeCount + firefoxOutbounds.length;
      if (isIosClient) {
        const optimized = optimizeSingboxConfigForIos(mergedConfig, {
          maxNodes: isFreeTier
            ? Math.min(elasticFreeNodeCap, IOS_SUBSCRIPTION_NODE_CAP)
            : IOS_SUBSCRIPTION_NODE_CAP,
          isGaming: subMode === 'gaming',
        });
        finalSingboxConfig = optimized.config;
        totalSingboxNodes = optimized.concreteNodeCount;
      }
      const bodyJson = JSON.stringify(finalSingboxConfig, null, 2);
      const baseHeaders = buildIosSubscriptionHeaders(
        buildSubTierHeaderParams({
          isFreeTier,
          tierLabel,
          usedBytes: quotaSnap.usedBytes,
          quotaBytes: quotaSnap.quotaBytes,
          expiresAt: found.sub.expires_at,
        })
      );
      const etagValue = isFreeTier
        ? freeWeakEtag
        : buildRevisionEtag([
            'sub',
            effectiveSubEpoch,
            userEtagHash,
            'singbox',
            clientVariant,
            totalSingboxNodes,
            pool.version,
          ]);
      const headers: Record<string, string> = {
        ...baseHeaders,
        ...freeDiagHeaders,
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache',
        'Content-Type': 'application/json; charset=utf-8',
        'X-Sentra-Sub-Format': 'singbox',
        'X-Sentra-Client-Profile': isIosClient ? 'ios-lean' : 'standard',
        'X-Sentra-Nodes-Count': String(totalSingboxNodes),
        'X-Firefox-Edge-Count': String(isIosClient ? 0 : firefoxOutbounds.length),
        'X-Sentra-Sub-Version': effectiveSubEpoch,
        'X-Sentra-Cache': totalSingboxNodes > 0 ? 'MISS' : 'BYPASS-EMPTY',
        'X-Sentra-Sub-Cache': totalSingboxNodes > 0 ? 'MISS' : 'BYPASS-EMPTY',
        ETag: etagValue,
      };

      if (totalSingboxNodes > 0) {
        if (isFreeTier) {
          await storeFreeSubEdgeCache({
            cachePath: freeEdgeCachePath,
            body: bodyJson,
            headers,
            origin: request,
            ctx,
            ttlSeconds: FREE_SUB_EDGE_TTL_SECONDS,
          });
        } else {
          await setCachedSubPayloadRedis(env, cacheKeySuffix, {
            body: bodyJson,
            contentType: headers['Content-Type'],
            headers,
          });
        }
      } else {
        headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
        headers['X-Sentra-Cache'] = 'BYPASS-EMPTY';
        console.warn(
          '[Sentra Node Funnel Drop]',
          JSON.stringify({
            route: '/sub/:code',
            format: 'singbox',
            pool_donated: pool.donated.length,
            pool_core: pool.core.length,
            panel_nodes: panelExtra.outbounds.length,
            final_served_to_hiddify: 0,
          })
        );
      }

      return new Response(method === 'HEAD' ? null : bodyJson, {
        status: 200,
        headers,
      });
    }

    // Validate & filter out malformed/dead nodes before emitting Base64/raw URIs or Clash YAML
    const tagAllocator = createUniqueTagAllocator();
    const validatedNodes: ValidatedSubscriptionNode[] = [];
    const subFormatterSkips: Record<string, number> = {};
    const seenValidatedEndpoints = new Set<string>();
    const maxDonatedScan = isIosClient ? Math.min(sortedDonated.length, 60) : 200;
    for (const row of sortedDonated.slice(0, maxDonatedScan)) {
      if (isIosClient && validatedNodes.length >= IOS_SUBSCRIPTION_NODE_CAP) break;
      const label = tagAllocator.reserveForNode({
        displayName: row.display_name,
        countryCode: row.country_code,
        countryName: row.country_name,
      })!;
      const detailed = buildValidatedSubscriptionNodeDetailed(row, label);
      if (detailed.node) {
        validatedNodes.push(detailed.node);
        seenValidatedEndpoints.add(
          `${detailed.node.protocol.toLowerCase()}|${detailed.node.server.toLowerCase()}|${detailed.node.port}`
        );
      } else {
        const reason = detailed.reason || 'invalid_uri';
        subFormatterSkips[reason] = (subFormatterSkips[reason] || 0) + 1;
      }
    }
    for (const ob of pool.core) {
      if (ob.server_address === '127.0.0.1' && validatedNodes.length > 0) continue;
      const label = tagAllocator.reserveForNode({
        countryCode: ob.country_code,
        countryName: null,
      })!;
      const validCore = buildValidatedCoreNode(ob, label);
      if (validCore) {
        const epKey = `${validCore.protocol.toLowerCase()}|${validCore.server.toLowerCase()}|${validCore.port}`;
        if (!seenValidatedEndpoints.has(epKey)) {
          seenValidatedEndpoints.add(epKey);
          validatedNodes.push(validCore);
        }
      }
    }
    for (const panelNode of buildValidatedPanelNodesList(panelExtra)) {
      const epKey = `${panelNode.protocol.toLowerCase()}|${panelNode.server.toLowerCase()}|${panelNode.port}`;
      if (!seenValidatedEndpoints.has(epKey)) {
        seenValidatedEndpoints.add(epKey);
        validatedNodes.push(panelNode);
      }
    }

    const effectiveNodeCap = isFreeTier
      ? elasticFreeNodeCap
      : isIosClient
      ? IOS_SUBSCRIPTION_NODE_CAP
      : 0;
    const effectiveValidatedNodes =
      effectiveNodeCap > 0 ? validatedNodes.slice(0, effectiveNodeCap) : validatedNodes;

    if (negotiatedFormat === 'clash') {
      const yamlBody = compileClashYamlSubscription(effectiveValidatedNodes);
      const etagValue = isFreeTier
        ? freeWeakEtag
        : buildRevisionEtag([
            'sub',
            effectiveSubEpoch,
            userEtagHash,
            'clash',
            clientVariant,
            effectiveValidatedNodes.length,
            pool.version,
          ]);
      const headers: Record<string, string> = {
        ...buildIosSubscriptionHeaders(
          buildSubTierHeaderParams({
            isFreeTier,
            tierLabel,
            usedBytes: quotaSnap.usedBytes,
            quotaBytes: quotaSnap.quotaBytes,
            expiresAt: found.sub.expires_at,
          })
        ),
        ...freeDiagHeaders,
        'Content-Type': 'application/yaml; charset=utf-8',
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache',
        'X-Sentra-Sub-Format': 'clash',
        'X-Sentra-Client-Profile': isIosClient ? 'ios-lean' : 'standard',
        'X-Sentra-Nodes-Count': String(effectiveValidatedNodes.length),
        'X-Sentra-Sub-Version': effectiveSubEpoch,
        'X-Sentra-Cache': effectiveValidatedNodes.length > 0 ? 'MISS' : 'BYPASS-EMPTY',
        'X-Sentra-Sub-Cache': effectiveValidatedNodes.length > 0 ? 'MISS' : 'BYPASS-EMPTY',
        ETag: etagValue,
      };

      if (effectiveValidatedNodes.length > 0) {
        if (isFreeTier) {
          await storeFreeSubEdgeCache({
            cachePath: freeEdgeCachePath,
            body: yamlBody,
            headers,
            origin: request,
            ctx,
            ttlSeconds: FREE_SUB_EDGE_TTL_SECONDS,
          });
        } else {
          await setCachedSubPayloadRedis(env, cacheKeySuffix, {
            body: yamlBody,
            contentType: headers['Content-Type'],
            headers,
          });
        }
      } else {
        headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
        headers['X-Sentra-Cache'] = 'BYPASS-EMPTY';
        console.warn(
          '[Sentra Node Funnel Drop]',
          JSON.stringify({
            route: '/sub/:code',
            format: 'clash',
            pool_donated: pool.donated.length,
            pool_core: pool.core.length,
            panel_nodes: panelExtra.outbounds.length,
            formatter_skip_reasons: subFormatterSkips,
            final_served_to_hiddify: 0,
          })
        );
      }

      return new Response(method === 'HEAD' ? null : yamlBody, {
        status: 200,
        headers,
      });
    }

    // Standard Base64 or Raw URI subscription (V2Box iOS / V2Ray / v2rayN / Shadowrocket)
    const v2boxBundle = buildIosV2BoxSubscription(
      effectiveValidatedNodes.map((n) => ({
        uri: n.uri,
        countryCode: n.countryCode,
        fallbackName: n.tag,
      }))
    );

    const rawText = v2boxBundle.rawText || effectiveValidatedNodes.map((n) => n.uri).join('\n');
    const base64Text = v2boxBundle.base64Text || (rawText ? encodeBase64Utf8(rawText) : '');
    const count = v2boxBundle.entries.length || effectiveValidatedNodes.length;
    const etagValue = isFreeTier
      ? freeWeakEtag
      : buildRevisionEtag([
          'sub',
          effectiveSubEpoch,
          userEtagHash,
          negotiatedFormat,
          clientVariant,
          count,
          pool.version,
        ]);

    const headers: Record<string, string> = {
      ...buildIosSubscriptionHeaders(
        buildSubTierHeaderParams({
          isFreeTier,
          tierLabel,
          usedBytes: quotaSnap.usedBytes,
          quotaBytes: quotaSnap.quotaBytes,
          expiresAt: found.sub.expires_at,
        })
      ),
      ...freeDiagHeaders,
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
      Pragma: 'no-cache',
      'X-Sentra-Sub-Format': negotiatedFormat,
      'X-Sentra-Client-Profile': isIosClient ? 'ios-lean' : 'standard',
      'X-Sentra-Nodes-Count': String(count),
      'X-V2Box-Nodes-Count': String(count),
      'X-Firefox-Edge-Count': '0',
      'X-Sentra-Sub-Version': effectiveSubEpoch,
      'X-Sentra-Cache': count > 0 ? 'MISS' : 'BYPASS-EMPTY',
      'X-Sentra-Sub-Cache': count > 0 ? 'MISS' : 'BYPASS-EMPTY',
      ETag: etagValue,
    };

    const bodyText = negotiatedFormat === 'raw' ? rawText : base64Text;
    if (count > 0) {
      if (isFreeTier) {
        await storeFreeSubEdgeCache({
          cachePath: freeEdgeCachePath,
          body: bodyText,
          headers,
          origin: request,
          ctx,
          ttlSeconds: FREE_SUB_EDGE_TTL_SECONDS,
        });
      } else {
        await setCachedSubPayloadRedis(env, cacheKeySuffix, {
          body: bodyText,
          contentType: headers['Content-Type'],
          headers,
        });
      }
    } else {
      headers['Cache-Control'] = 'no-store, no-cache, must-revalidate';
      headers['X-Sentra-Cache'] = 'BYPASS-EMPTY';
      console.warn(
        '[Sentra Node Funnel Drop]',
        JSON.stringify({
          route: '/sub/:code',
          format: negotiatedFormat,
          pool_donated: pool.donated.length,
          pool_core: pool.core.length,
          panel_nodes: panelExtra.outbounds.length,
          formatter_skip_reasons: subFormatterSkips,
          final_served_to_hiddify: 0,
        })
      );
    }

    return new Response(method === 'HEAD' ? null : bodyText, {
      status: 200,
      headers,
    });
  }

  // 6b. Multi-User Authenticated Profile & Active Nodes Endpoints (`/api/profile`, `/api/nodes`)
  //     Serves every active subscription/trial user the complete pool of active shared donated/outbound
  //     and verified harvested nodes alongside their personal core-panel subscription (if provisioned),
  //     enforcing `max_concurrent_devices` strictly per subscription without single-user node locks.
  if (method === 'GET' && (path === '/v1/me/usage' || path === '/api/v1/me/usage')) {
    const usageResp = await handleProvisionedUsageEndpoint(request, url, env, 'usage');
    if (usageResp) return usageResp;
  }

  if (
    method === 'GET' &&
    (path === '/v1/nodes' || path === '/api/nodes' || path === '/api/v1/nodes')
  ) {
    const provNodesResp = await handleProvisionedUsageEndpoint(request, url, env, 'nodes');
    if (provNodesResp) return provNodesResp;
  }

  if (
    method === 'GET' &&
    (path === '/api/profile' ||
      path === '/api/v1/profile' ||
      path === '/api/nodes' ||
      path === '/api/v1/nodes' ||
      path === '/v1/nodes')
  ) {
    const rawCodeParam = (
      url.searchParams.get('code') ||
      url.searchParams.get('connect_code') ||
      request.headers.get('X-Connect-Code') ||
      ''
    )
      .trim()
      .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
      .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
      .replace(/[\s\-_]+/g, '');
    const authToken = extractAuthToken(request);

    let found: { user: UserRow; sub: SubscriptionRow } | null = null;
    if (authToken) {
      found = await getSubscriptionWithUser(env.DB, authToken);
      if (!found && isValidEightDigitConnectCode(authToken)) {
        found = await getSubscriptionWithUserByConnectCode(env.DB, authToken);
      }
    }
    if (!found && rawCodeParam && isValidEightDigitConnectCode(rawCodeParam)) {
      found = await getSubscriptionWithUserByConnectCode(env.DB, rawCodeParam);
    } else if (!found && !authToken) {
      return errorResponse(401, 'توکن احراز هویت یا کد اتصال ارسال نشده است.', 'MISSING_TOKEN');
    }

    if (!found) {
      return errorResponse(401, 'توکن اشتراک یا کد اتصال معتبر نیست.', 'INVALID_TOKEN');
    }
    if (found.user.status !== 'active' || found.sub.status !== 'active') {
      return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال است.', 'ACCOUNT_SUSPENDED');
    }

    const expiresMs = Date.parse(found.sub.expires_at);
    if (Number.isFinite(expiresMs) && expiresMs <= Date.now()) {
      return errorResponse(403, 'اشتراک شما منقضی شده است.', 'SUBSCRIPTION_EXPIRED');
    }
    if (!isActivePaidSubscription(found.sub)) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    const incomingDevice = extractDeviceMetadataFromRequest(request);
    if (incomingDevice.deviceId.length >= 4) {
      const regResult = await registerOrUpdateDeviceSession(env.DB, found.sub, incomingDevice, {
        enforceLimit: true,
      });
      if (!regResult.allowed && regResult.code === 'DEVICE_REVOKED') {
        return errorResponse(401, 'این دستگاه مسدود شده است.', 'DEVICE_REVOKED');
      }
      if (!regResult.allowed) {
        return jsonResponse(
          {
            success: false,
            code: 'MAX_DEVICES_REACHED',
            error: 'ظرفیت دستگاه‌های هم‌زمان اشتراک شما تکمیل شده است.',
            active_devices_count: regResult.activeCount,
            max_concurrent_devices: regResult.maxDevices,
          },
          403
        );
      }
    }

    const caps = parseClientProtocolCapabilities(request);
    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const funnelRes = await buildUnifiedClientNodesListWithFunnel(env, pool, caps, {
      maxCap: PUBLIC_NODES_MAX_CAP,
      diversePublicSelect: false,
    });
    const sharedNodes = funnelRes.nodes;

    const personalCoreSubUrl = found.sub.core_sub_url || found.user.core_sub_url || null;
    const personalCoreUsername = found.sub.core_username || found.user.core_username || null;
    const personalPanelId = found.sub.panel_id ?? found.user.panel_id ?? null;

    if (path === '/v1/nodes' || path === '/api/nodes' || path === '/api/v1/nodes') {
      const effectiveSubEpoch = pool.subEpoch || (await getSubCacheEpochRedis(env).catch(() => 'v1'));
      const nodeHeaders: Record<string, string> = {
        'Cache-Control': 'no-store, no-cache, must-revalidate',
        Pragma: 'no-cache',
        'X-Sentra-Nodes-Count': String(sharedNodes.length),
        'X-Sentra-Sub-Version': effectiveSubEpoch,
        'X-Sentra-Cache': sharedNodes.length === 0 ? 'BYPASS-EMPTY' : 'LIVE',
        ETag: buildRevisionEtag(['v1-nodes', effectiveSubEpoch, pool.version, sharedNodes.length]),
      };
      if (sharedNodes.length === 0) {
        console.warn(
          '[Sentra Node Funnel Drop]',
          JSON.stringify({
            route: path,
            pool_donated: pool.donated.length,
            pool_core: pool.core.length,
            source_count: funnelRes.sourceCount,
            compatible_count: funnelRes.compatibleCount,
            selected_count: funnelRes.selectedCount,
            formatter_skip_reasons: funnelRes.formatterSkipReasons,
            final_served_to_app: 0,
          })
        );
      }
      return jsonResponse(
        {
          success: true,
          nodes: sharedNodes,
          outbounds: sharedNodes,
          total: sharedNodes.length,
          core_panel: personalCoreSubUrl
            ? {
                panel_id: personalPanelId,
                core_username: personalCoreUsername,
                core_sub_url: personalCoreSubUrl,
              }
            : null,
        },
        200,
        nodeHeaders
      );
    }

    const listedDevices = await listSubscriptionDevices(env.DB, found.sub.id);
    const wgGamingEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
    const gamingEntitlement = evaluateGamingDnsAccess(found.sub);

    return jsonResponse({
      success: true,
      user: {
        id: found.user.id,
        user_uuid: found.user.user_uuid,
        username: found.user.username,
        first_name: found.user.first_name,
        role: found.user.role,
        status: found.user.status,
      },
      subscription: {
        id: found.sub.id,
        tier: found.sub.tier,
        plan_tier: resolvePlanTier(found.sub),
        connect_code: found.sub.connect_code || null,
        status: found.sub.status,
        max_concurrent_devices: found.sub.max_concurrent_devices,
        active_devices_count: listedDevices.length,
        panel_id: personalPanelId,
        core_username: personalCoreUsername,
        core_sub_url: personalCoreSubUrl,
        expires_at: found.sub.expires_at,
      },
      wg_gaming_enabled: wgGamingEnabled,
      gaming_access: gamingEntitlement,
      nodes: sharedNodes,
      outbounds: sharedNodes,
    });
  }

  // 7. Official SentraVPN Client Config & Connect Endpoint:
  //    GET/POST /api/v1/client/config & POST /api/v1/client/connect
  //    Strictly requires `X-Sentra-Client` header, blocks V2Ray/Clash/browser UAs,
  //    and authenticates via 8-digit `connect_code` (or authenticated client token).
  if (
    (method === 'POST' || method === 'GET') &&
    (path === '/api/v1/client/config' || path === '/api/v1/client/connect')
  ) {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return new Response(
        JSON.stringify({
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        }),
        {
          status: 429,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Retry-After': String(rate.retryAfterSec),
          },
        }
      );
    }

    const clientCheck = validateSentraClientRequest(request);
    if (!clientCheck.ok) {
      return errorResponse(403, clientCheck.reason || 'کلاینت مجاز نیست.', 'UNSUPPORTED_CLIENT');
    }

    let body: Record<string, unknown> = {};
    if (method === 'POST') {
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        body = {};
      }
    }

    const rawConnectCode =
      (typeof body.connect_code === 'string' && body.connect_code.trim()) ||
      (typeof body.code === 'string' && body.code.trim()) ||
      (url.searchParams.get('connect_code') || url.searchParams.get('code') || '').trim() ||
      (request.headers.get('X-Connect-Code') || '').trim() ||
      '';

    // Backward-compatibility OTA guard for shipped v1.0.15 desktop/Android builds
    // that sent subscription_token (`sentra_...`) inside `body.code`.
    const isTokenInCodeField = /^(?:jwt_)?sentra_/i.test(rawConnectCode);
    const normalizedConnectCode = isTokenInCodeField
      ? ''
      : rawConnectCode
          .replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x06f0))
          .replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x0660))
          .replace(/[\s\-_]+/g, '');

    let found: { user: UserRow; sub: SubscriptionRow } | null = null;
    if (normalizedConnectCode) {
      if (!isValidEightDigitConnectCode(normalizedConnectCode)) {
        return errorResponse(400, 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.', 'INVALID_CONNECT_CODE');
      }
      found = await getSubscriptionWithUserByConnectCode(env.DB, normalizedConnectCode);
      if (!found) {
        return errorResponse(401, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
      }
    } else {
      const token = extractAuthToken(
        request,
        body.token || (isTokenInCodeField ? rawConnectCode : undefined)
      );
      if (!token) {
        return errorResponse(
          401,
          'کد اتصال ۸ رقمی (connect_code) یا توکن احراز هویت ارسال نشده است.',
          'MISSING_CREDENTIALS'
        );
      }
      found = await getSubscriptionWithUser(env.DB, token);
      if (!found) {
        return errorResponse(401, 'توکن اشتراک معتبر نیست.', 'INVALID_TOKEN');
      }
    }

    if (found.user.status !== 'active' || found.sub.status !== 'active') {
      return errorResponse(403, 'حساب یا اشتراک شما غیرفعال است.', 'ACCOUNT_SUSPENDED');
    }
    if (!isActivePaidSubscription(found.sub)) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    // Enforce instant revocation BEFORE auto-registering/updating device session
    const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request, body);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    // Persistent hardware device registration, in-place deduplication, and automatic legacy slot cleanup
    const incomingDevice = extractDeviceMetadataFromRequest(request, body);
    if (incomingDevice.deviceId.length >= 4) {
      const regResult = await registerOrUpdateDeviceSession(env.DB, found.sub, incomingDevice, {
        enforceLimit: true,
      });
      if (!regResult.allowed && regResult.code === 'DEVICE_REVOKED') {
        return errorResponse(
          401,
          'این دستگاه توسط مالک حساب مسدود و خارج شده است. لطفاً دوباره وارد شوید.',
          'DEVICE_REVOKED'
        );
      }
      if (!regResult.allowed) {
        return jsonResponse(
          {
            success: false,
            code: 'MAX_DEVICES_REACHED',
            error:
              'ظرفیت دستگاه‌های هم‌زمان اشتراک شما تکمیل شده است. لطفاً از ربات یا مینی‌اپ سنترا گزینه «🔄 بازنشانی دستگاه‌ها» را بزنید.',
            message:
              'ظرفیت دستگاه‌های هم‌زمان اشتراک شما تکمیل شده است. لطفاً از ربات یا مینی‌اپ سنترا گزینه «🔄 بازنشانی دستگاه‌ها» را بزنید.',
            active_devices_count: regResult.activeCount,
            max_concurrent_devices: regResult.maxDevices,
            active_devices: regResult.activeDevices || [],
          },
          403
        );
      }
    }

    const rawRequestedMode =
      typeof body.mode === 'string' ? body.mode : url.searchParams.get('mode') || 'static_ip';
    const paidAppMode = normalizePaidAppMode(rawRequestedMode);
    const mode = toSingboxConnectionMode(paidAppMode);
    const locationCode =
      typeof body.location_code === 'string'
        ? body.location_code
        : url.searchParams.get('location_code') || url.searchParams.get('location') || undefined;
    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const planTier = resolvePlanTier(found.sub);
    const dualQuotas = resolveDualQuotaSnapshot(found.sub);

    if (paidAppMode === 'gaming_wireguard' && dualQuotas.gaming_wireguard.depleted) {
      return errorResponse(
        402,
        'سهمیه ۲۰ گیگابایتی وایرگارد گیمینگ شما در این دوره به پایان رسیده است.',
        'GAMING_QUOTA_EXCEEDED'
      );
    }

    if (paidAppMode === 'static_ip' && dualQuotas.static_ip.depleted) {
      return errorResponse(
        402,
        'سهمیه ۵۰ گیگابایتی آی‌پی ثابت شما در این دوره به پایان رسیده است.',
        'STATIC_IP_QUOTA_EXCEEDED'
      );
    }

    if (mode === 'gaming' && !pool.hasActiveGaming && paidAppMode !== 'gaming_dns') {
      // Allow fallback to active pool for gaming WireGuard / Smart DNS if no dedicated gaming outbound tag exists
      const specialCheck = subscriptionCanAccessSpecialMode(found.sub, 'gaming');
      if (!specialCheck.allowed && !isActivePaidSubscription(found.sub)) {
        return errorResponse(
          403,
          'دسترسی به حالت گیمینگ نیازمند اشتراک جامع سنترا است.',
          'TIER_REQUIRED'
        );
      }
    }

    // Free tier web_browsing & download modes are permanently unlimited (no QUOTA_EXCEEDED block).

    const rawPlatform =
      (typeof body.platform === 'string' && body.platform.trim()) ||
      (typeof body.os === 'string' && body.os.trim()) ||
      (url.searchParams.get('platform') || url.searchParams.get('os') || '').trim() ||
      'windows';
    const clientPlatform = normalizeClientPlatform(rawPlatform);
    const appVersion =
      (typeof body.app_version === 'string' && body.app_version.trim()) ||
      (url.searchParams.get('app_version') || '').trim() ||
      (request.headers.get('X-App-Version') || '').trim() ||
      null;
    const runtimeParams = buildClientRuntimeParams(clientPlatform, mode);

    const preferFirst = Boolean(body.selected_outbound_id);
    const rawPreferredWarpEndpoint =
      (typeof body.preferred_warp_endpoint === 'string' && body.preferred_warp_endpoint.trim()) ||
      (url.searchParams.get('preferred_warp_endpoint') || '').trim() ||
      '';
    const rawGamingNodeId =
      (typeof body.gaming_node_id === 'string' && body.gaming_node_id.trim()) ||
      (url.searchParams.get('gaming_node_id') || '').trim() ||
      '';

    let validatedWarpEndpoint: { host: string; port: number; canonical: string } | null = null;
    if (mode === 'gaming' && rawPreferredWarpEndpoint) {
      const epCheck = validatePreferredWarpEndpoint(rawPreferredWarpEndpoint);
      if (!epCheck.ok) {
        return errorResponse(400, epCheck.error, 'INVALID_WARP_ENDPOINT');
      }
      validatedWarpEndpoint = {
        host: epCheck.host,
        port: epCheck.port,
        canonical: epCheck.canonical,
      };
    }

    const normalizedLocation = (locationCode || 'auto').trim().toLowerCase() || 'auto';
    const rawIspOverride =
      (typeof body.isp_id === 'string' && body.isp_id.trim()) ||
      (typeof body.isp === 'string' && body.isp.trim()) ||
      url.searchParams.get('isp_id') ||
      url.searchParams.get('isp') ||
      request.headers.get('X-Sentra-Isp') ||
      null;
    const ispDetection = detectRequestIsp(request, rawIspOverride);

    const usePrecompiledPlanCache =
      clientPlatform === 'windows' &&
      (mode === 'web_browsing' || mode === 'static_ip') &&
      normalizedLocation === 'auto' &&
      !preferFirst;

    const caps = parseClientProtocolCapabilities(request);
    const effectiveSubEpoch = pool.subEpoch || (await getSubCacheEpochRedis(env).catch(() => 'v1'));
    const etag = computeWeakEtag([
      'cfg-v2',
      effectiveSubEpoch,
      pool.version,
      Number(found.sub.account_rev ?? 1),
      clientPlatform,
      mode,
      normalizedLocation.toUpperCase(),
      preferFirst ? 1 : 0,
      validatedWarpEndpoint?.canonical || '',
      rawGamingNodeId || '',
      planTier,
      found.sub.tier,
      found.sub.status,
      found.sub.expires_at,
      ispDetection.profile?.id || 'none',
      ...(caps.isRestricted && caps.canonicalKey ? [caps.canonicalKey] : []),
    ]);

    if (matchesIfNoneMatch(request.headers.get('If-None-Match'), etag)) {
      return new Response(null, {
        status: 304,
        headers: {
          ETag: etag,
          'Cache-Control': 'private, max-age=1800',
          'X-Sentra-Cache': 'HIT-304',
          'X-Sentra-Sub-Version': effectiveSubEpoch,
        },
      });
    }

    let precompiledConfigJson: string;
    let cacheSource: string = 'isolate';
    try {
      if (usePrecompiledPlanCache) {
        const ready = await getCachedPrecompiledPlanConfig(env.DB, planTier, {
          kv: env.SENTRA_KV,
          upstashEnv: env,
          onError: (source, details) => {
            void dispatchErrorAlert(env, ctx, source, details);
          },
        });
        precompiledConfigJson = ready.configJson;
        cacheSource = ready.source;
      } else {
        const compiled = await getCachedCompiledSingbox(env.DB, {
          mode,
          platform: clientPlatform,
          planTier,
          runtimeParams,
          locationCode,
          preferFirstAsDefault: preferFirst,
          includeClashApi: true,
          kv: env.SENTRA_KV,
          upstashEnv: env,
          onError: (source, details) => {
            void dispatchErrorAlert(env, ctx, source, details);
          },
        });
        precompiledConfigJson = compiled.json;
      }
    } catch (err) {
      await dispatchErrorAlert(env, ctx, 'singboxCompiler.ts (/api/v1/client/config)', err);
      throw err;
    }

    let finalConfigJson = precompiledConfigJson;
    const needsGamingUdpOverride =
      mode === 'gaming' && (Boolean(validatedWarpEndpoint) || Boolean(rawGamingNodeId));

    if (ispDetection.profile || caps.isRestricted || needsGamingUdpOverride) {
      try {
        let parsedConfig = JSON.parse(precompiledConfigJson) as Record<string, unknown>;
        if (ispDetection.profile) {
          parsedConfig = applyIspTuningToSingboxConfig(parsedConfig, ispDetection.profile);
        }
        if (caps.isRestricted) {
          parsedConfig =
            filterSingboxConfigByProtocols(parsedConfig, caps.allowedProtocols) || parsedConfig;
        }
        if (needsGamingUdpOverride) {
          const udpPool = await getVerifiedGamingUdpPoolCached(env);
          const warpAccount = validatedWarpEndpoint
            ? await resolveActiveWarpAccount(env, udpPool.wgRows)
            : null;
          const selectedUdpNode = rawGamingNodeId
            ? udpPool.nodes.find((n) => n.id === rawGamingNodeId) || null
            : null;
          const gamingOutbound = buildLowJitterGamingOutbound({
            preferredWarpEndpoint: validatedWarpEndpoint,
            warpAccount,
            selectedUdpNode,
          });
          if (gamingOutbound) {
            parsedConfig = applyLowJitterGamingOutboundToConfig(parsedConfig, gamingOutbound);
          }
        }
        finalConfigJson = JSON.stringify(parsedConfig);
      } catch {
        finalConfigJson = precompiledConfigJson;
      }
    }

    const configHash = await computeConfigShortHash(finalConfigJson);
    const ispSummary = serializeIspProfileSummary(ispDetection);

    // Zero-parse / zero-re-stringify response assembly (<1ms CPU for non-ISP paths)
    const responseBody =
      `{"success":true,` +
      `"schema_version":2,` +
      `"config_hash":${JSON.stringify(configHash)},` +
      `"platform":${JSON.stringify(clientPlatform)},` +
      `"app_version":${JSON.stringify(appVersion)},` +
      `"mode":${JSON.stringify(mode)},` +
      `"plan_tier":${JSON.stringify(planTier)},` +
      `"connect_code":${JSON.stringify(found.sub.connect_code || null)},` +
      `"location_code":${JSON.stringify(locationCode || 'auto')},` +
      `"singbox_schema":"1.14+",` +
      `"isp_profile":${JSON.stringify(ispSummary)},` +
      `"runtime_params":${JSON.stringify(runtimeParams)},` +
      `"config":${finalConfigJson},` +
      `"singbox_config":${finalConfigJson}}`;

    return new Response(responseBody, {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        ETag: etag,
        'Cache-Control': 'private, max-age=1800',
        'X-Sentra-Cache': cacheSource,
        'X-Sentra-Sub-Version': effectiveSubEpoch,
        'X-Sentra-Config-Hash': configHash,
      },
    });
  }

  // 7b. iOS Smart sing-box Remote Profile: GET /api/v1/ios/profile?code=USER_CODE
  if (method === 'GET' && path === '/api/v1/ios/profile') {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    const rawCode = (
      url.searchParams.get('code') ||
      url.searchParams.get('connect_code') ||
      ''
    ).trim();
    if (!isValidEightDigitConnectCode(rawCode)) {
      return errorResponse(400, 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.', 'INVALID_CONNECT_CODE');
    }

    const found = await getSubscriptionWithUserByConnectCode(env.DB, rawCode);
    if (!found) {
      return errorResponse(403, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
    }

    const access = await validateSubscriptionDeliveryAccess(env, found);
    if (!access.ok) return access.response;
    const { planTier, isFreeTier, quotaSnap } = access;

    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const { config } = compileIosSingboxProfile(pool.core, pool.donated, {
      planTier,
      maxPerCountry: 5,
      onError: (source, details) => {
        void dispatchErrorAlert(env, ctx, source, details);
      },
    });

    const tierLabel = planTier === 'flow_plus' ? 'Flow+' : planTier === 'pro' ? 'Pro' : 'Lite';
    const headers = buildIosSubscriptionHeaders({
      titleLabel: `SentraVPN - ${tierLabel}`,
      usedBytes: quotaSnap.usedBytes,
      quotaBytes: quotaSnap.quotaBytes,
      expiresAt: found.sub.expires_at,
      unlimited: isFreeTier,
    });

    return new Response(JSON.stringify(config), {
      status: 200,
      headers,
    });
  }

  // 7b-2. iOS Per-Tier Full Repository Export: GET /api/v1/ios/export?code=USER_CODE&tier=lite|pro|flow_plus[&download=1]
  if (method === 'GET' && path === '/api/v1/ios/export') {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    const rawCode = (
      url.searchParams.get('code') ||
      url.searchParams.get('connect_code') ||
      ''
    ).trim();
    if (!isValidEightDigitConnectCode(rawCode)) {
      return errorResponse(400, 'کد اتصال باید دقیقاً ۸ رقم عددی باشد.', 'INVALID_CONNECT_CODE');
    }

    const exportTier = normalizeIosExportTier(url.searchParams.get('tier'));
    if (!exportTier) {
      return errorResponse(
        400,
        'بخش درخواستی معتبر نیست. مقادیر مجاز: lite، pro، flow_plus',
        'INVALID_EXPORT_TIER'
      );
    }

    const found = await getSubscriptionWithUserByConnectCode(env.DB, rawCode);
    if (!found) {
      return errorResponse(403, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
    }

    const access = await validateSubscriptionDeliveryAccess(env, found);
    if (!access.ok) return access.response;
    const { planTier: userPlanTier, isFreeTier: isFreeUser, quotaSnap } = access;

    if (!canPlanAccessIosExportTier(userPlanTier, exportTier)) {
      const targetMeta = getIosExportTierMeta(exportTier);
      return errorResponse(
        403,
        `دسترسی به ${targetMeta.displayFa} تنها برای کاربران دارای اشتراک بالاتر فعال است. لطفاً ابتدا اشتراک خود را ارتقا دهید.`,
        'TIER_UPGRADE_REQUIRED'
      );
    }

    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const balancedExportDonated = balanceNodesDeterministicallyForUser(
      pool.donated,
      String(found.sub.token || rawCode)
    );
    const { config: rawExportConfig, meta } = compileIosTierExportConfig(
      pool.core,
      balancedExportDonated,
      {
        tier: exportTier,
        preserveOrder: true,
        onError: (source, details) => {
          void dispatchErrorAlert(env, ctx, source, details);
        },
      }
    );
    const { config } = optimizeSingboxConfigForIos(rawExportConfig, {
      maxNodes: IOS_SUBSCRIPTION_NODE_CAP,
      isGaming: exportTier === 'flow_plus',
    });

    const isDownload = url.searchParams.get('download') === '1';
    const tierTitleSuffix =
      exportTier === 'flow_plus' ? 'Flow+' : exportTier === 'pro' ? 'Pro' : 'Lite';
    const headers = buildIosSubscriptionHeaders({
      titleLabel: `SentraVPN - ${tierTitleSuffix}`,
      usedBytes: quotaSnap.usedBytes,
      quotaBytes: quotaSnap.quotaBytes,
      expiresAt: found.sub.expires_at,
      downloadFilename: isDownload ? meta.filename : null,
      unlimited: isFreeUser,
    });

    return new Response(JSON.stringify(config), {
      status: 200,
      headers,
    });
  }

  // 7c. iOS One-Click Deep-Link Redirect & Installer Page: GET /ios/connect?code=USER_CODE[&tier=lite|pro|flow_plus]
  if (method === 'GET' && path === '/ios/connect') {
    const rawCode = (
      url.searchParams.get('code') ||
      url.searchParams.get('connect_code') ||
      ''
    ).trim();
    if (!isValidEightDigitConnectCode(rawCode)) {
      return renderIosConnectPageHtml({
        errorMessage:
          'کد اتصال ۸ رقمی معتبر در آدرس وجود ندارد. لطفاً از منوی ربات تلگرام گزینه «🍎 اتصال آیفون (iOS)» را انتخاب کنید.',
      });
    }
    const activeTier = normalizeIosExportTier(url.searchParams.get('tier'));
    const rawApp = (url.searchParams.get('app') || '').trim().toLowerCase();
    const activeApp: 'hiddify' | 'singbox' | null =
      rawApp === 'hiddify' ? 'hiddify' : rawApp === 'singbox' || rawApp === 'sing-box' ? 'singbox' : null;
    let userPlanTier: 'free' | 'pro' | 'flow_plus' | null = null;
    try {
      const found = await getSubscriptionWithUserByConnectCode(env.DB, rawCode);
      if (found) {
        userPlanTier = resolvePlanTier(found.sub);
      }
    } catch {
      userPlanTier = null;
    }

    const publicOrigin = resolvePublicWorkerOrigin(env);
    const profileUrl = activeTier
      ? `${publicOrigin}/api/v1/ios/export?code=${rawCode}&tier=${activeTier}`
      : `${publicOrigin}/api/v1/ios/profile?code=${rawCode}`;
    const deepLink =
      activeTier && activeApp !== 'singbox'
        ? `hiddify://import/${profileUrl}#SentraVPN`
        : `sing-box://import-remote-profile?url=${profileUrl}#SentraVPN`;
    return renderIosConnectPageHtml({
      code: rawCode,
      origin: publicOrigin,
      profileUrl,
      deepLink,
      activeTier,
      activeApp,
      userPlanTier,
    });
  }

  // 7d. Lightweight GitHub Release Direct Download Proxy: GET /api/v1/download/:platform (android | windows)
  if (method === 'GET' && path.startsWith('/api/v1/download/')) {
    const rawPlatform = path.slice('/api/v1/download/'.length).trim().toLowerCase();
    if (rawPlatform !== 'android' && rawPlatform !== 'windows') {
      return errorResponse(
        400,
        'پلتفرم درخواستی نامعتبر است. فقط android یا windows پشتیبانی می‌شود.',
        'INVALID_PLATFORM'
      );
    }

    const release = await getLatestGithubRelease(env, ctx);
    const assetUrl = rawPlatform === 'android' ? release.androidUrl : release.windowsUrl;
    const rawFilename =
      rawPlatform === 'android' ? release.androidFilename : release.windowsFilename;
    const fallbackFilename =
      rawPlatform === 'android'
        ? 'SentraVPN-Android.apk'
        : 'SentraVPN-Windows-Setup-x64.exe';
    const safeFilename = sanitizeDownloadFilename(rawFilename, fallbackFilename);

    // If GitHub API temporarily failed or asset is missing, redirect cleanly to the Releases page
    if (
      release.isFallback ||
      assetUrl === GITHUB_LATEST_RELEASE_PAGE_URL ||
      !isAllowedGithubDownloadUrl(assetUrl)
    ) {
      return new Response(null, {
        status: 302,
        headers: {
          Location: GITHUB_LATEST_RELEASE_PAGE_URL,
          'Cache-Control': 'no-store',
        },
      });
    }

    try {
      const upstream = await fetch(assetUrl, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          'User-Agent': 'SentraVPN-Worker',
        },
      });

      if (!upstream.ok || !upstream.body) {
        return errorResponse(
          502,
          'دریافت فایل نصب از گیتهاب با خطای موقت مواجه شد. لطفاً دقایقی دیگر تلاش کنید.',
          'UPSTREAM_DOWNLOAD_FAILED'
        );
      }

      const headers = new Headers();
      const defaultContentType =
        rawPlatform === 'android'
          ? 'application/vnd.android.package-archive'
          : 'application/octet-stream';
      const upstreamContentType = (upstream.headers.get('Content-Type') || '').trim();
      headers.set(
        'Content-Type',
        upstreamContentType && !upstreamContentType.toLowerCase().includes('text/html')
          ? upstreamContentType
          : defaultContentType
      );
      headers.set('Content-Disposition', `attachment; filename="${safeFilename}"`);
      headers.set('Cache-Control', 'public, max-age=600');
      headers.set('X-Content-Type-Options', 'nosniff');
      headers.set('X-Sentra-Release-Version', release.version);

      const contentLength = upstream.headers.get('Content-Length');
      if (contentLength && /^\d+$/.test(contentLength.trim())) {
        headers.set('Content-Length', contentLength.trim());
      }

      return new Response(upstream.body, {
        status: 200,
        headers,
      });
    } catch {
      return errorResponse(
        502,
        'اتصال به سرور دانلود گیتهاب با خطای موقت مواجه شد. لطفاً مجدداً تلاش کنید.',
        'UPSTREAM_DOWNLOAD_ERROR'
      );
    }
  }

  // 8. Client Modes Catalog: GET /api/v1/client/modes (Unified Paid Plan: static_ip, gaming_dns, gaming_wireguard)
  if (method === 'GET' && path === '/api/v1/client/modes') {
    const token = extractAuthToken(request);
    const found = token ? await getSubscriptionWithUser(env.DB, token) : null;
    const isPaid = found ? isActivePaidSubscription(found.sub) : false;
    const planTier = found ? resolvePlanTier(found.sub) : 'free';
    const dualQuotas = found ? resolveDualQuotaSnapshot(found.sub) : resolveDualQuotaSnapshot({});
    const staticQuotaMb = Math.round(dualQuotas.quota_static_bytes / MIB_BYTES);
    const staticUsedMb = Math.round(dualQuotas.used_static_bytes / MIB_BYTES);
    const gamingQuotaMb = Math.round(dualQuotas.quota_gaming_bytes / MIB_BYTES);
    const gamingUsedMb = Math.round(dualQuotas.used_gaming_bytes / MIB_BYTES);

    return jsonResponse({
      success: true,
      plan_tier: isPaid ? UNIFIED_PLAN_TIER : planTier,
      plan_display_name: isPaid ? UNIFIED_PLAN_DISPLAY_FA : 'نسخه رایگان سنترا',
      gaming_enabled: true,
      supported_modes: [...SUPPORTED_PAID_APP_MODES],
      quotas: dualQuotas,
      modes: [
        {
          id: 'static_ip',
          title: 'آی‌پی ثابت',
          status: isPaid ? 'available' : 'locked',
          is_locked: !isPaid,
          is_coming_soon: false,
          quota_bytes: dualQuotas.quota_static_bytes,
          used_bytes: dualQuotas.used_static_bytes,
          daily_quota_mb: staticQuotaMb,
          daily_used_mb: staticUsedMb,
        },
        {
          id: 'gaming_dns',
          title: 'DNS هوشمند گیمینگ',
          status: 'available',
          is_locked: false,
          is_coming_soon: false,
          quota_bytes: 0,
          used_bytes: 0,
          daily_quota_mb: 0,
          daily_used_mb: 0,
        },
        {
          id: 'gaming_wireguard',
          title: 'وایرگارد گیمینگ',
          status: isPaid ? 'available' : 'locked',
          is_locked: !isPaid,
          is_coming_soon: false,
          quota_bytes: dualQuotas.quota_gaming_bytes,
          used_bytes: dualQuotas.used_gaming_bytes,
          daily_quota_mb: gamingQuotaMb,
          daily_used_mb: gamingUsedMb,
        },
      ],
    });
  }

  // 9. Client Locations: GET /api/v1/client/locations (Cloudflare Edge Cache 180s -> Unified Snapshot)
  if (method === 'GET' && path === '/api/v1/client/locations') {
    const caps = parseClientProtocolCapabilities(request);
    const subVersion = await resolveEdgeSubVersion(env);
    return await withEdgeCache({
      cachePath: buildVersionedCachePath(EDGE_CACHE_PATHS.CLIENT_LOCATIONS, subVersion, caps.canonicalKey),
      ttlSeconds: EDGE_TTL_NODES_SECONDS,
      origin: request,
      request,
      ctx,
      producer: async () => {
        const { snapshot } = await getOrBuildNodesSnapshot(env, request, ctx);
        const items = snapshot.locations.length > 0
          ? snapshot.locations
          : await getCachedLocations(env.DB, env.SENTRA_KV);
        const totalNodes = items.reduce((sum, r) => sum + r.active_nodes, 0);
        const minPing = items.length > 0 ? items[0].best_ping : 0;

        return jsonResponse(
          [
            {
              code: 'auto',
              name: '⚡️ انتخاب خودکار (سریع‌ترین لوکیشن)',
              flag: '⚡️',
              ping_ms: minPing,
              active_nodes: totalNodes,
              is_auto: true,
            },
            ...items.map((r) => ({
              code: r.country_code,
              name: r.country_name,
              flag: r.country_name.split(' ').pop() || '🌍',
              ping_ms: r.best_ping,
              active_nodes: r.active_nodes,
              is_auto: false,
            })),
          ],
          200,
          {
            'X-Sentra-Sub-Version': snapshot.sub_v || subVersion || 'v1',
            ETag: buildRevisionEtag(['locations', snapshot.sub_v || subVersion || 'v1', snapshot.nodes_rev]),
          }
        );
      },
    });
  }

  // 10. Auth: Register / Credential Setup (POST /api/v1/auth/register)
  // Public unpaid registration is disabled; only an existing active paid subscriber
  // presenting a valid subscription token may set or update their app credentials here.
  if (method === 'POST' && path === '/api/v1/auth/register') {
    const clientIp = extractClientIp(request);
    const rate = checkAuthFailureRateLimit(clientIp);
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
          message: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
          code: 'RATE_LIMITED',
          retry_after_seconds: rate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      recordAuthFailure(clientIp);
      return errorResponse(400, 'بدنه درخواست معتبر نیست.', 'INVALID_BODY');
    }

    const authToken = extractAuthToken(request, body.token);
    if (!authToken) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }
    const paidFound = await getSubscriptionWithUser(env.DB, authToken);
    if (
      !paidFound ||
      paidFound.user.status !== 'active' ||
      !isActivePaidSubscription(paidFound.sub)
    ) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    const usernameCheck = validateUnifiedUsername(body.username);
    if (!usernameCheck.ok) {
      recordAuthFailure(clientIp);
      return errorResponse(400, usernameCheck.error, 'INVALID_USERNAME');
    }

    const passwordCheck = validateUnifiedPassword(body.password);
    if (!passwordCheck.ok) {
      recordAuthFailure(clientIp);
      return errorResponse(400, passwordCheck.error, 'INVALID_PASSWORD');
    }

    const rawConfirm =
      body.confirmPassword !== undefined ? body.confirmPassword : body.confirm_password;
    if (typeof rawConfirm !== 'string' || rawConfirm !== passwordCheck.password) {
      recordAuthFailure(clientIp);
      return errorResponse(400, 'رمز عبور و تکرار رمز عبور مطابقت ندارند.', 'PASSWORD_MISMATCH');
    }

    const emailCheck = validateOptionalEmail(body.email);
    if (!emailCheck.ok) {
      recordAuthFailure(clientIp);
      return errorResponse(400, emailCheck.error, 'INVALID_EMAIL');
    }

    const username = usernameCheck.username;
    const email = emailCheck.email ?? paidFound.user.email ?? null;

    const exists = await env.DB.prepare(
      'SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1'
    )
      .bind(username, paidFound.user.id)
      .first<{ id: number }>();
    if (exists) {
      recordAuthFailure(clientIp);
      return errorResponse(409, 'این نام کاربری قبلاً ثبت شده است.', 'USERNAME_TAKEN');
    }

    const passwordHash = await hashPassword(passwordCheck.password);
    await env.DB.prepare(
      `UPDATE users
       SET username = ?, email = ?, password_hash = ?, updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
      .bind(username, email, passwordHash, paidFound.user.id)
      .run();

    clearAuthFailures(clientIp);

    const planTier = resolvePlanTier(paidFound.sub);
    return jsonResponse(
      {
        success: true,
        access_token: `jwt_sentra_${paidFound.sub.token}`,
        token_type: 'Bearer',
        connect_code: paidFound.sub.connect_code,
        plan_tier: planTier,
        user: {
          id: paidFound.user.id,
          user_uuid: paidFound.user.user_uuid,
          telegram_id: paidFound.user.telegram_id,
          username,
          email,
          first_name: paidFound.user.first_name,
          role: paidFound.user.role,
        },
        subscription: {
          tier: paidFound.sub.tier,
          plan_tier: planTier,
          connect_code: paidFound.sub.connect_code,
          token: paidFound.sub.token,
          status: paidFound.sub.status,
          max_concurrent_devices: paidFound.sub.max_concurrent_devices,
          expires_at: paidFound.sub.expires_at,
        },
      },
      200
    );
  }

  // 11. Auth: Login (POST /api/v1/auth/login)
  const AUTH_LOGIN_RATE_LIMIT_MAX = 10;
  const AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC = 300;

  async function checkConnectCodeRateLimits(clientIp: string): Promise<Response | null> {
    const upstashIpRate = await checkUpstashRateLimit(env, {
      key: `rl:auth:login:${clientIp}`,
      maxRequests: AUTH_LOGIN_RATE_LIMIT_MAX,
      windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
    });
    if (!upstashIpRate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد درخواست‌های ورود بیش از حد مجاز است. لطفاً چند دقیقه دیگر دوباره تلاش کنید.',
          message: 'Too many login requests. Please retry later.',
          code: 'RATE_LIMITED',
          retry_after_seconds: upstashIpRate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(upstashIpRate.retryAfterSec) }
      );
    }

    const memRate = checkAuthFailureRateLimit(clientIp);
    if (!memRate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
          message: 'Too many invalid code attempts. Please retry later.',
          code: 'RATE_LIMITED',
          retry_after_seconds: memRate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(memRate.retryAfterSec) }
      );
    }

    const invalidCodeRate = await peekUpstashRateLimit(env, {
      key: `rl:auth:invalid_code:${clientIp}`,
      maxRequests: MAX_FAILED_AUTH_ATTEMPTS_PER_MIN,
      windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
    });
    if (!invalidCodeRate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً چند دقیقه دیگر دوباره تلاش کنید.',
          message: 'Too many invalid code attempts. Please retry later.',
          code: 'RATE_LIMITED',
          retry_after_seconds: invalidCodeRate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(invalidCodeRate.retryAfterSec) }
      );
    }

    return null;
  }

  async function recordInvalidConnectCodeAttempt(clientIp: string): Promise<void> {
    recordAuthFailure(clientIp);
    await checkUpstashRateLimit(env, {
      key: `rl:auth:invalid_code:${clientIp}`,
      maxRequests: MAX_FAILED_AUTH_ATTEMPTS_PER_MIN,
      windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
    });
  }

  async function processCodeLoginBody(body: Record<string, unknown>): Promise<Response> {
    const clientIp = extractClientIp(request);
    const preInvalidRate = await peekUpstashRateLimit(env, {
      key: `rl:auth:invalid_code:${clientIp}`,
      maxRequests: AUTH_LOGIN_RATE_LIMIT_MAX,
      windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
    });
    if (!preInvalidRate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً چند دقیقه دیگر دوباره تلاش کنید.',
          message: 'Too many invalid code attempts. Please retry later.',
          code: 'RATE_LIMITED',
          retry_after_seconds: preInvalidRate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(preInvalidRate.retryAfterSec) }
      );
    }

    const code = String(body.connect_code || body.code || '').trim();
    if (!/^\d{6,8}$/.test(code)) {
      await checkUpstashRateLimit(env, {
        key: `rl:auth:invalid_code:${clientIp}`,
        maxRequests: AUTH_LOGIN_RATE_LIMIT_MAX,
        windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
      });
      return errorResponse(400, 'کد اتصال ۸ رقمی معتبر نیست.', 'INVALID_CONNECT_CODE');
    }

    // Permanent 8-digit subscriptions.connect_code
    if (isValidEightDigitConnectCode(code)) {
      const byCode = await getSubscriptionWithUserByConnectCode(env.DB, code);
      if (byCode) {
        clearAuthFailures(clientIp);
        if (byCode.user.status !== 'active' || byCode.sub.status !== 'active') {
          return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال است.', 'ACCOUNT_SUSPENDED');
        }
        const codeDeviceMeta = extractDeviceMetadataFromRequest(request, body);
        const ownerTelegramId = await resolveOwnerTelegramIdForUser(env.DB, byCode.user);

        const qaSecretHeader = (request.headers.get('X-QA-Bypass-Secret') || '').trim();
        const configuredQaSecret = (env.QA_BYPASS_SECRET || '').trim();
        const configuredTestCode = (env.SENTRA_TEST_CODE || '').trim();
        const hasValidQaHeader =
          configuredQaSecret.length > 0 &&
          qaSecretHeader.length > 0 &&
          (await constantTimeEquals(qaSecretHeader, configuredQaSecret));
        const matchesTestCodeGate = !configuredTestCode || code === configuredTestCode;
        const isQaBypassApproved = hasValidQaHeader && matchesTestCodeGate;

        const isTrustedDevice =
          codeDeviceMeta.deviceId.length >= 4
            ? await isDeviceTrustedForSubscription(env.DB, byCode.sub.id, codeDeviceMeta.deviceId)
            : false;

        if (ownerTelegramId && !isQaBypassApproved && !isTrustedDevice) {
          await ensureSchemaColumns(env.DB);
          const pendingId = generatePendingLoginId();
          const expiresAt = new Date(Date.now() + 2 * 60 * 1000).toISOString();
          const ip = extractClientIp(request);
          const country =
            String(request.headers.get('CF-IPCountry') || 'XX').trim().toUpperCase().slice(0, 8) || 'XX';
          const deviceInfo = `${codeDeviceMeta.deviceName} (${codeDeviceMeta.os}, v${codeDeviceMeta.appVersion})`;

          const tgMsgId = await sendTelegram2faPrompt({
            env,
            telegramId: ownerTelegramId,
            pendingId,
            connectCode: byCode.sub.connect_code || code,
            deviceMeta: codeDeviceMeta,
            country,
          });

          await env.DB.prepare(
            `INSERT INTO pending_logins (
               id, subscription_id, user_id, subscription_code, device_id, device_name,
               device_os, app_version, device_info, ip, country, status, telegram_message_id, expires_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`
          )
            .bind(
              pendingId,
              byCode.sub.id,
              byCode.user.id,
              byCode.sub.connect_code || code,
              codeDeviceMeta.deviceId || 'unknown',
              codeDeviceMeta.deviceName,
              codeDeviceMeta.os,
              codeDeviceMeta.appVersion,
              deviceInfo,
              ip,
              country,
              tgMsgId,
              expiresAt
            )
            .run();

          return jsonResponse({
            success: true,
            requires_2fa: true,
            trusted_device: false,
            pending_login_id: pendingId,
            status: 'pending',
            expires_in_seconds: 120,
            expires_at: expiresAt,
            message: 'درخواست تایید دو مرحله‌ای به ربات تلگرام شما ارسال شد. لطفاً ظرف ۲ دقیقه تایید کنید.',
          });
        }

        // Trusted device, QA-approved test run, or unlinked account without telegram_id: issue session directly
        let codeSessionToken: string | null = null;
        if (codeDeviceMeta.deviceId.length >= 4) {
          const regRes = await registerOrUpdateDeviceSession(env.DB, byCode.sub, codeDeviceMeta, {
            enforceLimit: false,
            issueSessionToken: true,
            clearRevoked: !isTrustedDevice,
            isTrusted: isTrustedDevice || undefined,
            subscriptionCode: byCode.sub.connect_code || code,
          }).catch(() => null);
          codeSessionToken = regRes?.sessionToken ?? null;
        }
        return jsonResponse({
          success: true,
          requires_2fa: false,
          trusted_device: isTrustedDevice,
          access_token: `jwt_sentra_${byCode.sub.token}`,
          token_type: 'Bearer',
          device_session_token: codeSessionToken,
          user: {
            id: byCode.user.id,
            user_uuid: byCode.user.user_uuid,
            telegram_id: byCode.user.telegram_id,
            username: byCode.user.username,
            first_name: byCode.user.first_name,
            role: byCode.user.role,
          },
          subscription: {
            tier: byCode.sub.tier,
            plan_tier: resolvePlanTier(byCode.sub),
            connect_code: byCode.sub.connect_code,
            token: byCode.sub.token,
            status: byCode.sub.status,
            used_bytes: byCode.sub.upload_bytes + byCode.sub.download_bytes,
            traffic_limit_bytes: byCode.sub.traffic_limit_bytes,
            used_gb: Number(
              ((byCode.sub.upload_bytes + byCode.sub.download_bytes) / (1024 * 1024 * 1024)).toFixed(2)
            ),
            total_gb: Number((byCode.sub.traffic_limit_bytes / (1024 * 1024 * 1024)).toFixed(2)),
            remaining_bytes: Math.max(
              0,
              byCode.sub.traffic_limit_bytes - (byCode.sub.upload_bytes + byCode.sub.download_bytes)
            ),
            max_concurrent_devices: byCode.sub.max_concurrent_devices,
            expires_at: byCode.sub.expires_at,
          },
        });
      }
    }

    // Fallback: legacy ephemeral auth_code
    const user = await env.DB.prepare(
      `SELECT ${USER_SELECT_COLS} FROM users
       WHERE auth_code = ? AND auth_code_expires_at > datetime('now')
       LIMIT 1`
    )
      .bind(code)
      .first<UserRow>();

    if (!user) {
      await checkUpstashRateLimit(env, {
        key: `rl:auth:invalid_code:${clientIp}`,
        maxRequests: AUTH_LOGIN_RATE_LIMIT_MAX,
        windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
      });
      return errorResponse(401, 'کد اتصال ۸ رقمی نامعتبر یا منقضی شده است.', 'EXPIRED_CONNECT_CODE');
    }
    clearAuthFailures(clientIp);

    const [, subBatchRes] = await executeD1Batch<Record<string, unknown>>(env.DB, [
      env.DB.prepare(
        'UPDATE users SET auth_code = NULL, auth_code_expires_at = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
      ).bind(user.id),
      env.DB.prepare(
        `SELECT ${SUB_SELECT_COLS} FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1`
      ).bind(user.id),
    ]);

    const sub = ((subBatchRes?.results || [])[0] as unknown as SubscriptionRow | undefined) ?? null;
    if (!sub) {
      return errorResponse(404, 'اشتراک فعالی یافت نشد.', 'SUBSCRIPTION_NOT_FOUND');
    }

    const legacyDeviceMeta = extractDeviceMetadataFromRequest(request, body);
    let legacySessionToken: string | null = null;
    if (legacyDeviceMeta.deviceId.length >= 4) {
      const regRes = await registerOrUpdateDeviceSession(env.DB, sub, legacyDeviceMeta, {
        enforceLimit: false,
        issueSessionToken: true,
        clearRevoked: true,
        subscriptionCode: sub.connect_code || code,
      }).catch(() => null);
      legacySessionToken = regRes?.sessionToken ?? null;
    }

    return jsonResponse({
      success: true,
      requires_2fa: false,
      trusted_device: false,
      access_token: `jwt_sentra_${sub.token}`,
      token_type: 'Bearer',
      device_session_token: legacySessionToken,
      user: {
        id: user.id,
        user_uuid: user.user_uuid,
        telegram_id: user.telegram_id,
        username: user.username,
        first_name: user.first_name,
        role: user.role,
      },
      subscription: {
        tier: sub.tier,
        plan_tier: resolvePlanTier(sub),
        connect_code: sub.connect_code || null,
        token: sub.token,
        status: sub.status,
        remaining_bytes: Math.max(0, sub.traffic_limit_bytes - (sub.upload_bytes + sub.download_bytes)),
        max_concurrent_devices: sub.max_concurrent_devices,
        expires_at: sub.expires_at,
      },
    });
  }

  if (method === 'POST' && (path === '/api/v1/auth/login' || path === '/api/auth/login')) {
    const clientIp = extractClientIp(request);
    const upstashRate = await checkUpstashRateLimit(env, {
      key: `rl:auth:login:${clientIp}`,
      maxRequests: AUTH_LOGIN_RATE_LIMIT_MAX,
      windowSeconds: AUTH_LOGIN_RATE_LIMIT_WINDOW_SEC,
    });
    if (!upstashRate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد درخواست‌های ورود بیش از حد مجاز است. لطفاً چند دقیقه دیگر دوباره تلاش کنید.',
          message: 'Too many login requests. Please retry later.',
          code: 'RATE_LIMITED',
          retry_after_seconds: upstashRate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(upstashRate.retryAfterSec) }
      );
    }

    const rate = checkAuthFailureRateLimit(clientIp);
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          error: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
          message: 'تعداد تلاش‌های ناموفق بیش از حد مجاز است. لطفاً یک دقیقه دیگر دوباره تلاش کنید.',
          code: 'RATE_LIMITED',
          retry_after_seconds: rate.retryAfterSec,
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      recordAuthFailure(clientIp);
      return errorResponse(400, 'بدنه درخواست معتبر نیست.', 'INVALID_BODY');
    }

    if (
      (typeof body.code === 'string' && body.code.trim().length > 0) ||
      (typeof body.connect_code === 'string' && body.connect_code.trim().length > 0)
    ) {
      return errorResponse(410, CODE_LOGIN_DISABLED_MESSAGE_FA, CODE_LOGIN_DISABLED_CODE);
    }

    const identifier = normalizeLoginIdentifier(body.username);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!identifier || !password) {
      recordAuthFailure(clientIp);
      return errorResponse(400, 'نام کاربری و رمز عبور الزامی است.', 'MISSING_CREDENTIALS');
    }

    const user = await env.DB.prepare(
      `SELECT ${USER_SELECT_COLS} FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1`
    )
      .bind(identifier, identifier)
      .first<UserRow>();

    if (!user || !(await verifyPassword(password, user.password_hash))) {
      recordAuthFailure(clientIp);
      dispatchTursoBackgroundWrite(ctx, () =>
        logSecurityAuditToTurso(env, {
          eventType: 'auth_login_failed',
          severity: 'warn',
          actor: user?.id != null ? String(user.id) : identifier,
          ipAddress: clientIp,
          route: path,
          details: { identifier },
        })
      );
      return errorResponse(401, 'نام کاربری یا رمز عبور اشتباه است.', 'INVALID_CREDENTIALS');
    }
    if (user.status !== 'active') {
      return errorResponse(403, 'حساب کاربری شما تعلیق شده است.', 'ACCOUNT_SUSPENDED');
    }

    clearAuthFailures(clientIp);

    const subCandidates = await env.DB.prepare(
      `SELECT ${SUB_SELECT_COLS}
       FROM subscriptions
       WHERE user_id = ?
       ORDER BY CASE WHEN status = 'active' THEN 0 ELSE 1 END, id DESC
       LIMIT 5`
    )
      .bind(user.id)
      .all<SubscriptionRow>();
    const candidateRows = subCandidates.results || [];
    let sub: SubscriptionRow | null =
      candidateRows.find((row) => isActivePaidSubscription(row)) || candidateRows[0] || null;

    if (!sub || !isActivePaidSubscription(sub)) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    if (!sub.connect_code) {
      const generatedCode = await generateUniqueConnectCode(env.DB);
      await env.DB.prepare(
        'UPDATE subscriptions SET connect_code = ?, account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
      )
        .bind(generatedCode, sub.id)
        .run();
      sub = {
        ...sub,
        connect_code: generatedCode,
        account_rev: Number(sub.account_rev ?? 1) + 1,
      };
    }

    const loginQaSecretHeader = (request.headers.get('X-QA-Bypass-Secret') || '').trim();
    const configuredLoginQaSecret = (env.QA_BYPASS_SECRET || '').trim();
    const hasValidLoginQaBypass =
      configuredLoginQaSecret.length > 0 &&
      loginQaSecretHeader.length > 0 &&
      (await constantTimeEquals(loginQaSecretHeader, configuredLoginQaSecret));

    const loginDeviceMeta = extractDeviceMetadataFromRequest(request, body);
    const strictMaxDevices = resolveStrictMaxDevices(sub.max_concurrent_devices);
    let loginSessionRowId: number | undefined;
    let loginSessionToken: string | null = null;
    if (loginDeviceMeta.deviceId.length >= 4) {
      const regRes = await registerOrUpdateDeviceSession(
        env.DB,
        { ...sub, max_concurrent_devices: strictMaxDevices },
        loginDeviceMeta,
        {
          enforceLimit: true,
          issueSessionToken: true,
          clearRevoked: true,
          isTrusted: true,
          subscriptionCode: sub.connect_code,
          evictOldestWhenFull: hasValidLoginQaBypass,
        }
      );
      if (!regRes.allowed) {
        return jsonResponse(
          {
            success: false,
            code: 'MAX_DEVICES_REACHED',
            error:
              'ظرفیت حداکثر ۳ دستگاه هم‌زمان برای این اشتراک تکمیل شده است. لطفاً ابتدا یکی از دستگاه‌های قبلی را حذف یا بازنشانی کنید.',
            message: 'Maximum concurrent device limit (3) reached.',
            active_devices_count: regRes.activeCount,
            max_concurrent_devices: regRes.maxDevices,
            active_devices: regRes.activeDevices || [],
          },
          403
        );
      }
      loginSessionRowId = regRes.sessionRowId;
      loginSessionToken = regRes.sessionToken ?? null;
    }

    const loginCountry =
      String(request.headers.get('CF-IPCountry') || 'XX').trim().toUpperCase().slice(0, 8) || 'XX';
    const alertTgIdLogin = await resolveOwnerTelegramIdForUser(env.DB, user);
    if (alertTgIdLogin) {
      await sendCredentialSecurityAlertTelegram({
        env,
        ctx,
        telegramId: alertTgIdLogin,
        userId: user.id,
        sessionRowId: loginSessionRowId,
        deviceMeta: loginDeviceMeta,
        country: loginCountry,
      });
    }

    const planTier = resolvePlanTier(sub);
    const unifiedDisplay = resolveUnifiedPlanDisplay(sub);
    const dualQuotas = resolveDualQuotaSnapshot(sub);
    const listedLoginDevices = await listSubscriptionDevices(env.DB, sub.id, strictMaxDevices);

    return jsonResponse({
      success: true,
      access_token: `jwt_sentra_${sub.token}`,
      token_type: 'Bearer',
      device_session_token: loginSessionToken,
      connect_code: sub.connect_code,
      plan_tier: planTier,
      unified_tier: unifiedDisplay.unified_tier,
      plan_display_name: unifiedDisplay.display_name_fa,
      wg_gaming_enabled: true,
      user: {
        id: user.id,
        user_uuid: user.user_uuid,
        telegram_id: user.telegram_id,
        username: user.username,
        email: user.email,
        first_name: user.first_name,
        role: user.role,
      },
      subscription: {
        tier: unifiedDisplay.display_name_fa,
        plan_tier: planTier,
        unified_tier: unifiedDisplay.unified_tier,
        plan_display_name: unifiedDisplay.display_name_fa,
        connect_code: sub.connect_code,
        token: sub.token,
        status: sub.status,
        traffic_limit_bytes: dualQuotas.quota_static_bytes,
        used_bytes: dualQuotas.used_static_bytes,
        remaining_bytes: dualQuotas.static_ip.remaining_bytes,
        used_static_bytes: dualQuotas.used_static_bytes,
        quota_static_bytes: dualQuotas.quota_static_bytes,
        used_gaming_bytes: dualQuotas.used_gaming_bytes,
        quota_gaming_bytes: dualQuotas.quota_gaming_bytes,
        quotas: dualQuotas,
        active_devices_count: listedLoginDevices.length,
        max_concurrent_devices: strictMaxDevices,
        expires_at: sub.expires_at,
      },
      devices: listedLoginDevices,
    });
  }

  // 11a. Auth: Current Authenticated Account & Dual-Quota Profile (GET /api/v1/auth/me)
  if (method === 'GET' && (path === '/api/v1/auth/me' || path === '/api/auth/me')) {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن احراز هویت ارسال نشده است.', 'MISSING_TOKEN');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن اشتراک معتبر نیست.', 'INVALID_TOKEN');
    if (found.user.status !== 'active' || found.sub.status !== 'active') {
      return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال شده است.', 'ACCOUNT_SUSPENDED');
    }
    if (!isActivePaidSubscription(found.sub)) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    const strictMaxDevices = resolveStrictMaxDevices(found.sub.max_concurrent_devices);
    const activeDevices = await listSubscriptionDevices(env.DB, found.sub.id, strictMaxDevices);
    const dualQuotas = resolveDualQuotaSnapshot(found.sub);
    const unifiedDisplay = resolveUnifiedPlanDisplay(found.sub);
    const wgGamingEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
    const gamingEntitlement = evaluateGamingDnsAccess(found.sub);
    const expiresMs = Date.parse(found.sub.expires_at);
    const remainingDays = Number.isFinite(expiresMs)
      ? Math.max(0, Math.ceil((expiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
      : 30;

    return jsonResponse({
      success: true,
      wg_gaming_enabled: wgGamingEnabled,
      gaming_access: gamingEntitlement,
      supported_modes: [...SUPPORTED_PAID_APP_MODES],
      user: {
        id: found.user.id,
        user_uuid: found.user.user_uuid,
        username: found.user.username,
        email: found.user.email,
        first_name: found.user.first_name,
        telegram_id: found.user.telegram_id,
        role: found.user.role,
        status: found.user.status,
      },
      subscription: {
        tier: unifiedDisplay.display_name_fa,
        plan_tier: resolvePlanTier(found.sub),
        unified_tier: unifiedDisplay.unified_tier,
        plan_type: unifiedDisplay.plan_type,
        plan_display_name: unifiedDisplay.display_name_fa,
        connect_code: found.sub.connect_code || null,
        status: found.sub.status,
        used_static_bytes: dualQuotas.used_static_bytes,
        quota_static_bytes: dualQuotas.quota_static_bytes,
        used_gaming_bytes: dualQuotas.used_gaming_bytes,
        quota_gaming_bytes: dualQuotas.quota_gaming_bytes,
        quotas: dualQuotas,
        used_bytes: dualQuotas.used_static_bytes,
        quota_bytes: dualQuotas.quota_static_bytes,
        traffic_limit_bytes: dualQuotas.quota_static_bytes,
        remaining_bytes: dualQuotas.static_ip.remaining_bytes,
        active_devices_count: activeDevices.length,
        max_concurrent_devices: strictMaxDevices,
        remaining_days: remainingDays,
        expires_at: found.sub.expires_at,
      },
      devices: activeDevices,
    });
  }

  // 11b. Auth: Password Reset via 8-Digit Connect Code + 4-Digit Telegram OTP
  if (method === 'POST' && path === '/api/v1/auth/password-reset/request') {
    return handlePasswordResetRequest(request, env, extractClientIp(request));
  }

  if (method === 'POST' && path === '/api/v1/auth/password-reset/confirm') {
    return handlePasswordResetConfirm(request, env, ctx, extractClientIp(request));
  }

  // 12. Auth: 8-Digit Connect Code Login is deprecated (410 Gone)
  if (
    method === 'POST' &&
    (path === '/api/v1/auth/exchange-code' || path === '/api/v1/auth/code-login')
  ) {
    return errorResponse(410, CODE_LOGIN_DISABLED_MESSAGE_FA, CODE_LOGIN_DISABLED_CODE);
  }

  // 12c. Auth: Poll Telegram 2FA Pending Login Status (GET /api/auth/login-status & /api/v1/auth/login-status)
  if (
    method === 'GET' &&
    (path === '/api/auth/login-status' || path === '/api/v1/auth/login-status')
  ) {
    const pendingId = (url.searchParams.get('id') || '').trim();
    if (!/^[a-zA-Z0-9_-]{8,64}$/.test(pendingId)) {
      return errorResponse(400, 'شناسه درخواست تایید ورود معتبر نیست.', 'INVALID_PENDING_LOGIN_ID');
    }

    await ensureSchemaColumns(env.DB);
    const pending = await env.DB.prepare(
      `SELECT id, subscription_id, user_id, subscription_code, device_id, device_name, device_os,
              app_version, device_info, ip, country, status, approved_at, denied_at, telegram_message_id,
              expires_at, created_at
       FROM pending_logins
       WHERE id = ?
       LIMIT 1`
    )
      .bind(pendingId)
      .first<PendingLoginRow>();

    if (!pending) {
      return errorResponse(404, 'درخواست ورود یافت نشد.', 'PENDING_LOGIN_NOT_FOUND');
    }

    const reqDeviceId = (request.headers.get('X-Device-Id') || '').trim();
    if (reqDeviceId && pending.device_id && pending.device_id !== 'unknown' && reqDeviceId !== pending.device_id) {
      return errorResponse(403, 'این درخواست ورود متعلق به دستگاه دیگری است.', 'DEVICE_MISMATCH');
    }

    const expMs = Date.parse(pending.expires_at);
    if (pending.status === 'pending' && Number.isFinite(expMs) && expMs <= Date.now()) {
      await env.DB.prepare(
        `UPDATE pending_logins SET status = 'expired' WHERE id = ? AND status = 'pending'`
      )
        .bind(pendingId)
        .run();
      return jsonResponse({
        success: true,
        status: 'expired',
        pending_login_id: pending.id,
        error: 'مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.',
        message: 'مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.',
      });
    }

    if (pending.status === 'expired') {
      return jsonResponse({
        success: true,
        status: 'expired',
        pending_login_id: pending.id,
        error: 'مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.',
        message: 'مهلت تأیید دو مرحله‌ای تلگرام به پایان رسید. لطفاً دوباره وارد شوید.',
      });
    }

    if (pending.status === 'denied') {
      return jsonResponse({
        success: true,
        status: 'denied',
        pending_login_id: pending.id,
        error: 'درخواست ورود توسط مالک اشتراک در تلگرام رد شد.',
        message: 'درخواست ورود توسط مالک اشتراک در تلگرام رد شد.',
      });
    }

    if (pending.status === 'pending') {
      return jsonResponse({
        success: true,
        status: 'pending',
        pending_login_id: pending.id,
        expires_at: pending.expires_at,
        expires_in_seconds: Number.isFinite(expMs)
          ? Math.max(0, Math.ceil((expMs - Date.now()) / 1000))
          : 0,
      });
    }

    // Approved: lookup user & subscription, mark device trusted, and return active session tokens
    const found = await getSubscriptionWithUserByConnectCode(env.DB, pending.subscription_code);
    if (!found) {
      return errorResponse(404, 'اشتراک مورد نظر یافت نشد.', 'SUBSCRIPTION_NOT_FOUND');
    }
    if (found.user.status !== 'active' || found.sub.status !== 'active') {
      return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال است.', 'ACCOUNT_SUSPENDED');
    }

    let deviceSessionToken: string | null = null;
    if (pending.device_id && pending.device_id.length >= 4 && pending.device_id !== 'unknown') {
      const existingDev = await env.DB.prepare(
        `SELECT session_token, is_active, is_trusted, revoked_at FROM device_sessions WHERE subscription_id = ? AND device_identifier = ? LIMIT 1`
      )
        .bind(found.sub.id, pending.device_id)
        .first<{ session_token: string | null; is_active: number; is_trusted?: number | null; revoked_at: string | null }>();

      const hasValidToken = Boolean(
        existingDev && existingDev.is_active === 1 && !existingDev.revoked_at && existingDev.session_token
      );
      if (hasValidToken && Number(existingDev?.is_trusted || 0) === 1) {
        deviceSessionToken = existingDev!.session_token;
      } else {
        const regRes = await registerOrUpdateDeviceSession(
          env.DB,
          found.sub,
          {
            deviceId: pending.device_id,
            deviceName: pending.device_name,
            os: pending.device_os,
            appVersion: pending.app_version,
            ipAddress: pending.ip,
            platform: pending.device_os,
            subscriptionCode: pending.subscription_code,
          },
          {
            enforceLimit: false,
            issueSessionToken: !hasValidToken,
            clearRevoked: true,
            isTrusted: true,
            subscriptionCode: pending.subscription_code,
          }
        ).catch(() => null);
        deviceSessionToken = regRes?.sessionToken ?? existingDev?.session_token ?? null;
      }
    }

    return jsonResponse({
      success: true,
      status: 'approved',
      trusted_device: true,
      pending_login_id: pending.id,
      access_token: `jwt_sentra_${found.sub.token}`,
      token_type: 'Bearer',
      device_session_token: deviceSessionToken,
      user: {
        id: found.user.id,
        user_uuid: found.user.user_uuid,
        telegram_id: found.user.telegram_id,
        username: found.user.username,
        first_name: found.user.first_name,
        role: found.user.role,
      },
      subscription: {
        tier: found.sub.tier,
        plan_tier: resolvePlanTier(found.sub),
        connect_code: found.sub.connect_code,
        token: found.sub.token,
        status: found.sub.status,
        remaining_bytes: Math.max(
          0,
          found.sub.traffic_limit_bytes - (found.sub.upload_bytes + found.sub.download_bytes)
        ),
        max_concurrent_devices: found.sub.max_concurrent_devices,
        expires_at: found.sub.expires_at,
      },
    });
  }

  // 13. Auth: Generate 6-digit Telegram Link Code
  if (method === 'POST' && path === '/api/v1/auth/link-token') {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن احراز هویت ارسال نشده است.');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن معتبر نیست.');

    const linkCode = generateNumericCode(6);
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000).toISOString();
    await env.DB.prepare(
      'UPDATE users SET link_code = ?, link_code_expires_at = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    )
      .bind(linkCode, expiresAt, found.user.id)
      .run();

    return jsonResponse({
      success: true,
      link_code: linkCode,
      expires_in_seconds: 300,
    });
  }

  // 14. Client Heartbeat & Usage Sync: POST /api/v1/client/heartbeat
  if (method === 'POST' && path === '/api/v1/client/heartbeat') {
    let body: Record<string, unknown> = {};
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      body = {};
    }

    const token = extractAuthToken(request, body.token);
    if (!token) return errorResponse(401, 'توکن ارسال نشده است.');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن معتبر نیست.');

    const hbPlanTier = resolvePlanTier(found.sub);
    if (
      found.user.status !== 'active' ||
      found.sub.status === 'disabled' ||
      (hbPlanTier !== 'free' && found.sub.status !== 'active')
    ) {
      return jsonResponse({
        action: 'disconnect',
        code: 'ACCOUNT_SUSPENDED',
        message: 'حساب کاربری یا اشتراک شما غیرفعال شده است.',
      });
    }

    const hbRevCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request, body);
    if (!hbRevCheck.ok) {
      return errorResponse(hbRevCheck.status, hbRevCheck.error, hbRevCheck.code);
    }

    const deltaUp = Math.max(0, Math.round(Number(body.delta_upload_bytes) || 0));
    const deltaDown = Math.max(0, Math.round(Number(body.delta_download_bytes) || 0));
    const deltaBytes = deltaUp + deltaDown;
    const deltaMb = Math.floor(deltaBytes / MIB_BYTES);
    const paidAppMode = normalizePaidAppMode(typeof body.mode === 'string' ? body.mode : 'static_ip');
    const planTier = resolvePlanTier(found.sub);

    const staticAddBytes = paidAppMode === 'static_ip' ? deltaBytes : 0;
    const gamingAddBytes = paidAppMode === 'gaming_wireguard' ? deltaBytes : 0;
    const staticAddMb = paidAppMode === 'static_ip' ? deltaMb : 0;

    const updateHeartbeatStmt = () =>
      env.DB.prepare(
        `UPDATE subscriptions
         SET upload_bytes = upload_bytes + ?,
             download_bytes = download_bytes + ?,
             static_ip_used_mb = static_ip_used_mb + ?,
             used_static_bytes = COALESCE(used_static_bytes, 0) + ?,
             used_gaming_bytes = COALESCE(used_gaming_bytes, 0) + ?,
             special_used_bytes = special_used_bytes + ?,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ?`
      )
        .bind(
          deltaUp,
          deltaDown,
          staticAddMb,
          staticAddBytes,
          gamingAddBytes,
          staticAddBytes + gamingAddBytes,
          found.sub.id
        )
        .run();

    try {
      await updateHeartbeatStmt();
    } catch (err) {
      if (!isMissingSchemaElementError(err)) throw err;
      await ensureSchemaColumns(env.DB);
      await updateHeartbeatStmt();
    }

    const updatedDualQuotas = resolveDualQuotaSnapshot({
      ...found.sub,
      used_static_bytes: Number(found.sub.used_static_bytes ?? 0) + staticAddBytes,
      used_gaming_bytes: Number(found.sub.used_gaming_bytes ?? 0) + gamingAddBytes,
    });

    if (planTier !== 'free' && paidAppMode === 'gaming_wireguard' && updatedDualQuotas.gaming_wireguard.depleted) {
      return jsonResponse({
        action: 'disconnect',
        code: 'GAMING_QUOTA_EXCEEDED',
        message: 'سهمیه ۲۰ گیگابایتی وایرگارد گیمینگ شما در این دوره به پایان رسیده است.',
        quotas: updatedDualQuotas,
      });
    }

    if (planTier !== 'free' && paidAppMode === 'static_ip' && updatedDualQuotas.static_ip.depleted) {
      return jsonResponse({
        action: 'disconnect',
        code: 'STATIC_IP_QUOTA_EXCEEDED',
        message: 'سهمیه ۵۰ گیگابایتی آی‌پی ثابت شما در این دوره به پایان رسیده است.',
        quotas: updatedDualQuotas,
      });
    }

    const remaining =
      planTier === 'free'
        ? 0
        : paidAppMode === 'gaming_wireguard'
          ? updatedDualQuotas.gaming_wireguard.remaining_bytes
          : updatedDualQuotas.static_ip.remaining_bytes;

    return jsonResponse({
      action: 'continue',
      mode: paidAppMode,
      plan_tier: planTier,
      remaining_bytes: remaining,
      used_static_bytes: updatedDualQuotas.used_static_bytes,
      quota_static_bytes: updatedDualQuotas.quota_static_bytes,
      used_gaming_bytes: updatedDualQuotas.used_gaming_bytes,
      quota_gaming_bytes: updatedDualQuotas.quota_gaming_bytes,
      quotas: updatedDualQuotas,
      static_ip_used_mb: Math.round(updatedDualQuotas.used_static_bytes / MIB_BYTES),
      static_ip_remaining_mb: Math.round(updatedDualQuotas.static_ip.remaining_bytes / MIB_BYTES),
    });
  }

  // 14b. Idempotent Real-Time Client Traffic Telemetry Sync: POST /api/v1/telemetry/usage
  if (method === 'POST' && path === '/api/v1/telemetry/usage') {
    let body: Record<string, unknown> = {};
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'بدنه JSON درخواست همگام‌سازی ترافیک معتبر نیست.', 'INVALID_JSON');
    }

    const rawCode = typeof body.code === 'string' ? body.code.trim() : '';
    if (!isValidEightDigitConnectCode(rawCode)) {
      return errorResponse(400, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
    }

    const sessionId = typeof body.session_id === 'string' ? body.session_id.trim() : '';
    if (sessionId.length < 4 || sessionId.length > 128) {
      return errorResponse(400, 'شناسه نشست (session_id) نامعتبر است.', 'INVALID_SESSION_ID');
    }

    const seqNum = Number(body.seq);
    if (!Number.isInteger(seqNum) || seqNum < 0 || seqNum > 1_000_000_000) {
      return errorResponse(400, 'شماره ترتیب بسته (seq) نامعتبر است.', 'INVALID_SEQ');
    }

    const rawDelta = Number(body.delta_bytes);
    const deltaBytes = Number.isFinite(rawDelta) ? Math.round(rawDelta) : -1;
    if (deltaBytes < 0 || deltaBytes > 50 * GIB_BYTES) {
      return errorResponse(400, 'مقدار delta_bytes نامعتبر است.', 'INVALID_DELTA_BYTES');
    }

    const rate = await checkUsageSyncRateLimit(env.SENTRA_KV, rawCode);
    if (!rate.allowed) {
      return jsonResponse(
        {
          ok: false,
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های همگام‌سازی ترافیک بیش از حد مجاز (۶ درخواست در دقیقه) است.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    const found = await getSubscriptionWithUserByConnectCode(env.DB, rawCode);
    if (!found) {
      return errorResponse(404, 'اشتراکی با این کد اتصال یافت نشد.', 'INVALID_CONNECT_CODE');
    }
    if (found.user.status !== 'active' || found.sub.status === 'disabled') {
      return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال شده است.', 'ACCOUNT_SUSPENDED');
    }

    const telemetryMode = normalizePaidAppMode(typeof body.mode === 'string' ? body.mode : 'static_ip');
    const telemetryStaticDelta = telemetryMode === 'static_ip' ? deltaBytes : 0;
    const telemetryGamingDelta = telemetryMode === 'gaming_wireguard' ? deltaBytes : 0;

    let inserted = false;
    if (deltaBytes > 0) {
      const insertReceiptStmt = () =>
        env.DB.prepare(
          `INSERT OR IGNORE INTO usage_sync_receipts (session_id, seq, code, delta_bytes, created_at)
           VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`
        )
          .bind(sessionId, seqNum, rawCode, deltaBytes)
          .run();

      let receiptRes: D1Result<unknown>;
      try {
        receiptRes = await insertReceiptStmt();
      } catch (err) {
        if (!isMissingSchemaElementError(err)) throw err;
        await ensureSchemaColumns(env.DB);
        receiptRes = await insertReceiptStmt();
      }

      if (Number(receiptRes.meta?.changes ?? 0) > 0) {
        inserted = true;
        const updateUsageStmt = () =>
          env.DB.prepare(
            `UPDATE subscriptions
             SET used_bytes = MAX(COALESCE(used_bytes, 0), COALESCE(upload_bytes, 0) + COALESCE(download_bytes, 0)) + ?,
                 used_static_bytes = COALESCE(used_static_bytes, 0) + ?,
                 used_gaming_bytes = COALESCE(used_gaming_bytes, 0) + ?,
                 account_rev = COALESCE(account_rev, 1) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(deltaBytes, telemetryStaticDelta, telemetryGamingDelta, found.sub.id)
            .run();

        try {
          await updateUsageStmt();
        } catch (err) {
          if (!isMissingSchemaElementError(err)) throw err;
          await ensureSchemaColumns(env.DB);
          await updateUsageStmt();
        }
      }
    }

    const latestSub =
      (await selectSubscriptionSafe(env.DB, 'connect_code', rawCode)) || found.sub;
    const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);
    const snapshot = resolveUnifiedQuotaSnapshot(latestSub, freeQuotas);
    const dualQuotas = resolveDualQuotaSnapshot(latestSub);
    const isFreeSub = resolvePlanTier(latestSub) === 'free';
    const modeQuotaExceeded =
      !isFreeSub &&
      (snapshot.quotaExceeded ||
        (telemetryMode === 'gaming_wireguard' && dualQuotas.gaming_wireguard.depleted) ||
        (telemetryMode === 'static_ip' && dualQuotas.static_ip.depleted));

    if (modeQuotaExceeded && !latestSub.quota_exceeded_warned_at) {
      let claimedNotification = false;
      try {
        const claimRes = await env.DB.prepare(
          `UPDATE subscriptions
           SET quota_exceeded_warned_at = CURRENT_TIMESTAMP,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ? AND quota_exceeded_warned_at IS NULL`
        )
          .bind(latestSub.id)
          .run();
        claimedNotification = Number(claimRes.meta?.changes ?? 0) > 0;
      } catch (err) {
        if (isMissingSchemaElementError(err)) {
          await ensureSchemaColumns(env.DB);
          const retryClaim = await env.DB.prepare(
            `UPDATE subscriptions
             SET quota_exceeded_warned_at = CURRENT_TIMESTAMP,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ? AND quota_exceeded_warned_at IS NULL`
          )
            .bind(latestSub.id)
            .run();
          claimedNotification = Number(retryClaim.meta?.changes ?? 0) > 0;
        }
      }

      if (claimedNotification && found.user.telegram_id && (env.TELEGRAM_BOT_TOKEN || '').trim()) {
        const usedMb = (snapshot.usedBytes / MIB_BYTES).toFixed(1);
        const quotaGb = (snapshot.quotaBytes / GIB_BYTES).toFixed(2);
        await sendQuietTelegramDm(
          env,
          found.user.telegram_id,
          `⚠️ <b>اتمام حجم اشتراک SentraVPN</b>\n\n` +
            `سلام <b>${escapeTelegramHtml(found.user.first_name || 'کاربر')}</b>،\n` +
            `حجم مجاز اشتراک شما (<b>${quotaGb} GB</b> | مصرف‌شده: <b>${usedMb} MB</b>) به پایان رسیده و اتصال VPN قطع شد.\n` +
            `برای ادامه استفاده، اشتراک خود را تمدید یا حجم اضافه کنید:`,
          {
            inline_keyboard: [[{ text: '🔄 تمدید / افزایش حجم', callback_data: 'user_quick_renew' }]],
          }
        );
      }
    }

    return jsonResponse({
      ok: true,
      success: true,
      duplicate: deltaBytes > 0 ? !inserted : false,
      mode: telemetryMode,
      used_bytes: snapshot.usedBytes,
      quota_bytes: snapshot.quotaBytes,
      remaining_bytes: snapshot.remainingBytes,
      used_static_bytes: dualQuotas.used_static_bytes,
      quota_static_bytes: dualQuotas.quota_static_bytes,
      used_gaming_bytes: dualQuotas.used_gaming_bytes,
      quota_gaming_bytes: dualQuotas.quota_gaming_bytes,
      quotas: dualQuotas,
      quota_exceeded: modeQuotaExceeded,
      account_rev: Number(latestSub.account_rev ?? 1),
    });
  }

  // 15. Client Bootstrap (GET /api/v1/client/bootstrap) — Full account, devices, modes, outbounds & synced state
  if (method === 'GET' && path === '/api/v1/client/bootstrap') {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن احراز هویت ارسال نشده است.', 'MISSING_TOKEN');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن اشتراک معتبر نیست.', 'INVALID_TOKEN');
    if (found.user.status !== 'active' || found.sub.status !== 'active') {
      return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال شده است.', 'ACCOUNT_SUSPENDED');
    }
    if (!isActivePaidSubscription(found.sub)) {
      return errorResponse(403, SUBSCRIPTION_REQUIRED_MESSAGE_FA, SUBSCRIPTION_REQUIRED_CODE);
    }

    const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    const caps = parseClientProtocolCapabilities(request);
    const { snapshot: clientSnap, source: clientSnapSource } = await getOrBuildNodesSnapshot(
      env,
      request,
      ctx
    );
    const clientPlanTier = resolvePlanTier(found.sub);
    const clientAccountRev = Number(found.sub.account_rev ?? 1);
    const clientSubEpoch = clientSnap.sub_v || (await getSubCacheEpochRedis(env).catch(() => 'v1'));
    const clientBootstrapEtag = buildRevisionEtag([
      'cboot',
      clientSubEpoch,
      clientSnap.nodes_rev,
      clientAccountRev,
      clientPlanTier,
      found.sub.status,
      found.sub.expires_at,
      ...(caps.isRestricted && caps.canonicalKey ? [caps.canonicalKey] : []),
    ]);
    if (matchesWeakEtag(request.headers.get('If-None-Match'), clientBootstrapEtag)) {
      return buildNotModifiedResponse(clientBootstrapEtag, 'private, max-age=60, must-revalidate');
    }

    const strictMaxDevices = resolveStrictMaxDevices(found.sub.max_concurrent_devices);
    const bootstrapDeviceMeta = extractDeviceMetadataFromRequest(request);
    if (bootstrapDeviceMeta.deviceId.length >= 4) {
      await registerOrUpdateDeviceSession(
        env.DB,
        { ...found.sub, max_concurrent_devices: strictMaxDevices },
        bootstrapDeviceMeta,
        {
          enforceLimit: true,
          minTouchIntervalMs: 6 * 60 * 60 * 1000,
        }
      ).catch(() => undefined);
    }

    const listedDevices = await listSubscriptionDevices(env.DB, found.sub.id, strictMaxDevices);
    const activeDevices = listedDevices.slice(0, strictMaxDevices).map((d) => ({
      id: d.id,
      device_id: d.device_id,
      device_name: d.device_name,
      platform: d.platform,
      app_version: d.app_version,
      last_seen_at: d.last_seen_at,
      last_active_at: d.last_active_at,
      created_at: d.created_at,
    }));

    // Serve active outbounds + gaming status from unified pool (matching /v1/nodes & /debug_nodes)
    const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const bootstrapFunnel = await buildUnifiedClientNodesListWithFunnel(env, pool, caps, {
      maxCap: PUBLIC_NODES_MAX_CAP,
      diversePublicSelect: false,
    });
    const outbounds = bootstrapFunnel.nodes;

    const clientStateRow = await env.DB.prepare(
      'SELECT personal_configs_json, preferences_json, updated_at FROM client_states WHERE user_id = ? LIMIT 1'
    )
      .bind(found.user.id)
      .first<{ personal_configs_json: string; preferences_json: string; updated_at: string }>();

    let personalConfigs: unknown[] = [];
    let preferences: Record<string, unknown> = {};
    if (clientStateRow) {
      try {
        const parsedCfg = JSON.parse(clientStateRow.personal_configs_json || '[]');
        if (Array.isArray(parsedCfg)) personalConfigs = parsedCfg;
      } catch {
        personalConfigs = [];
      }
      try {
        const parsedPref = JSON.parse(clientStateRow.preferences_json || '{}');
        if (parsedPref && typeof parsedPref === 'object') preferences = parsedPref as Record<string, unknown>;
      } catch {
        preferences = {};
      }
    }

    const dualQuotas = resolveDualQuotaSnapshot(found.sub);
    const unifiedDisplay = resolveUnifiedPlanDisplay(found.sub);
    const usedBytes = dualQuotas.used_static_bytes;
    const effectiveQuotaBytes = dualQuotas.quota_static_bytes;
    const remainingBytes = dualQuotas.static_ip.remaining_bytes;
    const expiresMs = Date.parse(found.sub.expires_at);
    const remainingDays = Number.isFinite(expiresMs)
      ? Math.max(0, Math.ceil((expiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
      : 30;
    const planTier = resolvePlanTier(found.sub);
    const staticQuotaMb = Math.round(dualQuotas.quota_static_bytes / MIB_BYTES);
    const staticUsedMb = Math.round(dualQuotas.used_static_bytes / MIB_BYTES);
    const gamingQuotaMb = Math.round(dualQuotas.quota_gaming_bytes / MIB_BYTES);
    const gamingUsedMb = Math.round(dualQuotas.used_gaming_bytes / MIB_BYTES);

    const wgGamingEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
    const gamingEntitlement = evaluateGamingDnsAccess(found.sub);

    return jsonResponse({
      success: true,
      server_time: new Date().toISOString(),
      bot_username: (env.BOT_USERNAME || 'sentraconnect_bot').replace(/^@/, ''),
      wg_gaming_enabled: wgGamingEnabled,
      gaming_access: gamingEntitlement,
      supported_modes: [...SUPPORTED_PAID_APP_MODES],
      user: {
        id: found.user.id,
        user_uuid: found.user.user_uuid,
        username: found.user.username,
        first_name: found.user.first_name,
        telegram_id: found.user.telegram_id,
        role: found.user.role,
        status: found.user.status,
      },
      subscription: {
        tier: unifiedDisplay.display_name_fa,
        plan_tier: planTier,
        unified_tier: unifiedDisplay.unified_tier,
        plan_type: unifiedDisplay.plan_type,
        plan_display_name: unifiedDisplay.display_name_fa,
        gaming_trial_started_at: gamingEntitlement.gaming_trial_started_at,
        gaming_dns_expires_at: gamingEntitlement.gaming_dns_expires_at,
        connect_code: found.sub.connect_code || null,
        token: found.sub.token,
        status: found.sub.status,
        upload_bytes: found.sub.upload_bytes,
        download_bytes: found.sub.download_bytes,
        used_bytes: usedBytes,
        quota_bytes: effectiveQuotaBytes,
        used_static_bytes: dualQuotas.used_static_bytes,
        quota_static_bytes: dualQuotas.quota_static_bytes,
        used_gaming_bytes: dualQuotas.used_gaming_bytes,
        quota_gaming_bytes: dualQuotas.quota_gaming_bytes,
        quotas: dualQuotas,
        quota_exceeded: dualQuotas.static_ip.depleted,
        traffic_limit_bytes: effectiveQuotaBytes,
        used_gb: Number((usedBytes / (1024 * 1024 * 1024)).toFixed(2)),
        total_gb: Number((effectiveQuotaBytes / (1024 * 1024 * 1024)).toFixed(2)),
        remaining_bytes: remainingBytes,
        static_ip_used_mb: staticUsedMb,
        active_devices_count: activeDevices.length,
        max_concurrent_devices: strictMaxDevices,
        panel_id: found.sub.panel_id ?? found.user.panel_id ?? null,
        core_username: found.sub.core_username || found.user.core_username || null,
        core_sub_url: found.sub.core_sub_url || found.user.core_sub_url || null,
        remaining_days: remainingDays,
        expires_at: found.sub.expires_at,
      },
      devices: activeDevices,
      modes: [
        {
          id: 'static_ip',
          name: 'آی‌پی ثابت',
          status: 'active',
          quota_bytes: dualQuotas.quota_static_bytes,
          used_bytes: dualQuotas.used_static_bytes,
          daily_limit_mb: staticQuotaMb,
          used_today_mb: staticUsedMb,
          remaining_today_mb: Math.max(0, staticQuotaMb - staticUsedMb),
          description: 'آی‌پی ثابت و ایمن مناسب ترید، هوش مصنوعی و حساب‌های بین‌المللی (۵۰ گیگابایت)',
        },
        {
          id: 'gaming_dns',
          name: 'DNS هوشمند گیمینگ',
          status: 'active',
          quota_bytes: 0,
          used_bytes: 0,
          daily_limit_mb: 0,
          used_today_mb: 0,
          remaining_today_mb: 0,
          description: 'کاهش پینگ و رفع تحریم بازی‌ها بدون سربار VPN',
        },
        {
          id: 'gaming_wireguard',
          name: 'وایرگارد گیمینگ',
          status: wgGamingEnabled ? 'active' : 'locked',
          quota_bytes: dualQuotas.quota_gaming_bytes,
          used_bytes: dualQuotas.used_gaming_bytes,
          daily_limit_mb: gamingQuotaMb,
          used_today_mb: gamingUsedMb,
          remaining_today_mb: Math.max(0, gamingQuotaMb - gamingUsedMb),
          description: 'تونل اختصاصی UDP وایرگارد برای هر بازی با کاهش پکت‌لاس (۲۰ گیگابایت)',
        },
      ],
      outbounds,
      sync: {
        nodes_rev: clientSnap.nodes_rev,
        account_rev: clientAccountRev,
        etag: clientBootstrapEtag,
        snapshot_source: clientSnapSource,
        updated_at: clientSnap.updated_at,
      },
      client_state: {
        personal_configs: personalConfigs,
        preferences,
        updated_at: clientStateRow?.updated_at ?? null,
      },
    }, 200, {
      ETag: clientBootstrapEtag,
      'Cache-Control': 'private, max-age=60, must-revalidate',
      'X-Sentra-Cache': clientSnapSource.toUpperCase(),
      'X-Sentra-Sub-Version': clientSubEpoch,
    });
  }

  // 16. Client Sync State (GET / PUT /api/v1/client/sync-state)
  if ((method === 'GET' || method === 'PUT') && path === '/api/v1/client/sync-state') {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن احراز هویت ارسال نشده است.', 'MISSING_TOKEN');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن اشتراک معتبر نیست.', 'INVALID_TOKEN');
    const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    if (method === 'PUT') {
      let body: Record<string, unknown> = {};
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return errorResponse(400, 'بدنه JSON معتبر نیست.');
      }

      const existing = await env.DB.prepare(
        'SELECT personal_configs_json, preferences_json FROM client_states WHERE user_id = ? LIMIT 1'
      )
        .bind(found.user.id)
        .first<{ personal_configs_json: string; preferences_json: string }>();

      const nextConfigsJson = Array.isArray(body.personal_configs)
        ? JSON.stringify(body.personal_configs.slice(0, 100))
        : existing?.personal_configs_json || '[]';

      const nextPrefsJson =
        body.preferences && typeof body.preferences === 'object' && !Array.isArray(body.preferences)
          ? JSON.stringify(body.preferences)
          : existing?.preferences_json || '{}';

      await env.DB.prepare(
        `INSERT INTO client_states (user_id, personal_configs_json, preferences_json, updated_at)
         VALUES (?, ?, ?, CURRENT_TIMESTAMP)
         ON CONFLICT(user_id) DO UPDATE SET
           personal_configs_json = excluded.personal_configs_json,
           preferences_json = excluded.preferences_json,
           updated_at = CURRENT_TIMESTAMP`
      )
        .bind(found.user.id, nextConfigsJson, nextPrefsJson)
        .run();
    }

    const row = await env.DB.prepare(
      'SELECT personal_configs_json, preferences_json, updated_at FROM client_states WHERE user_id = ? LIMIT 1'
    )
      .bind(found.user.id)
      .first<{ personal_configs_json: string; preferences_json: string; updated_at: string }>();

    let personalConfigs: unknown[] = [];
    let preferences: Record<string, unknown> = {};
    try {
      const p = JSON.parse(row?.personal_configs_json || '[]');
      if (Array.isArray(p)) personalConfigs = p;
    } catch {
      personalConfigs = [];
    }
    try {
      const p = JSON.parse(row?.preferences_json || '{}');
      if (p && typeof p === 'object') preferences = p as Record<string, unknown>;
    } catch {
      preferences = {};
    }

    return jsonResponse({
      success: true,
      personal_configs: personalConfigs,
      preferences,
      updated_at: row?.updated_at ?? null,
    });
  }

  // 17. Client Devices Management (GET /api/v1/client/devices, remove & legacy cleanup)
  if (method === 'GET' && path === '/api/v1/client/devices') {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    const authRes = await resolveClientDeviceSubscription(request, url, env.DB);
    if (!authRes.ok) {
      return errorResponse(authRes.status, authRes.error, authRes.code);
    }
    const revCheck = await assertDeviceSessionNotRevoked(env.DB, authRes.found.sub.id, request);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    const devices = await listSubscriptionDevices(env.DB, authRes.found.sub.id);
    return jsonResponse({
      success: true,
      max_concurrent_devices: authRes.found.sub.max_concurrent_devices,
      active_count: devices.length,
      devices,
    });
  }

  if (method === 'POST' && path === '/api/v1/client/devices/remove') {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      const rawText = await request.text();
      if (rawText.trim()) {
        const parsed = JSON.parse(rawText) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return errorResponse(400, 'بدنه درخواست معتبر نیست.', 'INVALID_BODY');
        }
        body = parsed as Record<string, unknown>;
      }
    } catch {
      return errorResponse(400, 'بدنه درخواست معتبر نیست.', 'INVALID_BODY');
    }

    const authRes = await resolveClientDeviceSubscription(request, url, env.DB, body);
    if (!authRes.ok) {
      return errorResponse(authRes.status, authRes.error, authRes.code);
    }
    const revCheck = await assertDeviceSessionNotRevoked(env.DB, authRes.found.sub.id, request, body);
    if (!revCheck.ok) {
      return errorResponse(revCheck.status, revCheck.error, revCheck.code);
    }

    const deviceId = String(
      body.target_device_id || body.device_id || body.device_identifier || ''
    ).trim();
    if (!deviceId) {
      return errorResponse(400, 'شناسه دستگاه ارسال نشده است.', 'MISSING_DEVICE_ID');
    }

    const ownedDevice = await env.DB.prepare(
      'SELECT id FROM device_sessions WHERE subscription_id = ? AND device_identifier = ? LIMIT 1'
    )
      .bind(authRes.found.sub.id, deviceId)
      .first<{ id: number }>();

    if (!ownedDevice) {
      const otherOwner = await env.DB.prepare(
        'SELECT id FROM device_sessions WHERE device_identifier = ? LIMIT 1'
      )
        .bind(deviceId)
        .first<{ id: number }>();

      if (otherOwner) {
        return errorResponse(
          403,
          'این دستگاه متعلق به اشتراک شما نیست.',
          'DEVICE_OWNERSHIP_MISMATCH'
        );
      }
      return errorResponse(
        404,
        'دستگاه مورد نظر روی اشتراک شما یافت نشد.',
        'DEVICE_NOT_FOUND'
      );
    }

    await env.DB.prepare(
      'DELETE FROM device_sessions WHERE id = ? AND subscription_id = ?'
    )
      .bind(ownedDevice.id, authRes.found.sub.id)
      .run();

    await env.DB.prepare(
      'UPDATE subscriptions SET account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    )
      .bind(authRes.found.sub.id)
      .run()
      .catch(() => undefined);

    const remainingDevices = await listSubscriptionDevices(env.DB, authRes.found.sub.id);

    return jsonResponse({
      success: true,
      removed_device_id: deviceId,
      active_count: remainingDevices.length,
      max_concurrent_devices: authRes.found.sub.max_concurrent_devices,
      devices: remainingDevices.slice(0, 20),
    });
  }

  if (method === 'POST' && path === '/api/v1/client/devices/cleanup-legacy') {
    const rate = checkPublicIpRateLimit('sub', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌های شما بیش از حد مجاز است. لطفاً کمی بعد تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      const rawText = await request.text();
      if (rawText.trim()) {
        const parsed = JSON.parse(rawText) as unknown;
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          body = parsed as Record<string, unknown>;
        }
      }
    } catch {
      body = {};
    }

    const authRes = await resolveClientDeviceSubscription(request, url, env.DB, body);
    if (!authRes.ok) {
      return errorResponse(authRes.status, authRes.error, authRes.code);
    }

    const cleanup = await cleanupStaleLegacyDevices(env.DB, authRes.found.sub.id);
    const devices = await listSubscriptionDevices(env.DB, authRes.found.sub.id);
    return jsonResponse({
      success: true,
      removed_count: cleanup.removedCount,
      active_count: devices.length,
      max_concurrent_devices: authRes.found.sub.max_concurrent_devices,
      devices,
    });
  }

  // 18. Client Outbound Donation & Listing
  if (
    method === 'POST' &&
    (path === '/api/v1/client/outbounds/donate' || path === '/api/v1/client/outbounds/add')
  ) {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن احراز هویت ارسال نشده است.');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن معتبر نیست.');

    let body: Record<string, unknown> = {};
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'بدنه JSON معتبر نیست.');
    }

    const rawUri = String(body.uri || '').trim();
    if (!rawUri) return errorResponse(400, 'لینک کانفیگ خالی است.');

    let parsed;
    try {
      parsed = await parseOutboundInput(rawUri);
    } catch (err) {
      return errorResponse(400, err instanceof Error ? err.message : 'فرمت لینک کانفیگ پشتیبانی نمی‌شود.');
    }

    const audit = auditOutboundSecurity(parsed.protocol, parsed.config_json);
    if (!audit.passed) {
      return errorResponse(400, audit.reason || 'کانفیگ از نظر امنیتی رد شد.');
    }

    const existing = await env.DB.prepare(
      'SELECT id FROM donated_outbounds WHERE fingerprint_sha256 = ? LIMIT 1'
    )
      .bind(parsed.fingerprint_sha256)
      .first<{ id: number }>();
    if (existing) {
      return errorResponse(409, 'این کانفیگ قبلاً در شبکه سنترا ثبت شده است.');
    }

    const isAdmin = found.user.role === 'admin';
    const status = isAdmin && path.endsWith('/add') ? 'active' : 'pending';
    const isOfficial = isAdmin && path.endsWith('/add') ? 1 : 0;
    const label = String(body.name || parsed.tag || 'Community Node').trim().slice(0, 64);

    await ensureSchemaColumns(env.DB);

    const insertRes = await env.DB.prepare(
      `INSERT INTO donated_outbounds (
         donor_user_id, tag, protocol, server_address, server_port, config_json,
         compiled_outbound_json, validation_error,
         latency_ms, assigned_tier, health_score, status, raw_link, fingerprint_sha256,
         is_official, label, country_code, country_name, allow_web, allow_download
       ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, 'web_browsing', 100, ?, ?, ?, ?, ?, ?, ?, 1, 1)`
    )
      .bind(
        found.user.id,
        label,
        parsed.protocol,
        parsed.server_address,
        parsed.server_port,
        parsed.compiled_outbound_json,
        parsed.compiled_outbound_json,
        status,
        parsed.raw_link,
        parsed.fingerprint_sha256,
        isOfficial,
        label,
        parsed.country_code,
        parsed.country_name
      )
      .run();

    if (status === 'active') {
      await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
      await rebuildNodesSnapshot(env, request);
    }

    return jsonResponse(
      {
        success: true,
        id: insertRes.meta.last_row_id,
        is_official: isOfficial === 1,
        status,
        message:
          status === 'active'
            ? 'نود با موفقیت به شبکه رسمی سنترا اضافه شد.'
            : 'کانفیگ شما ثبت شد و پس از تایید ادمین به شبکه اضافه می‌شود.',
      },
      201
    );
  }

  if (method === 'GET' && path === '/api/v1/client/outbounds/my-donations') {
    const token = extractAuthToken(request);
    if (!token) return errorResponse(401, 'توکن ارسال نشده است.');
    const found = await getSubscriptionWithUser(env.DB, token);
    if (!found) return errorResponse(401, 'توکن معتبر نیست.');

    const rows = await env.DB.prepare(
      `SELECT id, tag, label, protocol, server_address, server_port, country_code, country_name,
              latency_ms, status, reward_granted, rejection_reason, created_at, updated_at
       FROM donated_outbounds
       WHERE donor_user_id = ?
       ORDER BY id DESC
       LIMIT 50`
    )
      .bind(found.user.id)
      .all<DonatedOutboundRow>();

    return jsonResponse({
      success: true,
      donations: (rows.results || []).map((r) => ({
        id: r.id,
        name: r.label || r.tag,
        protocol: r.protocol,
        server_address: r.server_address,
        server_port: r.server_port,
        country_code: r.country_code || 'XX',
        flag: (r.country_name || '🌍').split(' ').pop() || '🌍',
        latency_ms: r.latency_ms,
        status: r.status === 'active' ? 'approved' : r.status,
        reward_days: r.reward_granted ? 7 : 0,
        rejection_reason: r.rejection_reason || null,
        created_at: r.created_at,
        approved_at: r.status === 'active' ? r.updated_at : null,
      })),
    });
  }

  // 19a. Unified Self-Updater Version Metadata (GET /api/v1/app/version)
  // Returns latest SemVer, min_required_version, Persian changelog, and proxied Worker download URLs.
  if (method === 'GET' && path === '/api/v1/app/version') {
    const publicOrigin = resolvePublicWorkerOrigin(env);
    const gh = await getLatestGithubRelease(env, ctx);

    let dbAndroidVersion = '';
    let dbWindowsVersion = '';
    try {
      await ensureSchemaColumns(env.DB);
      const relRows = await env.DB.prepare(
        'SELECT platform, version FROM app_release_files ORDER BY platform ASC'
      ).all<{ platform: string; version: string }>();
      for (const row of relRows.results || []) {
        if (row.platform === 'android' && row.version) dbAndroidVersion = row.version.trim();
        if (row.platform === 'windows' && row.version) dbWindowsVersion = row.version.trim();
      }
    } catch {
      // Non-fatal; GitHub release cache is primary source of truth
    }

    const rawTag =
      !gh.isFallback && gh.version && gh.version !== 'latest'
        ? gh.version
        : dbAndroidVersion || dbWindowsVersion || 'v0.0.40';
    const cleanVersion = rawTag.replace(/^v/i, '').trim() || '0.0.40';
    const tag = rawTag.startsWith('v') ? rawTag : `v${cleanVersion}`;
    const changelogFa =
      gh.releaseNotes && gh.releaseNotes.trim().length > 0
        ? gh.releaseNotes.trim()
        : 'بهبود پایداری اتصال، به‌روزرسانی خودکار تنظیمات سرورها و رفع خطاهای جزئی اندروید و ویندوز.';

    return jsonResponse(
      {
        success: true,
        version: cleanVersion,
        tag,
        min_required_version: '0.0.40',
        changelog_fa: changelogFa,
        published_at: gh.publishedAt,
        release_url: gh.releasePageUrl,
        downloads: {
          android: `${publicOrigin}/api/v1/download/android`,
          windows: `${publicOrigin}/api/v1/download/windows`,
          android_filename: gh.androidFilename,
          windows_filename: gh.windowsFilename,
          android_size_mb: gh.androidSizeMb,
          windows_size_mb: gh.windowsSizeMb,
        },
        updater: {
          windows_manifest_url: `${publicOrigin}/api/v1/app/updater/windows.json`,
        },
      },
      200,
      {
        'Cache-Control': 'public, max-age=300',
        ETag: buildRevisionEtag(['app-version', cleanVersion, gh.publishedAt || '0']),
      }
    );
  }

  // 19b. Tauri Windows Auto-Updater Manifest Proxy (GET /api/v1/app/updater/windows.json)
  if (method === 'GET' && path === '/api/v1/app/updater/windows.json') {
    const manifestUrl = 'https://github.com/illidan904/SentraVpn/releases/latest/download/latest.json';
    if (!isAllowedGithubDownloadUrl(manifestUrl)) {
      return errorResponse(500, 'آدرس مانیفست آپدیت نامعتبر است.', 'INVALID_UPDATER_URL');
    }
    try {
      const upstream = await fetch(manifestUrl, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          Accept: 'application/json',
          'User-Agent': 'SentraVPN-Worker',
        },
      });
      if (!upstream.ok) {
        return new Response(null, {
          status: 204,
          headers: {
            'Cache-Control': 'public, max-age=120',
          },
        });
      }
      const manifestText = await upstream.text();
      return new Response(manifestText, {
        status: 200,
        headers: {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'public, max-age=300',
          'X-Content-Type-Options': 'nosniff',
        },
      });
    } catch {
      return new Response(null, {
        status: 204,
        headers: {
          'Cache-Control': 'no-store',
        },
      });
    }
  }

  // 19. Client Version Metadata (GET /api/v1/client/version — Edge Cached 600s + ETag 304)
  if (method === 'GET' && path === '/api/v1/client/version') {
    return await withEdgeCache({
      cachePath: EDGE_CACHE_PATHS.CLIENT_VERSION,
      ttlSeconds: EDGE_TTL_METADATA_SECONDS,
      origin: request,
      request,
      ctx,
      producer: async () => {
        const publicOrigin = resolvePublicWorkerOrigin(env);
        const baseReleaseUrl = 'https://github.com/illidan904/SentraVpn/releases/latest';
        const baseDownloadUrl = `${baseReleaseUrl}/download`;

        let releaseRows: Array<{
          platform: string;
          version: string;
          github_url: string;
          telegram_file_id: string | null;
          updated_at: string;
        }> = [];
        try {
          await ensureSchemaColumns(env.DB);
          const res = await env.DB.prepare(
            'SELECT platform, version, github_url, telegram_file_id, updated_at FROM app_release_files ORDER BY platform ASC'
          ).all<{
            platform: string;
            version: string;
            github_url: string;
            telegram_file_id: string | null;
            updated_at: string;
          }>();
          releaseRows = res.results || [];
        } catch {
          releaseRows = [];
        }

        const androidRel = releaseRows.find((r) => r.platform === 'android');
        const windowsRel = releaseRows.find((r) => r.platform === 'windows');
        const latestVersion =
          androidRel?.version || windowsRel?.version || '0.0.40';

        return jsonResponse(
          {
            success: true,
            latest_version: latestVersion,
            min_supported_version: '0.0.40',
            min_required_version: '0.0.40',
            release_url: baseReleaseUrl,
            downloads: {
              android: `${publicOrigin}/api/v1/download/android`,
              windows: `${publicOrigin}/api/v1/download/windows`,
              android_universal:
                androidRel?.github_url || `${baseDownloadUrl}/SentraVPN-Android-Universal.apk`,
              android_armv8: `${baseDownloadUrl}/SentraVPN-Android-ARMv8.apk`,
              android_armv7: `${baseDownloadUrl}/SentraVPN-Android-ARMv7.apk`,
              android_x64: `${baseDownloadUrl}/SentraVPN-Android-x64.apk`,
              windows_setup_x64:
                windowsRel?.github_url || `${baseDownloadUrl}/SentraVPN-Windows-Setup-x64.exe`,
              windows_portable_x64: `${baseDownloadUrl}/SentraVPN-Windows-Portable-x64.zip`,
            },
            releases: {
              android: androidRel
                ? {
                    version: androidRel.version,
                    github_url: androidRel.github_url,
                    telegram_cached: Boolean(androidRel.telegram_file_id),
                    updated_at: androidRel.updated_at,
                  }
                : null,
              windows: windowsRel
                ? {
                    version: windowsRel.version,
                    github_url: windowsRel.github_url,
                    telegram_cached: Boolean(windowsRel.telegram_file_id),
                    updated_at: windowsRel.updated_at,
                  }
                : null,
            },
          },
          200,
          { ETag: buildRevisionEtag(['version', latestVersion, androidRel?.version || '0', windowsRel?.version || '0']) }
        );
      },
    });
  }

  // 20. sing-box Rule-Sets (GET /api/v1/client/rule-sets & /api/v1/client/rule-sets/:name — Edge Cached 600s + ETag 304)
  if (method === 'GET' && path === '/api/v1/client/rule-sets') {
    return await withEdgeCache({
      cachePath: EDGE_CACHE_PATHS.RULE_SETS_INDEX,
      ttlSeconds: EDGE_TTL_METADATA_SECONDS,
      origin: request,
      request,
      etag: buildRevisionEtag(['rulesets-index', 'v3']),
      ctx,
      producer: async () =>
        jsonResponse({
          success: true,
          rule_sets: Object.keys(SINGBOX_RULE_SETS).map((name) => ({
            name,
            format: 'source',
            version: 3,
            url: `/api/v1/client/rule-sets/${name}`,
          })),
        }),
    });
  }

  const ruleSetMatch = /^\/api\/v1\/client\/rule-sets\/([a-z0-9-]+)(?:\.json)?$/.exec(path);
  if (method === 'GET' && ruleSetMatch) {
    const setName = ruleSetMatch[1];
    const ruleSetPayload = SINGBOX_RULE_SETS[setName];
    if (!ruleSetPayload) {
      return errorResponse(404, 'مجموعه قوانین (rule-set) مورد نظر یافت نشد.', 'RULE_SET_NOT_FOUND');
    }
    return await withEdgeCache({
      cachePath: `${EDGE_CACHE_PATHS.RULE_SETS_INDEX}/${setName}`,
      ttlSeconds: EDGE_TTL_METADATA_SECONDS,
      origin: request,
      request,
      etag: buildRevisionEtag(['ruleset', setName, 'v3']),
      ctx,
      producer: async () => jsonResponse(ruleSetPayload),
    });
  }

  // 20b. Unified Ecosystem Bootstrap (GET /api/v1/bootstrap)
  // Dual-mode single source of truth for Guest requests (no auth), Telegram Mini App
  // (`X-Telegram-Init-Data` / `Authorization: tma ...`), and SentraVPN Clients
  // (`Authorization: Bearer ...` / `X-Subscription-Token` / `X-Connect-Code`).
  // Returns instant `304 Not Modified` (`X-Sentra-Cache: HIT-304`) when `If-None-Match` matches:
  //   - Guest: W/"pub-<nodes_rev>-<app_version>"
  //   - User:  W/"usr-<nodes_rev>-<account_rev>-<app_version>"
  if (method === 'GET' && path === '/api/v1/bootstrap') {
    if (url.searchParams.has('code') || url.searchParams.has('connect_code')) {
      return errorResponse(
        400,
        'ارسال کد اتصال در پارامتر URL مجاز نیست. لطفاً از هدر X-Connect-Code استفاده کنید.',
        'QUERY_CODE_NOT_ALLOWED'
      );
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaHeader = authHeader.toLowerCase().startsWith('tma ')
      ? authHeader.slice(4).trim()
      : '';
    const initData = (request.headers.get('X-Telegram-Init-Data') || '').trim() || tmaHeader;
    const clientToken = extractAuthToken(request);
    const connectCode = (request.headers.get('X-Connect-Code') || '').trim();
    const platformParam = (url.searchParams.get('platform') || '').trim().toLowerCase();
    const normalizedPlatform: 'android' | 'windows' | null =
      platformParam === 'android' || platformParam === 'windows' ? platformParam : null;

    let authSource: 'guest' | 'telegram_miniapp' | 'client_token' | 'connect_code' = 'guest';
    let user: UserRow | null = null;
    let sub: SubscriptionRow | null = null;
    let isNewUser = false;
    let telegramUsername: string | null = null;

    if (initData) {
      const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
      if (!verified.ok) {
        return errorResponse(
          verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
          verified.error,
          verified.code
        );
      }
      const ensured = await ensureMiniAppUserAndSubscription(env.DB, verified.data.user, env);
      user = ensured.user;
      sub = ensured.sub;
      isNewUser = ensured.isNewUser;
      telegramUsername = verified.data.user.username || null;
      authSource = 'telegram_miniapp';
      if (isNewUser && verified.data.startParam && user.telegram_id) {
        await creditReferralIfEligible(env.DB, {
          newUserId: user.id,
          newUserTelegramId: user.telegram_id,
          rawStartParam: verified.data.startParam,
        }).catch(() => undefined);
      }
    } else if (clientToken) {
      const found = await getSubscriptionWithUser(env.DB, clientToken);
      if (!found) {
        return errorResponse(401, 'توکن اشتراک معتبر نیست.', 'INVALID_TOKEN');
      }
      if (found.user.status !== 'active' || found.sub.status !== 'active') {
        return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال شده است.', 'ACCOUNT_SUSPENDED');
      }
      const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
      if (!revCheck.ok) {
        return errorResponse(revCheck.status, revCheck.error, revCheck.code);
      }
      user = found.user;
      sub = found.sub;
      authSource = 'client_token';
    } else if (connectCode) {
      const clientIp = extractClientIp(request);
      const rateLimitResp = await checkConnectCodeRateLimits(clientIp);
      if (rateLimitResp) {
        return rateLimitResp;
      }

      if (!isValidEightDigitConnectCode(connectCode)) {
        await recordInvalidConnectCodeAttempt(clientIp);
        return errorResponse(400, 'کد اتصال ۸ رقمی نامعتبر است.', 'INVALID_CONNECT_CODE');
      }
      const found = await getSubscriptionWithUserByConnectCode(env.DB, connectCode);
      if (!found) {
        await recordInvalidConnectCodeAttempt(clientIp);
        return errorResponse(401, 'کد اتصال معتبر نیست.', 'INVALID_CONNECT_CODE');
      }
      clearAuthFailures(clientIp);
      if (found.user.status !== 'active' || found.sub.status !== 'active') {
        return errorResponse(403, 'حساب کاربری یا اشتراک شما غیرفعال شده است.', 'ACCOUNT_SUSPENDED');
      }
      const revCheck = await assertDeviceSessionNotRevoked(env.DB, found.sub.id, request);
      if (!revCheck.ok) {
        return errorResponse(revCheck.status, revCheck.error, revCheck.code);
      }
      user = found.user;
      sub = found.sub;
      authSource = 'connect_code';
    }

    const { snapshot, source: snapshotSource } = await getOrBuildNodesSnapshot(env, request, ctx);

    const {
      baseReleaseUrl,
      baseDownloadUrl,
      androidUrl,
      windowsUrl,
      androidVersion,
      windowsVersion,
    } = await getCachedAppReleaseVersions(env.DB);
    const fallbackAppVersion =
      androidVersion !== '1.0.0' && androidVersion !== '0.0.40'
        ? androidVersion
        : windowsVersion !== '1.0.0' && windowsVersion !== '0.0.40'
        ? windowsVersion
        : '0.0.40';
    const appVersion =
      normalizedPlatform === 'android'
        ? androidVersion
        : normalizedPlatform === 'windows'
        ? windowsVersion
        : fallbackAppVersion;

    const windowsPortableZip = `${baseDownloadUrl}/SentraVPN-Windows-Portable-x64.zip`;
    const latestApp =
      normalizedPlatform === 'android'
        ? {
            platform: 'android' as const,
            version: androidVersion,
            download_url: androidUrl,
            release_url: baseReleaseUrl,
          }
        : normalizedPlatform === 'windows'
        ? {
            platform: 'windows' as const,
            version: windowsVersion,
            download_url: windowsUrl,
            portable_zip_url: windowsPortableZip,
            release_url: baseReleaseUrl,
          }
        : {
            platform: 'all' as const,
            version: fallbackAppVersion,
            download_url: baseReleaseUrl,
            release_url: baseReleaseUrl,
            android: {
              version: androidVersion,
              download_url: androidUrl,
            },
            windows: {
              version: windowsVersion,
              download_url: windowsUrl,
              portable_zip_url: windowsPortableZip,
            },
          };

    const caps = parseClientProtocolCapabilities(request);
    const isAuthenticated = Boolean(user && sub);
    const adminAccessBootstrap =
      authSource === 'telegram_miniapp' && user?.telegram_id
        ? await resolveAdminAccess(env, user.telegram_id, user)
        : { isAdmin: false, isSuperAdmin: false, permissions: [] as const };
    const canManageOutboundsBootstrap = hasAdminPermission(adminAccessBootstrap, 'outbounds');
    const accountRev = sub ? Number(sub.account_rev ?? 1) : 0;
    const bootstrapSubEpoch = snapshot.sub_v || (await getSubCacheEpochRedis(env).catch(() => 'v1'));
    const etag = isAuthenticated
      ? buildRevisionEtag([
          canManageOutboundsBootstrap ? 'adm' : 'usr',
          bootstrapSubEpoch,
          snapshot.nodes_rev,
          accountRev,
          appVersion,
          ...(caps.isRestricted && caps.canonicalKey ? [caps.canonicalKey] : []),
        ])
      : buildRevisionEtag([
          'pub',
          bootstrapSubEpoch,
          snapshot.nodes_rev,
          appVersion,
          ...(caps.isRestricted && caps.canonicalKey ? [caps.canonicalKey] : []),
        ]);
    const cacheControl = isAuthenticated
      ? 'private, max-age=60, must-revalidate'
      : 'public, max-age=60, must-revalidate';

    if (matchesWeakEtag(request.headers.get('If-None-Match'), etag)) {
      return buildNotModifiedResponse(etag, cacheControl);
    }

    let notice: string | null = null;
    if (env.SENTRA_KV) {
      try {
        const rawNotice = await env.SENTRA_KV.get('SENTRA_SYSTEM_NOTICE');
        if (typeof rawNotice === 'string' && rawNotice.trim()) {
          notice = rawNotice.trim();
        }
      } catch {
        notice = null;
      }
    }

    const githubRelease = await getLatestGithubRelease(env, ctx);
    const publicOrigin = resolvePublicWorkerOrigin(env);
    const latestReleasePayload = {
      version: githubRelease.version,
      published_at: githubRelease.publishedAt,
      release_url: githubRelease.releasePageUrl,
      release_notes: githubRelease.releaseNotes,
      is_fallback: githubRelease.isFallback,
      android_url: `${publicOrigin}/api/v1/download/android`,
      android_github_url: githubRelease.androidUrl,
      android_size_mb: githubRelease.androidSizeMb,
      android_filename: githubRelease.androidFilename,
      windows_url: `${publicOrigin}/api/v1/download/windows`,
      windows_github_url: githubRelease.windowsUrl,
      windows_size_mb: githubRelease.windowsSizeMb,
      windows_filename: githubRelease.windowsFilename,
    };

    const serversPayload = {
      online_nodes: snapshot.healthy_count,
      healthy_count: snapshot.healthy_count,
      countries_count: snapshot.countries_count,
      avg_ping_ms: Number(snapshot.avg_ping_ms || 0),
      has_active_gaming: snapshot.has_active_gaming,
      locations: snapshot.locations,
      checked_at: snapshot.updated_at,
    };
    const downloadsPayload = {
      latest_version: fallbackAppVersion,
      release_url: baseReleaseUrl,
      android_apk: androidUrl,
      android_version: androidVersion,
      windows_exe: windowsUrl,
      windows_version: windowsVersion,
      windows_portable_zip: windowsPortableZip,
    };

    const wgGamingEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);

    if (!user || !sub) {
      return jsonResponse(
        {
          success: true,
          auth_source: 'guest',
          wg_gaming_enabled: wgGamingEnabled,
          nodes_rev: snapshot.nodes_rev,
          healthy_count: snapshot.healthy_count,
          latest_app: latestApp,
          latest_release: latestReleasePayload,
          notice,
          account: null,
          sync: {
            nodes_rev: snapshot.nodes_rev,
            account_rev: null,
            app_version: appVersion,
            etag,
            snapshot_source: snapshotSource,
            updated_at: snapshot.updated_at,
          },
          servers: serversPayload,
          downloads: downloadsPayload,
        },
        200,
        {
          ETag: etag,
          'Cache-Control': cacheControl,
          'X-Sentra-Cache': snapshotSource.toUpperCase(),
          'X-Sentra-Sub-Version': bootstrapSubEpoch,
        }
      );
    }

    const planTier = resolvePlanTier(sub);
    const planLabel =
      planTier === 'flow_plus'
        ? 'Flow+'
        : planTier === 'pro'
        ? 'Pro'
        : 'Free';
    const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);
    const webUsedBytes = getEffectiveWebUsedBytes(sub);
    const downloadUsedBytes = getEffectiveDownloadUsedBytes(sub);
    const specialUsedBytes = getEffectiveSpecialUsedBytes(sub);
    const specialQuotaBytes =
      planTier === 'flow_plus'
        ? Math.max(Number(sub.special_quota_bytes || 0), 50 * GIB_BYTES)
        : planTier === 'pro'
        ? Math.max(Number(sub.special_quota_bytes || 0), 30 * GIB_BYTES)
        : Math.max(0, Number(sub.special_quota_bytes || 0));

    const isUnlimitedGeneral = planTier === 'pro' || planTier === 'flow_plus';
    const webLimitBytes = isUnlimitedGeneral ? 0 : freeQuotas.webQuotaBytes;
    const downloadLimitBytes = isUnlimitedGeneral ? 0 : freeQuotas.downloadQuotaBytes;
    const unifiedUsage = resolveUnifiedQuotaSnapshot(sub, freeQuotas);
    const tierSelection = selectSnapshotTierForPlan(snapshot, planTier);
    const botUsername = (env.BOT_USERNAME || 'SentraVPNBot').replace(/^@/, '').trim();
    const referralLink = user.telegram_id
      ? `https://t.me/${botUsername}?start=ref_${user.telegram_id}`
      : `https://t.me/${botUsername}`;

    const userPayload = {
      id: user.id,
      user_uuid: user.user_uuid,
      telegram_id: user.telegram_id ?? null,
      first_name: user.first_name,
      last_name: user.last_name || '',
      telegram_username: telegramUsername,
      username: user.username || null,
      email: user.email || null,
      has_password: Boolean(user.password_hash),
      role: user.role,
    };
    const trafficPayload = {
      total: {
        used_bytes: unifiedUsage.usedBytes,
        limit_bytes: unifiedUsage.quotaBytes,
        remaining_bytes: unifiedUsage.remainingBytes,
        quota_exceeded: unifiedUsage.quotaExceeded,
        unlimited: unifiedUsage.quotaBytes <= 0,
      },
      web: {
        used_bytes: webUsedBytes,
        limit_bytes: webLimitBytes,
        unlimited: isUnlimitedGeneral,
      },
      download: {
        used_bytes: downloadUsedBytes,
        limit_bytes: downloadLimitBytes,
        unlimited: isUnlimitedGeneral,
      },
      special: {
        used_bytes: specialUsedBytes,
        limit_bytes: specialQuotaBytes,
        unlimited: false,
      },
    };
    const gamingEntitlement = evaluateGamingDnsAccess(sub);
    const accountPayload = {
      account_rev: accountRev,
      tier: sub.tier,
      plan_tier: planTier,
      plan_type: gamingEntitlement.plan_type,
      gaming_trial_started_at: gamingEntitlement.gaming_trial_started_at,
      gaming_dns_expires_at: gamingEntitlement.gaming_dns_expires_at,
      plan_label: planLabel,
      status: sub.status,
      is_active: sub.status === 'active' && user.status === 'active',
      connect_code: sub.connect_code,
      expires_at: sub.expires_at,
      max_concurrent_devices: Number(sub.max_concurrent_devices || 2),
      has_used_special_trial: Number(sub.has_used_special_trial || 0) === 1,
      user: userPayload,
      usage: trafficPayload,
    };

    const bootstrapDevices = await listSubscriptionDevices(env.DB, sub.id).catch(() => []);
    const bootstrapResetCooldown = getDeviceResetCooldownStatus(
      sub.last_devices_reset_at ?? null,
      adminAccessBootstrap.isAdmin
    );

    return jsonResponse(
      {
        success: true,
        auth_source: authSource,
        is_new_user: isNewUser,
        wg_gaming_enabled: wgGamingEnabled,
        gaming_access: gamingEntitlement,
        nodes_rev: snapshot.nodes_rev,
        healthy_count: snapshot.healthy_count,
        latest_app: latestApp,
        latest_release: latestReleasePayload,
        notice,
        account: accountPayload,
        sync: {
          nodes_rev: snapshot.nodes_rev,
          account_rev: accountRev,
          app_version: appVersion,
          etag,
          snapshot_source: snapshotSource,
          updated_at: snapshot.updated_at,
        },
        user: userPayload,
        subscription: {
          tier: sub.tier,
          plan_tier: planTier,
          plan_type: gamingEntitlement.plan_type,
          gaming_trial_started_at: gamingEntitlement.gaming_trial_started_at,
          gaming_dns_expires_at: gamingEntitlement.gaming_dns_expires_at,
          plan_label: planLabel,
          status: sub.status,
          connect_code: sub.connect_code,
          account_rev: accountRev,
          used_bytes: unifiedUsage.usedBytes,
          quota_bytes: unifiedUsage.quotaBytes,
          remaining_bytes: unifiedUsage.remainingBytes,
          quota_exceeded: unifiedUsage.quotaExceeded,
          expires_at: sub.expires_at,
          max_concurrent_devices: Number(sub.max_concurrent_devices || 2),
          has_used_special_trial: Number(sub.has_used_special_trial || 0) === 1,
        },
        devices: {
          max_concurrent_devices: Number(sub.max_concurrent_devices || 2),
          active_count: bootstrapDevices.length,
          items: bootstrapDevices,
          can_reset: bootstrapResetCooldown.canReset,
          reset_cooldown_remaining_seconds: bootstrapResetCooldown.cooldownRemainingSeconds,
          next_reset_at: bootstrapResetCooldown.nextAllowedAt,
          last_reset_at: bootstrapResetCooldown.lastResetAt,
        },
        traffic: trafficPayload,
        servers: serversPayload,
        nodes_snapshot: (() => {
          const filteredSnapshotNodes = caps.isRestricted
            ? filterCompatibleProtocols(tierSelection.bundle.nodes, caps.allowedProtocols)
            : tierSelection.bundle.nodes;
          const filteredSingboxConfig = caps.isRestricted
            ? filterSingboxConfigByProtocols(
                tierSelection.bundle.singbox_config,
                caps.allowedProtocols
              ) || tierSelection.bundle.singbox_config
            : tierSelection.bundle.singbox_config;
          return {
            nodes_rev: snapshot.nodes_rev,
            updated_at: snapshot.updated_at,
            tier: tierSelection.tierKey,
            node_count: filteredSnapshotNodes.length,
            nodes: filteredSnapshotNodes,
            singbox_config: filteredSingboxConfig,
          };
        })(),
        downloads: downloadsPayload,
        referral: {
          bot_username: botUsername,
          invite_link: referralLink,
          referral_count: Number(user.referral_count || 0),
          referral_bonus_days: Number(user.referral_bonus_days || 0),
        },
        admin: {
          is_admin: adminAccessBootstrap.isAdmin,
          is_super_admin: adminAccessBootstrap.isSuperAdmin,
          can_manage_outbounds: canManageOutboundsBootstrap,
        },
      },
      200,
      {
        ETag: etag,
        'Cache-Control': cacheControl,
        'X-Sentra-Cache': snapshotSource.toUpperCase(),
      }
    );
  }

  // 21. Telegram Mini App Authenticated Profile & Live Status (POST /api/v1/miniapp/me)
  if (method === 'POST' && path === '/api/v1/miniapp/me') {
    let body: Record<string, unknown> = {};
    try {
      const rawText = await request.text();
      if (rawText.trim()) {
        body = JSON.parse(rawText) as Record<string, unknown>;
      }
    } catch {
      return errorResponse(400, 'بدنه JSON درخواست مینی‌اپ معتبر نیست.', 'INVALID_JSON');
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaToken = authHeader.toLowerCase().startsWith('tma ')
      ? authHeader.slice(4).trim()
      : '';
    const initData =
      (request.headers.get('X-Telegram-Init-Data') || '').trim() ||
      tmaToken ||
      String(body.initData || body.init_data || '').trim();

    const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
    if (!verified.ok) {
      return errorResponse(
        verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
        verified.error,
        verified.code
      );
    }

    const tgUser = verified.data.user;
    const { user, sub, isNewUser } = await ensureMiniAppUserAndSubscription(env.DB, tgUser, env);
    if (isNewUser && verified.data.startParam) {
      await creditReferralIfEligible(env.DB, {
        newUserId: user.id,
        newUserTelegramId: tgUser.id,
        rawStartParam: verified.data.startParam,
      }).catch(() => undefined);
    }
    const planTier = resolvePlanTier(sub);
    const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);
    const activePool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV, undefined, env);
    const validPings = activePool.donated
      .map((d) => Number(d.latency_ms))
      .filter((ms) => Number.isFinite(ms) && ms > 0 && ms < 9999);
    const avgPingMs =
      validPings.length > 0
        ? Math.round(validPings.reduce((acc, ms) => acc + ms, 0) / validPings.length)
        : 0;

    const webUsedBytes = Math.max(
      Number(sub.web_used_bytes || 0),
      Math.round(Number(sub.web_browsing_used_mb || 0) * MIB_BYTES)
    );
    const downloadUsedBytes = Math.max(
      Number(sub.download_used_bytes || 0),
      Math.round(Number(sub.download_used_mb || 0) * MIB_BYTES)
    );
    const specialUsedBytes = Math.max(
      Number(sub.special_used_bytes || 0),
      Math.round(Number(sub.static_ip_used_mb || 0) * MIB_BYTES)
    );
    const specialQuotaBytes =
      planTier === 'flow_plus'
        ? Math.max(Number(sub.special_quota_bytes || 0), 50 * GIB_BYTES)
        : planTier === 'pro'
        ? Math.max(Number(sub.special_quota_bytes || 0), 30 * GIB_BYTES)
        : Math.max(0, Number(sub.special_quota_bytes || 0));

    const isUnlimitedGeneral = planTier === 'pro' || planTier === 'flow_plus';
    const webLimitBytes = isUnlimitedGeneral ? 0 : freeQuotas.webQuotaBytes;
    const downloadLimitBytes = isUnlimitedGeneral ? 0 : freeQuotas.downloadQuotaBytes;
    const unifiedUsage = resolveUnifiedQuotaSnapshot(sub, freeQuotas);

    // Fetch latest release download URLs (with illidan904/SentraVpn fallback)
    const baseReleaseUrl = 'https://github.com/illidan904/SentraVpn/releases/latest';
    const baseDownloadUrl = `${baseReleaseUrl}/download`;
    let androidUrl = `${baseDownloadUrl}/SentraVPN-Android-Universal.apk`;
    let windowsUrl = `${baseDownloadUrl}/SentraVPN-Windows-Setup-x64.exe`;
    let androidVersion = 'latest';
    let windowsVersion = 'latest';
    try {
      const relRows = await env.DB.prepare(
        'SELECT platform, version, github_url FROM app_release_files'
      ).all<{ platform: string; version: string; github_url: string }>();
      for (const r of relRows.results || []) {
        if (r.platform === 'android') {
          if (r.github_url) androidUrl = r.github_url;
          if (r.version) androidVersion = r.version;
        } else if (r.platform === 'windows') {
          if (r.github_url) windowsUrl = r.github_url;
          if (r.version) windowsVersion = r.version;
        }
      }
    } catch {
      // Fallback defaults already set
    }

    const botUsername = (env.BOT_USERNAME || 'SentraVPNBot').replace(/^@/, '').trim();
    const referralLink = `https://t.me/${botUsername}?start=ref_${tgUser.id}`;

    const adminAccessMe = await resolveAdminAccess(env, tgUser.id, user);
    const miniAppDevices = await listSubscriptionDevices(env.DB, sub.id).catch(() => []);
    const miniAppResetStatus = getDeviceResetCooldownStatus(
      sub.last_devices_reset_at ?? null,
      adminAccessMe.isAdmin
    );

    return jsonResponse({
      success: true,
      is_new_user: isNewUser,
      admin: {
        is_admin: adminAccessMe.isAdmin,
        is_super_admin: adminAccessMe.isSuperAdmin,
        can_manage_outbounds: hasAdminPermission(adminAccessMe, 'outbounds'),
      },
      user: {
        telegram_id: tgUser.id,
        first_name: tgUser.first_name || user.first_name,
        last_name: tgUser.last_name || user.last_name || '',
        telegram_username: tgUser.username || null,
        username: user.username || null,
        email: user.email || null,
        has_password: Boolean(user.password_hash),
        role: user.role,
      },
      subscription: {
        plan_tier: planTier,
        plan_label:
          planTier === 'flow_plus'
            ? 'Flow+'
            : planTier === 'pro'
            ? 'Pro'
            : 'Free',
        status: sub.status,
        connect_code: sub.connect_code,
        used_bytes: unifiedUsage.usedBytes,
        quota_bytes: unifiedUsage.quotaBytes,
        remaining_bytes: unifiedUsage.remainingBytes,
        quota_exceeded: unifiedUsage.quotaExceeded,
        expires_at: sub.expires_at,
        max_concurrent_devices: Number(sub.max_concurrent_devices || 2),
        has_used_special_trial: Number(sub.has_used_special_trial || 0) === 1,
      },
      devices: {
        max_concurrent_devices: Number(sub.max_concurrent_devices || 2),
        active_count: miniAppDevices.length,
        items: miniAppDevices,
        can_reset: miniAppResetStatus.canReset,
        reset_cooldown_remaining_seconds: miniAppResetStatus.cooldownRemainingSeconds,
        next_reset_at: miniAppResetStatus.nextAllowedAt,
        last_reset_at: miniAppResetStatus.lastResetAt,
      },
      traffic: {
        total: {
          used_bytes: unifiedUsage.usedBytes,
          limit_bytes: unifiedUsage.quotaBytes,
          remaining_bytes: unifiedUsage.remainingBytes,
          quota_exceeded: unifiedUsage.quotaExceeded,
          unlimited: unifiedUsage.quotaBytes <= 0,
        },
        web: {
          used_bytes: webUsedBytes,
          limit_bytes: webLimitBytes,
          unlimited: isUnlimitedGeneral,
        },
        download: {
          used_bytes: downloadUsedBytes,
          limit_bytes: downloadLimitBytes,
          unlimited: isUnlimitedGeneral,
        },
        special: {
          used_bytes: specialUsedBytes,
          limit_bytes: specialQuotaBytes,
          unlimited: false,
        },
      },
      servers: {
        online_nodes: activePool.donated.length + activePool.core.length,
        countries_count: activePool.locations.length,
        avg_ping_ms: avgPingMs,
        checked_at: new Date().toISOString(),
      },
      downloads: {
        release_url: baseReleaseUrl,
        android_apk: androidUrl,
        android_version: androidVersion,
        windows_exe: windowsUrl,
        windows_version: windowsVersion,
        windows_portable_zip: `${baseDownloadUrl}/SentraVPN-Windows-Portable-x64.zip`,
      },
      latest_release: await (async () => {
        const gh = await getLatestGithubRelease(env, ctx);
        const pubOrigin = resolvePublicWorkerOrigin(env);
        return {
          version: gh.version,
          published_at: gh.publishedAt,
          release_url: gh.releasePageUrl,
          release_notes: gh.releaseNotes,
          is_fallback: gh.isFallback,
          android_url: `${pubOrigin}/api/v1/download/android`,
          android_github_url: gh.androidUrl,
          android_size_mb: gh.androidSizeMb,
          android_filename: gh.androidFilename,
          windows_url: `${pubOrigin}/api/v1/download/windows`,
          windows_github_url: gh.windowsUrl,
          windows_size_mb: gh.windowsSizeMb,
          windows_filename: gh.windowsFilename,
        };
      })(),
      referral: {
        bot_username: botUsername,
        invite_link: referralLink,
        referral_count: Number(user.referral_count || 0),
        referral_bonus_days: Number(user.referral_bonus_days || 0),
      },
    });
  }

  // 21a. Telegram Mini App Device Slot Reset (POST /api/v1/miniapp/devices/reset)
  // Enforces 24h cooldown for regular users; unlimited resets for verified Admins.
  if (method === 'POST' && path === '/api/v1/miniapp/devices/reset') {
    const rate = checkPublicIpRateLimit('miniapp_device_reset', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌ها بیش از حد مجاز است. لطفاً کمی بعد دوباره تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      const rawText = await request.text();
      if (rawText.trim()) {
        body = JSON.parse(rawText) as Record<string, unknown>;
      }
    } catch {
      return errorResponse(400, 'بدنه JSON معتبر نیست.', 'INVALID_JSON');
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaToken = authHeader.toLowerCase().startsWith('tma ')
      ? authHeader.slice(4).trim()
      : '';
    const initData =
      (request.headers.get('X-Telegram-Init-Data') || '').trim() ||
      tmaToken ||
      String(body.initData || body.init_data || '').trim();

    const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
    if (!verified.ok) {
      return errorResponse(
        verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
        verified.error,
        verified.code
      );
    }

    const tgUser = verified.data.user;
    const { user, sub } = await ensureMiniAppUserAndSubscription(env.DB, tgUser, env);
    const adminAccess = await resolveAdminAccess(env, tgUser.id, user);

    let targetSub: Pick<SubscriptionRow, 'id' | 'last_devices_reset_at'> = sub;
    const requestedSubId = Number(body.target_subscription_id);
    if (
      body.target_subscription_id !== undefined &&
      body.target_subscription_id !== null &&
      String(body.target_subscription_id).trim() !== ''
    ) {
      if (!Number.isSafeInteger(requestedSubId) || requestedSubId <= 0) {
        return errorResponse(400, 'شناسه اشتراک نامعتبر است.', 'INVALID_SUBSCRIPTION_ID');
      }
      if (requestedSubId !== sub.id) {
        if (!adminAccess.isAdmin || !hasAdminPermission(adminAccess, 'users')) {
          return errorResponse(403, 'دسترسی غیرمجاز به اشتراک کاربر دیگر.', 'FORBIDDEN');
        }
        const foundTarget = await env.DB.prepare(
          'SELECT id, last_devices_reset_at FROM subscriptions WHERE id = ? LIMIT 1'
        )
          .bind(requestedSubId)
          .first<Pick<SubscriptionRow, 'id' | 'last_devices_reset_at'>>();
        if (!foundTarget) {
          return errorResponse(404, 'اشتراک موردنظر یافت نشد.', 'SUBSCRIPTION_NOT_FOUND');
        }
        targetSub = foundTarget;
      }
    }

    const resetResult = await resetSubscriptionDevices(env.DB, targetSub, {
      isAdmin: adminAccess.isAdmin,
    });

    if (!resetResult.ok) {
      const remainingText = formatCooldownRemainingPersian(resetResult.cooldownRemainingSeconds);
      return jsonResponse(
        {
          success: false,
          code: 'RESET_COOLDOWN_ACTIVE',
          error: `امکان بازنشانی دستگاه‌ها هر ۲۴ ساعت یک‌بار وجود دارد. زمان باقی‌مانده: ${remainingText}`,
          message: `امکان بازنشانی دستگاه‌ها هر ۲۴ ساعت یک‌بار وجود دارد. زمان باقی‌مانده: ${remainingText}`,
          can_reset: false,
          cooldown_remaining_seconds: resetResult.cooldownRemainingSeconds,
          next_reset_at: resetResult.nextAllowedAt,
        },
        429
      );
    }

    return jsonResponse({
      success: true,
      removed_count: resetResult.removedCount,
      is_admin_bypass: adminAccess.isAdmin,
      can_reset: resetResult.canReset,
      cooldown_remaining_seconds: resetResult.cooldownRemainingSeconds,
      next_reset_at: resetResult.nextAllowedAt,
      message:
        resetResult.removedCount > 0
          ? `✅ ${resetResult.removedCount} دستگاه ثبت‌شده با موفقیت پاک‌سازی شد. اکنون می‌توانید مجدداً متصل شوید.`
          : '✅ لیست دستگاه‌های متصل هم‌اکنون خالی است و آماده اتصال جدید است.',
    });
  }

  // 21b. Telegram Mini App Admin Node & Subscription Import (POST /api/v1/miniapp/admin/nodes/import)
  // Supports both strict mode and unconditional mode (`bypass_conditions: true`) as well as
  // Pasargad / Marzban / X-UI / Hiddify subscription links on non-standard ports (e.g. :2096).
  if (method === 'POST' && path === '/api/v1/miniapp/admin/nodes/import') {
    const rate = checkPublicIpRateLimit('miniapp_admin_import', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد درخواست‌ها بیش از حد مجاز است. لطفاً کمی بعد دوباره تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown>;
    try {
      const rawBody = await request.text();
      if (rawBody.length > 512 * 1024) {
        return errorResponse(413, 'حجم ورودی بیش از حد مجاز (512KB) است.', 'PAYLOAD_TOO_LARGE');
      }
      body = (rawBody.trim() ? JSON.parse(rawBody) : {}) as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'بدنه JSON درخواست معتبر نیست.', 'INVALID_JSON');
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaToken = authHeader.toLowerCase().startsWith('tma ')
      ? authHeader.slice(4).trim()
      : '';
    const initData =
      (request.headers.get('X-Telegram-Init-Data') || '').trim() ||
      tmaToken ||
      String(body.initData || body.init_data || '').trim();

    const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
    if (!verified.ok) {
      return errorResponse(
        verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
        verified.error,
        verified.code
      );
    }

    const { user } = await ensureMiniAppUserAndSubscription(env.DB, verified.data.user, env);
    const adminAccess = await resolveAdminAccess(env, verified.data.user.id, user);
    if (!hasAdminPermission(adminAccess, 'outbounds')) {
      return errorResponse(
        403,
        'دسترسی غیرمجاز: شما مجوز مدیریت نودها (outbounds) را ندارید.',
        'FORBIDDEN_ADMIN_ONLY'
      );
    }

    const rawInput = String(body.input ?? body.payload ?? '').trim();
    if (!rawInput) {
      return errorResponse(400, 'ورودی نود یا لینک سابسکریپشن خالی است.', 'EMPTY_INPUT');
    }

    const bypassConditions = body.bypass_conditions === true || Number(body.bypass_conditions) === 1;
    const rawAllocation = String(body.allocation_mode || 'all').trim().toLowerCase();
    const allocationMode = ['free_only', 'gaming_only', 'static_only', 'all', 'auto', 'both'].includes(
      rawAllocation
    )
      ? rawAllocation
      : 'all';

    const allowWeb = ['free_only', 'both', 'all', 'auto', 'web_browsing'].includes(allocationMode) ? 1 : 0;
    const allowDownload = ['free_only', 'both', 'all', 'auto', 'download'].includes(allocationMode) ? 1 : 0;
    const allowGaming = ['gaming_only', 'all', 'gaming'].includes(allocationMode) ? 1 : 0;
    const allowStatic = ['static_only', 'both', 'all', 'static_ip'].includes(allocationMode) ? 1 : 0;
    const assignedTier =
      allocationMode === 'gaming_only'
        ? 'gaming'
        : allocationMode === 'static_only'
        ? 'static_ip'
        : 'web_browsing';

    await ensureSchemaColumns(env.DB);

    let parsedNodes: ParsedProxy[] = [];
    let skipped = 0;
    let rejectionReasons: string[] = [];
    let detectedFormat = 'single';
    let subscriptionSaved = false;
    let subUrlSaved: string | null = null;

    const isSingleHttpUrl =
      /^https?:\/\/\S+$/i.test(rawInput) && !rawInput.includes('\n') && !rawInput.includes('\r');

    if (isSingleHttpUrl) {
      const fetchDiag = await fetchAndParseSubscriptionUrl(rawInput, { bypassConditions });
      if (!fetchDiag.ok) {
        return jsonResponse(
          {
            success: false,
            code: (fetchDiag.errorCategory ?? 'subscription_fetch_failed').toUpperCase(),
            error: fetchDiag.errorSummary ?? 'خطا در دریافت یا پردازش لینک سابسکریپشن.',
            diagnostics: {
              http_status: fetchDiag.httpStatus,
              error_category: fetchDiag.errorCategory ?? null,
              detected_format: fetchDiag.detectedFormat,
              payload_snippet: fetchDiag.payloadSnippet || null,
              skipped: fetchDiag.skipped,
              rejection_reasons: fetchDiag.rejectionReasons.slice(0, 5),
            },
          },
          422
        );
      }

      parsedNodes = fetchDiag.nodes;
      skipped = fetchDiag.skipped;
      rejectionReasons = fetchDiag.rejectionReasons;
      detectedFormat = fetchDiag.detectedFormat;
      subUrlSaved = fetchDiag.url;
    } else {
      // Single URI / single sing-box JSON outbound vs multi-line / full config / Clash YAML
      const isSingleLine = !rawInput.includes('\n') && !rawInput.includes('\r');
      let parsedSingle = false;
      if (isSingleLine && !rawInput.startsWith('[')) {
        let trySingle = true;
        if (rawInput.startsWith('{') && rawInput.endsWith('}')) {
          try {
            const obj = JSON.parse(rawInput) as Record<string, unknown>;
            if (Array.isArray(obj.outbounds) || typeof obj.protocol === 'string') {
              trySingle = false;
            }
          } catch {
            // Fall through so parseOutboundInput reports malformed JSON
          }
        }
        if (trySingle) {
          try {
            const one = await parseOutboundInput(rawInput, { bypassConditions });
            parsedNodes = [one];
            detectedFormat = rawInput.startsWith('{') ? 'singbox_json' : 'uri_single';
            parsedSingle = true;
          } catch (err) {
            return errorResponse(
              400,
              err instanceof Error ? err.message : 'ساختار نود نامعتبر است.',
              'INVALID_OUTBOUND'
            );
          }
        }
      }

      if (!parsedSingle) {
        const multi = await parseSubscriptionPayload(rawInput, { bypassConditions });
        parsedNodes = multi.nodes;
        skipped = multi.skipped;
        rejectionReasons = multi.rejectionReasons;
        detectedFormat = multi.detectedFormat;
        if (parsedNodes.length === 0) {
          return jsonResponse(
            {
              success: false,
              code: 'NO_VALID_NODES',
              error:
                multi.rejectionReasons[0] ||
                'هیچ نود معتبری در ورودی ارسال‌شده شناسایی نشد.',
              diagnostics: {
                detected_format: multi.detectedFormat,
                skipped: multi.skipped,
                rejection_reasons: multi.rejectionReasons.slice(0, 5),
              },
            },
            400
          );
        }
      }
    }

    const limited = parsedNodes.slice(0, 100);
    const allFps = Array.from(new Set(limited.map((n) => n.fingerprint_sha256).filter(Boolean)));
    const existingFps = new Set<string>();
    if (allFps.length > 0) {
      const lookupStmts: D1PreparedStatement[] = [];
      for (let i = 0; i < allFps.length; i += 50) {
        const chunk = allFps.slice(i, i + 50);
        const placeholders = chunk.map(() => '?').join(', ');
        lookupStmts.push(
          env.DB.prepare(
            `SELECT fingerprint_sha256 FROM donated_outbounds WHERE fingerprint_sha256 IN (${placeholders})`
          ).bind(...chunk)
        );
      }
      const lookupRes = await executeD1Batch<{ fingerprint_sha256: string }>(env.DB, lookupStmts);
      for (const r of lookupRes) {
        for (const row of r.results || []) {
          if (row.fingerprint_sha256) existingFps.add(String(row.fingerprint_sha256));
        }
      }
    }

    const insertSql = `INSERT INTO donated_outbounds (
         donor_user_id, tag, protocol, server_address, server_port, config_json,
         compiled_outbound_json, validation_error,
         latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
         raw_link, fingerprint_sha256, is_official, label, country_code, country_name,
         allow_web, allow_download, allow_gaming, allow_static_ip, allocation_mode,
         bypass_conditions, last_online_at, last_checked_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, 'active', 0, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`;

    const insertStmts: D1PreparedStatement[] = [];
    let duplicates = 0;
    for (const parsed of limited) {
      if (existingFps.has(parsed.fingerprint_sha256)) {
        duplicates += 1;
        continue;
      }
      existingFps.add(parsed.fingerprint_sha256);
      insertStmts.push(
        env.DB.prepare(insertSql).bind(
          null,
          parsed.tag,
          parsed.protocol,
          parsed.server_address,
          parsed.server_port,
          parsed.compiled_outbound_json,
          parsed.compiled_outbound_json,
          80,
          15.0,
          assignedTier,
          100,
          parsed.raw_link,
          parsed.fingerprint_sha256,
          parsed.tag,
          parsed.country_code,
          parsed.country_name,
          allowWeb,
          allowDownload,
          allowGaming,
          allowStatic,
          allocationMode,
          bypassConditions ? 1 : 0
        )
      );
    }

    if (insertStmts.length > 0) {
      await executeD1Batch(env.DB, insertStmts);
    }

    if (subUrlSaved) {
      const subCategory =
        allocationMode === 'gaming_only'
          ? 'gaming'
          : allocationMode === 'static_only'
          ? 'static_ip'
          : 'web_browsing';
      const subTag =
        typeof body.tag === 'string' && body.tag.trim()
          ? body.tag.trim().slice(0, 64)
          : bypassConditions
          ? `MiniApp Bypass (${subCategory})`
          : `MiniApp (${subCategory})`;
      await env.DB.prepare(
        `INSERT INTO subscription_sources (
           category, sub_url, tag, submitted_by_user_id, status,
           total_nodes, healthy_nodes, bypass_conditions, last_sync_at
         ) VALUES (?, ?, ?, NULL, 'active', ?, ?, ?, CURRENT_TIMESTAMP)`
      )
        .bind(
          subCategory,
          subUrlSaved,
          subTag,
          parsedNodes.length,
          insertStmts.length,
          bypassConditions ? 1 : 0
        )
        .run();
      subscriptionSaved = true;
    }

    if (insertStmts.length > 0 || subscriptionSaved) {
      await invalidateNodesCache(env.DB, env.SENTRA_KV, request, env);
      await invalidateEdgeNodesCache(request);
      await rebuildNodesSnapshot(env, request);
    }

    return jsonResponse({
      success: true,
      bypass_conditions: bypassConditions,
      allocation_mode: allocationMode,
      detected_format: detectedFormat,
      total_parsed: parsedNodes.length,
      added: insertStmts.length,
      duplicates,
      skipped,
      subscription_saved: subscriptionSaved,
      rejection_reasons: rejectionReasons.slice(0, 5),
      message:
        insertStmts.length > 0
          ? `✅ ${insertStmts.length} نود با موفقیت${bypassConditions ? ' (حالت بدون شرایط)' : ''} ثبت شد.`
          : `ℹ️ همه نودهای یافت‌شده (${duplicates} مورد) قبلاً در سیستم ثبت شده بودند.`,
    });
  }

  // 22. Telegram Mini App Unified Web/App Credentials Update (POST /api/v1/miniapp/credentials)
  if (method === 'POST' && path === '/api/v1/miniapp/credentials') {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return errorResponse(400, 'بدنه JSON معتبر نیست.', 'INVALID_JSON');
    }

    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaToken = authHeader.toLowerCase().startsWith('tma ')
      ? authHeader.slice(4).trim()
      : '';
    const initData =
      (request.headers.get('X-Telegram-Init-Data') || '').trim() ||
      tmaToken ||
      String(body.initData || body.init_data || '').trim();

    const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
    if (!verified.ok) {
      return errorResponse(
        verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
        verified.error,
        verified.code
      );
    }

    const usernameCheck = validateUnifiedUsername(String(body.username || ''));
    if (!usernameCheck.ok) {
      return errorResponse(400, usernameCheck.error, 'INVALID_USERNAME');
    }

    const password = String(body.password || '');
    const passwordCheck = validateUnifiedPassword(password);
    if (!passwordCheck.ok) {
      return errorResponse(400, passwordCheck.error, 'INVALID_PASSWORD');
    }

    const confirmPassword = String(body.confirm_password ?? body.confirmPassword ?? '');
    if (confirmPassword !== password) {
      return errorResponse(400, 'رمز عبور و تکرار آن با یکدیگر مطابقت ندارند.', 'PASSWORD_MISMATCH');
    }

    const emailCheck = validateOptionalEmail(
      typeof body.email === 'string' ? body.email : undefined
    );
    if (!emailCheck.ok) {
      return errorResponse(400, emailCheck.error, 'INVALID_EMAIL');
    }

    const { user, sub } = await ensureMiniAppUserAndSubscription(env.DB, verified.data.user, env);

    const conflict = await env.DB.prepare(
      'SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1'
    )
      .bind(usernameCheck.username, user.id)
      .first<{ id: number }>();

    if (conflict) {
      return errorResponse(
        409,
        'این نام کاربری قبلاً توسط کاربر دیگری ثبت شده است.',
        'USERNAME_TAKEN'
      );
    }

    const passwordHash = await hashPassword(password);
    await env.DB.prepare(
      `UPDATE users
       SET username = ?,
           password_hash = ?,
           email = COALESCE(?, email),
           updated_at = CURRENT_TIMESTAMP
       WHERE id = ?`
    )
      .bind(usernameCheck.username, passwordHash, emailCheck.email, user.id)
      .run();

    const nextAccountRev = await bumpSubscriptionAccountRev(env.DB, sub.id);

    return jsonResponse({
      success: true,
      message: 'نام کاربری و رمز عبور شما با موفقیت ذخیره شد. اکنون می‌توانید در اپلیکیشن نیز وارد شوید.',
      username: usernameCheck.username,
      email: emailCheck.email ?? user.email ?? null,
      has_password: true,
      account_rev: nextAccountRev,
    });
  }

  // 23. Unified License Key Redemption (POST /api/v1/license/redeem) for Mini App & Sentra Client
  if (method === 'POST' && path === '/api/v1/license/redeem') {
    const rate = checkPublicIpRateLimit('license_redeem', extractClientIp(request));
    if (!rate.allowed) {
      return jsonResponse(
        {
          success: false,
          code: 'RATE_LIMITED',
          error: 'تعداد تلاش‌ها بیش از حد مجاز است. لطفاً کمی بعد دوباره تلاش کنید.',
        },
        429,
        { 'Retry-After': String(rate.retryAfterSec) }
      );
    }

    let body: Record<string, unknown> = {};
    try {
      const rawText = await request.text();
      if (rawText.trim()) {
        body = JSON.parse(rawText) as Record<string, unknown>;
      }
    } catch {
      return errorResponse(400, 'بدنه JSON معتبر نیست.', 'INVALID_JSON');
    }

    const rawKey = String(body.license_key || body.licenseKey || body.key || '').trim();
    if (!rawKey) {
      return errorResponse(400, 'لطفاً کد لایسنس را وارد کنید.', 'MISSING_LICENSE_KEY');
    }

    let userId: number | null = null;
    const authHeader = (request.headers.get('Authorization') || '').trim();
    const tmaToken = authHeader.toLowerCase().startsWith('tma ') ? authHeader.slice(4).trim() : '';
    const initData =
      (request.headers.get('X-Telegram-Init-Data') || '').trim() ||
      tmaToken ||
      String(body.initData || body.init_data || '').trim();

    if (initData) {
      const verified = await verifyTelegramInitData(initData, env.TELEGRAM_BOT_TOKEN || '');
      if (!verified.ok) {
        return errorResponse(
          verified.code === 'BOT_TOKEN_NOT_CONFIGURED' ? 503 : 401,
          verified.error,
          verified.code
        );
      }
      const ensured = await ensureMiniAppUserAndSubscription(env.DB, verified.data.user, env);
      userId = ensured.user.id;
    } else {
      const token = extractAuthToken(request);
      if (!token) {
        return errorResponse(401, 'احراز هویت برای فعال‌سازی لایسنس الزامی است.', 'UNAUTHORIZED');
      }
      const found = await getSubscriptionWithUser(env.DB, token);
      if (!found) {
        return errorResponse(401, 'نشست کاربری معتبر نیست یا منقضی شده است.', 'INVALID_TOKEN');
      }
      if (found.user.status !== 'active') {
        return errorResponse(403, 'حساب کاربری شما غیرفعال است.', 'USER_DISABLED');
      }
      userId = found.user.id;
    }

    const redeemed = await redeemLicenseKeyAtomic(env.DB, rawKey, userId);
    if (!redeemed.ok) {
      return errorResponse(400, redeemed.error, 'LICENSE_REDEEM_FAILED');
    }

    return jsonResponse({
      success: true,
      license_key: redeemed.license.license_key,
      plan_tier: redeemed.license.plan_tier,
      plan_label: redeemed.planLabel,
      duration_days: redeemed.license.duration_days,
      expires_at: redeemed.expiresAt,
      account_rev: redeemed.accountRev,
      message: `کد لایسنس با موفقیت فعال شد و پلن ${redeemed.planLabel} به‌مدت ${redeemed.license.duration_days} روز روی حساب شما ثبت گردید.`,
    });
  }

  return errorResponse(404, 'مسیر درخواستی یافت نشد.', 'NOT_FOUND');
}
