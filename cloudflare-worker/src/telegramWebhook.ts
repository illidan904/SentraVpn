import {
  auditOutboundSecurity,
  fetchAndParseSubscriptionUrl,
  parseOutboundInput,
  parseSubscriptionPayload,
} from './outboundAnalyzer.ts';
import {
  hashPassword,
  normalizeLoginIdentifier,
  validateUnifiedPassword,
  validateUnifiedUsername,
  verifyPassword,
} from './auth.ts';
import {
  constantTimeEquals,
  generateNumericCode,
  generateSubscriptionToken,
  generateUniqueConnectCode,
  sha256Hex,
  validateExternalHttpsUrl,
  validateUserSubmittedSublink,
} from './security.ts';
import {
  canPlanAccessIosExportTier,
  compileIosTierExportConfig,
  getIosExportTierMeta,
  normalizeIosExportTier,
  resolvePlanTier,
} from './singboxCompiler.ts';
import {
  attachTopicToSupportSession,
  buildReferralDeepLink,
  buildSupportTopicTitle,
  bumpSubscriptionAccountRev,
  closeSupportSession,
  creditReferralIfEligible,
  ensureSchemaColumns,
  ensureUserReferralCode,
  getOpenSupportSessionByTopic,
  getOpenSupportSessionByUser,
  recordSupportSessionActivity,
  REFERRAL_BONUS_DAYS,
  SUPPORT_TOPIC_ESCALATION_THRESHOLD,
  type SupportSessionRow,
} from './supportSessions.ts';
import {
  formatCooldownRemainingPersian,
  listSubscriptionDevices,
  registerOrUpdateDeviceSession,
  resetSubscriptionDevices,
  revokeDeviceSessionById,
  type DeviceSessionSummary,
} from './deviceSessions.ts';
import { invalidateEdgeVersionCache } from './edgeCache.ts';
import { buildStaticFreeShardUrls } from './openBridge.ts';
import { rebuildNodesSnapshot } from './snapshot.ts';
import { flushNodeAndSubCachesUpstash } from './upstash.ts';
import { provisionFreeWarpAccount } from './warpProvisioner.ts';
import {
  GAMING_DNS_PLAN_DURATION_DAYS,
  GAMING_DNS_PLAN_PRICE_TOMAN,
  addWgGamingNode,
  isWgGamingEnabled,
  listWgGamingNodes,
  parseWgNodeAdminInput,
  removeWgGamingNode,
  setWgGamingEnabled,
  toggleWgGamingNodeActive,
} from './gamingAccess.ts';
import {
  UNIFIED_PRO_LABEL_FA,
  UNIFIED_PRO_PLAN_PRICE_TOMAN,
  buildSafeDownloadFilename,
  buildWireguardGamingConf,
  isActivePaidSubscription,
  listActiveOpenVpnConfigs,
  resolveOpenVpnFileContent,
} from './paidAccess.ts';
import {
  GAMING_WG_QUOTA_BYTES,
  STATIC_IP_QUOTA_BYTES,
  STRICT_MAX_DEVICES,
  UNIFIED_1M_DURATION_DAYS,
  UNIFIED_1M_PRICE_TOMAN,
  UNIFIED_3M_DURATION_DAYS,
  UNIFIED_3M_PRICE_TOMAN,
  UNIFIED_PLAN_DISPLAY_FA,
  resolveDualQuotaSnapshot,
  resolveStrictMaxDevices,
  resolveUnifiedBillingDurationDays,
} from './unifiedPlan.ts';
import {
  ADMIN_PERMISSION_LABELS,
  ADMIN_PERMISSIONS,
  applyDiscountToman,
  applyDonatedOutboundTierAction,
  buildDonatedOutboundGroupReport,
  consumePromoCodeAtomic,
  createLicenseKeys,
  createPromoCode,
  getBotAdmin,
  getSuperAdminTelegramIds,
  hasAdminPermission,
  isEnvSuperAdmin,
  listBotAdmins,
  listRecentPromoCodes,
  parseCustomSubGrantInput,
  parseLicenseParamsInput,
  parsePromoCreationInput,
  redeemLicenseKeyAtomic,
  removeBotAdmin,
  resolveAdminAccess,
  toggleBotAdminPermission,
  upsertBotAdmin,
  validatePromoCode,
  type AdminAccess,
  type AdminPermission,
  type DonatedOutboundTierAction,
  type PromoCodeRow,
} from './adminFeatures.ts';
import {
  safeTruncate,
  sanitizeTelegramPayload,
  sanitizeTelegramReplyMarkup,
  sanitizeTelegramText,
  sanitizeUtf8,
  truncateTelegramText,
} from './telegramUtf8.ts';
import {
  createSupportForumTopic,
  deleteSupportForumTopic,
  dispatchErrorAlert,
  extractSupportUid,
  formatLogTimestamp,
  getFreeQuotaSettings,
  getTopicRoutingConfig,
  pinGroupMessage,
  saveDonatedTopicRoute,
  saveTopicRoute,
  sendDatabaseBackup,
  sendErrorAlert,
  sendMediaToTopic,
  sendToDonatedTopicWithResult,
  sendToTopic,
  sendToTopicWithResult,
  type TopicType,
} from './telegramTopics.ts';
import {
  executeD1Batch,
  getCachedActiveNodesPool,
  getCachedHasActiveGaming,
  invalidateAppReleaseVersionsCache,
  invalidateNodesCache,
  type UpstashEnvLike,
} from './workerCache.ts';
import {
  ADMIN_NODES_PAGE_SIZE,
  deleteManagedNodeAndInvalidateCache,
  getManagedNodeById,
  getManagedNodesPage,
  parseAdminNodeSource,
  pruneOfflineAndDeadNodesAndInvalidateCache,
  type AdminNodeSource,
  type ManagedAdminNode,
} from './adminNodeManager.ts';
import {
  CORE_PANEL_TYPE_LABELS,
  createCorePanelRecord,
  deleteCorePanelRecord,
  getCorePanelById,
  isCorePanelType,
  listCorePanels,
  normalizeCorePanelBaseUrl,
  parseCorePanelCredentialsInput,
  provisionCoreUserForAccount,
  testCorePanelConnection,
  toggleCorePanelActive,
  updateCorePanelHealth,
  type CoreProvisionResult,
} from './corePanel.ts';
import { getLatestGithubRelease } from './githubReleases.ts';
import {
  getFirefoxEdgeSubEnabled,
  getFirefoxRelayCacheHealth,
  setFirefoxEdgeSubEnabled,
} from './firefoxRelay.ts';
import {
  tryHandleTelegramPanelCallback,
  tryHandleTelegramPanelCommandOrState,
} from './telegramPanelFlows.ts';
import {
  clearTelegramWizardStateRedis,
  getTelegramWizardStateRedis,
   getUpstashCredentials,
  setTelegramWizardStateRedis,
} from './upstash.ts';
import type { AppReleaseFileRow, Env, SubscriptionRow, UserRow } from './types.ts';

let activeWebhookEnv: Env | null = null;

interface TelegramUser {
  id: number;
  is_bot?: boolean;
  first_name?: string;
  last_name?: string;
  username?: string;
}

interface TelegramPhotoSize {
  file_id: string;
  file_unique_id: string;
  width?: number;
  height?: number;
}

interface TelegramDocument {
  file_id: string;
  file_unique_id: string;
  file_name?: string;
  mime_type?: string;
}

interface TelegramReplyMessage {
  message_id?: number;
  message_thread_id?: number;
  from?: TelegramUser;
  text?: string;
  caption?: string;
}

interface TelegramMessage {
  message_id: number;
  message_thread_id?: number;
  is_topic_message?: boolean;
  from?: TelegramUser;
  forward_from?: TelegramUser;
  forward_origin?: {
    type?: string;
    sender_user?: TelegramUser;
  };
  chat: { id: number; type: string; title?: string };
  text?: string;
  caption?: string;
  photo?: TelegramPhotoSize[];
  document?: TelegramDocument;
  video?: { file_id?: string };
  audio?: { file_id?: string };
  voice?: { file_id?: string };
  sticker?: { file_id?: string };
  animation?: { file_id?: string };
  video_note?: { file_id?: string };
  reply_to_message?: TelegramReplyMessage;
}

interface TelegramCallbackQuery {
  id: string;
  from: TelegramUser;
  message?: TelegramMessage;
  data?: string;
}

interface TelegramUpdate {
  update_id: number;
  message?: TelegramMessage;
  callback_query?: TelegramCallbackQuery;
  channel_post?: TelegramMessage;
  edited_channel_post?: TelegramMessage;
}

interface BotStateRow {
  telegram_id: number;
  state_type: string;
  payload_json: string;
}

function escapeHtml(input: string): string {
  return input
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

const escapeTelegramHtml = escapeHtml;

function formatGb(bytes: number): string {
  return (Math.max(0, bytes) / (1024 * 1024 * 1024)).toFixed(2);
}

function formatUsageMbGb(bytes: number): string {
  const safe = Math.max(0, Number(bytes) || 0);
  const mb = (safe / (1024 * 1024)).toFixed(1);
  const gb = (safe / (1024 * 1024 * 1024)).toFixed(2);
  return `${mb} MB (${gb} GB)`;
}

function resolveBotToken(env: Env): string {
  return (env.TELEGRAM_BOT_TOKEN || '').trim();
}

const GIB_BYTES = 1024 * 1024 * 1024;
const MIB_BYTES = 1024 * 1024;
const SPECIAL_TRIAL_BYTES = 1 * GIB_BYTES; // 1 GB one-time trial for Free users
const PRO_PLAN_PRICE_TOMAN = 120000;
const FLOW_PLUS_PLAN_PRICE_TOMAN = 180000;
const PRO_SPECIAL_QUOTA_BYTES = 30 * GIB_BYTES;
const FLOW_PLUS_SPECIAL_QUOTA_BYTES = 50 * GIB_BYTES;
const GITHUB_RELEASES_BASE_URL = 'https://github.com/illidan904/SentraVpn/releases/latest/download';
const IOS_APP_STORE_URL = 'https://apps.apple.com/app/sing-box-vt/id6673731168';
const HIDDIFY_IOS_APP_STORE_URL = 'https://apps.apple.com/app/hiddify-proxy-vpn/id6596777532';
const DEFAULT_IOS_PUBLIC_ORIGIN = 'https://pol.cyberservice.sbs';

function resolveIosPublicOrigin(env: Env): string {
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
  return DEFAULT_IOS_PUBLIC_ORIGIN;
}

function buildProgressBar(used: number, total: number, length = 10): string {
  const safeTotal = Math.max(1, total);
  const ratio = Math.max(0, Math.min(1, used / safeTotal));
  const filled = Math.round(ratio * length);
  const empty = Math.max(0, length - filled);
  const pct = Math.round(ratio * 100);
  return `${'▓'.repeat(filled)}${'░'.repeat(empty)} ${pct}%`;
}

function getAdminTelegramIds(env: Env): number[] {
  return getSuperAdminTelegramIds(env);
}

const USER_BTN = {
  ACCOUNT: '👤 حساب کاربری',
  AUTH: '📝 ثبت‌نام / ورود',
  INVITE_FRIENDS: '🎁 دعوت از دوستان',
  UPGRADE: '💎 ارتقای اشتراک',
  REDEEM_LICENSE: '🔑 فعال‌سازی کد لایسنس',
  DONATE_OUTBOUND: '🤝 اهدای اوتباند / سابلینک',
  GUIDE: '📖 راهنمای اتصال',
  DOWNLOAD_APP: '📥 دانلود اپلیکیشن',
  IOS_CONNECT: '🍎 اتصال آیفون (iOS)',
  SUPPORT: '🎫 پشتیبانی',
  BACK: '🔙 بازگشت',
  CANCEL: '❌ انصراف',
} as const;

const ADMIN_PANEL_BUTTON = '🛠 پنل مدیریت';
const LEGACY_ADMIN_PANEL_BUTTON = '🛡 پنل مدیریت اوتباندها';

type MenuAction =
  | 'account'
  | 'auth'
  | 'invite_friends'
  | 'get_sub'
  | 'ios_menu'
  | 'upgrade'
  | 'redeem_license'
  | 'donate_outbound'
  | 'guide'
  | 'download_app'
  | 'support'
  | 'back'
  | 'admin';

function normalizePersianButton(raw: string): string {
  return raw
    .replace(/\u200c/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function matchMenuAction(rawText: string): MenuAction | null {
  const text = rawText.trim();
  const norm = normalizePersianButton(text);

  if (
    text === '/admin' ||
    text.startsWith('/admin ') ||
    /^\/admin@[A-Za-z0-9_]+(\s|$)/.test(text) ||
    text === ADMIN_PANEL_BUTTON ||
    text === LEGACY_ADMIN_PANEL_BUTTON ||
    norm === '🛠 پنل مدیریت' ||
    norm === 'پنل مدیریت'
  ) {
    return 'admin';
  }
  if (
    text === '/menu' ||
    /^\/menu@[A-Za-z0-9_]+(\s|$)/.test(text) ||
    text === USER_BTN.BACK ||
    text === USER_BTN.CANCEL ||
    norm === '🔙 بازگشت' ||
    norm === 'بازگشت' ||
    norm === '🔙 بازگشت به منوی اصلی' ||
    norm === 'بازگشت به منوی اصلی' ||
    norm === '❌ انصراف' ||
    norm === 'انصراف'
  ) {
    return 'back';
  }
  if (
    text === USER_BTN.AUTH ||
    norm === '📝 ثبت نام / ورود' ||
    norm === 'ثبت نام / ورود'
  ) {
    return 'auth';
  }
  if (
    text === USER_BTN.ACCOUNT ||
    norm === '👤 حساب کاربری' ||
    norm === 'حساب کاربری' ||
    norm === 'وضعیت حساب' ||
    norm === '📊 وضعیت حساب' ||
    norm === '📊 وضعیت اشتراک'
  ) {
    return 'account';
  }
  if (
    norm === '🔑 دریافت کانفیگ و کد اتصال' ||
    norm === 'دریافت لینک اشتراک' ||
    norm === '🔗 دریافت لینک اشتراک' ||
    norm === 'دریافت کانفیگ' ||
    norm === 'کد اتصال'
  ) {
    return 'get_sub';
  }
  if (
    text === USER_BTN.IOS_CONNECT ||
    norm === '🍎 اتصال آیفون (iOS)' ||
    norm === 'اتصال آیفون (iOS)' ||
    norm === 'اتصال آیفون' ||
    norm === '🍏 دریافت کانفیگ iOS' ||
    norm === 'دریافت کانفیگ iOS' ||
    text === '/ios' ||
    /^\/ios@[A-Za-z0-9_]+(\s|$)/.test(text)
  ) {
    return 'ios_menu';
  }
  if (
    text === USER_BTN.UPGRADE ||
    norm === '💎 ارتقای اشتراک' ||
    norm === 'ارتقای اشتراک' ||
    norm === 'خرید اشتراک' ||
    norm === '💎 خرید / ارتقای اشتراک'
  ) {
    return 'upgrade';
  }
  if (
    text === USER_BTN.REDEEM_LICENSE ||
    text === '/redeem' ||
    text.startsWith('/redeem ') ||
    /^\/redeem@[A-Za-z0-9_]+(\s|$)/.test(text) ||
    norm === '🔑 فعال سازی کد لایسنس' ||
    norm === '🎁 فعال سازی کد لایسنس' ||
    norm === 'فعال سازی کد لایسنس' ||
    norm === 'کد لایسنس'
  ) {
    return 'redeem_license';
  }
  if (
    text === USER_BTN.DONATE_OUTBOUND ||
    norm === '🤝 اهدای اوتباند / سابلینک' ||
    norm === 'اهدای اوتباند / سابلینک' ||
    norm === 'اهدای اوتباند/سابلینک' ||
    norm === '🤝 اهدای نود / سابلینک' ||
    norm === 'اهدای نود / سابلینک' ||
    norm === '🤝 اهدای اوتباند (حمایت از Sentra)' ||
    norm === 'اهدای اوتباند' ||
    norm === 'اهدای نود' ||
    norm === '🤝 اهدای نود' ||
    norm === 'اهدای سابلینک' ||
    norm === 'اهدای کانفیگ'
  ) {
    return 'donate_outbound';
  }
  if (
    text === USER_BTN.GUIDE ||
    norm === '📖 راهنمای اتصال' ||
    norm === 'راهنمای اتصال' ||
    norm === '📚 راهنمای اتصال'
  ) {
    return 'guide';
  }
  if (
    text === USER_BTN.DOWNLOAD_APP ||
    norm === '📥 دانلود اپلیکیشن Sentra Connect' ||
    norm === 'دانلود اپلیکیشن' ||
    norm === '📥 دانلود اپلیکیشن'
  ) {
    return 'download_app';
  }
  if (
    text === USER_BTN.SUPPORT ||
    norm === '🎫 پشتیبانی' ||
    norm === 'پشتیبانی' ||
    norm === '💬 پشتیبانی' ||
    norm === 'تیکت پشتیبانی'
  ) {
    return 'support';
  }
  if (
    text === USER_BTN.INVITE_FRIENDS ||
    norm === '🎁 دعوت از دوستان' ||
    norm === 'دعوت از دوستان' ||
    norm === 'دعوت دوستان' ||
    norm === 'لینک دعوت'
  ) {
    return 'invite_friends';
  }

  return null;
}

function isEnvAdmin(env: Env, telegramId: number): boolean {
  return isEnvSuperAdmin(env, telegramId);
}

async function resolveIsAdmin(
  env: Env,
  telegramId: number,
  existingUser?: UserRow | null
): Promise<boolean> {
  const access = await resolveAdminAccess(env, telegramId, existingUser);
  return access.isAdmin;
}

interface TelegramApiResponse {
  ok?: boolean;
  error_code?: number;
  description?: string;
}

const NON_EDITABLE_MESSAGE_ERROR_RE =
  /there is no text in the message to edit|message to edit not found|message can't be edited/i;

function canEditCallbackMessageText(msg?: TelegramMessage | null): boolean {
  if (!msg) return false;
  if (
    Boolean(msg.photo?.length) ||
    Boolean(msg.document) ||
    Boolean(msg.video) ||
    Boolean(msg.animation) ||
    Boolean(msg.audio) ||
    Boolean(msg.voice) ||
    Boolean(msg.sticker) ||
    Boolean(msg.video_note)
  ) {
    return false;
  }
  if (typeof msg.text === 'string') {
    return msg.text.length > 0;
  }
  if (typeof msg.caption === 'string') {
    return false;
  }
  // Preserve editMessageText for minimal synthetic test fixtures ({ message_id, chat }) with no media or caption.
  return true;
}

export async function tgApi(
  env: Env,
  method: string,
  payload: Record<string, unknown>
): Promise<boolean> {
  const botToken = resolveBotToken(env);
  if (!botToken) {
    console.error('MISSING TELEGRAM_BOT_TOKEN');
    return false;
  }

  try {
    const safePayload = sanitizeTelegramPayload(payload, method);
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(safePayload),
    });

    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      const desc = safeTruncate(parsed?.description ?? rawText, 500);
      if (
        (method === 'editMessageText' || method === 'editMessageReplyMarkup') &&
        /message is not modified/i.test(desc)
      ) {
        return true;
      }
      if (
        method === 'editMessageText' &&
        (resp.status === 400 || parsed?.error_code === 400) &&
        NON_EDITABLE_MESSAGE_ERROR_RE.test(desc) &&
        safePayload.chat_id !== undefined &&
        safePayload.text !== undefined
      ) {
        console.warn('[Telegram API Edit Fallback -> sendMessage]', {
          http_status: resp.status,
          description: desc,
        });
        const fallbackPayload: Record<string, unknown> = {
          chat_id: safePayload.chat_id,
          text: safePayload.text,
        };
        if (safePayload.parse_mode !== undefined) {
          fallbackPayload.parse_mode = safePayload.parse_mode;
        }
        if (safePayload.disable_web_page_preview !== undefined) {
          fallbackPayload.disable_web_page_preview = safePayload.disable_web_page_preview;
        }
        if (safePayload.reply_markup !== undefined) {
          fallbackPayload.reply_markup = safePayload.reply_markup;
        }
        return await tgApi(env, 'sendMessage', fallbackPayload);
      }
      const isEntityParseError =
        (resp.status === 400 || parsed?.error_code === 400) &&
        Boolean(safePayload.parse_mode) &&
        /can't parse entities/i.test(desc);

      if (isEntityParseError) {
        console.warn('[Telegram API HTML Parse Fallback]', {
          method,
          http_status: resp.status,
          description: desc,
        });
        const plainPayload: Record<string, unknown> = { ...safePayload };
        delete plainPayload.parse_mode;
        const retryResp = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(plainPayload),
        });
        const retryRaw = await retryResp.text();
        let retryParsed: TelegramApiResponse | null = null;
        try {
          retryParsed = JSON.parse(retryRaw) as TelegramApiResponse;
        } catch {
          retryParsed = null;
        }
        if (retryResp.ok && retryParsed?.ok === true) {
          return true;
        }
        const retryDesc = safeTruncate(retryParsed?.description ?? retryRaw, 500);
        console.error('[Telegram API Plain-Text Retry Error]', {
          method,
          http_status: retryResp.status,
          error_code: retryParsed?.error_code ?? null,
          description: retryDesc,
        });
        await sendErrorAlert(
          env,
          `Telegram API (${method})`,
          `HTTP ${retryResp.status} | code=${retryParsed?.error_code ?? 'unknown'} | ${retryDesc}`
        );
        return false;
      }

      console.error('[Telegram API Error]', {
        method,
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: desc,
      });
      await sendErrorAlert(
        env,
        `Telegram API (${method})`,
        `HTTP ${resp.status} | code=${parsed?.error_code ?? 'unknown'} | ${desc}`
      );
      return false;
    }

    return true;
  } catch (err) {
    console.error('[Telegram API Fetch Error]', method, err);
    await sendErrorAlert(env, `Telegram API Fetch (${method})`, err);
    return false;
  }
}

async function tgSendMessage(
  env: Env,
  chatId: number,
  text: string,
  replyMarkup?: Record<string, unknown>,
  extra?: Record<string, unknown>
): Promise<boolean> {
  return await tgApi(env, 'sendMessage', {
    chat_id: chatId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
    ...(extra || {}),
  });
}

async function tgSendPhoto(
  env: Env,
  chatId: number,
  pngBytes: Uint8Array,
  caption?: string
): Promise<boolean> {
  const botToken = resolveBotToken(env);
  if (!botToken) return false;

  try {
    const form = new FormData();
    form.append('chat_id', String(chatId));
    const safeCopy = new Uint8Array(pngBytes.byteLength);
    safeCopy.set(pngBytes);
    form.append(
      'photo',
      new Blob([safeCopy.buffer], { type: 'image/png' }),
      'sentra-bridge-qr.png'
    );
    if (caption) {
      form.append('caption', sanitizeTelegramText(caption));
      form.append('parse_mode', 'HTML');
    }
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendPhoto`, {
      method: 'POST',
      body: form,
    });
    return resp.ok;
  } catch {
    return false;
  }
}

async function tgEditMessageText(
  env: Env,
  chatId: number,
  messageId: number,
  text: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  return await tgApi(env, 'editMessageText', {
    chat_id: chatId,
    message_id: messageId,
    text,
    parse_mode: 'HTML',
    disable_web_page_preview: true,
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
  });
}

async function tgEditMessageCaption(
  env: Env,
  chatId: number,
  messageId: number,
  caption: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  return await tgApi(env, 'editMessageCaption', {
    chat_id: chatId,
    message_id: messageId,
    caption,
    parse_mode: 'HTML',
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
  });
}

function formatAdminCardNumber(raw?: string): string {
  const digits = String(raw || '').replace(/[^\d]/g, '');
  if (digits.length === 16) {
    return `${digits.slice(0, 4)}-${digits.slice(4, 8)}-${digits.slice(8, 12)}-${digits.slice(12, 16)}`;
  }
  return String(raw || '').trim();
}

async function tgAnswerCallbackQuery(
  env: Env,
  callbackQueryId: string,
  text?: string
): Promise<boolean> {
  return await tgApi(env, 'answerCallbackQuery', {
    callback_query_id: callbackQueryId,
    ...(text ? { text } : {}),
  });
}

/**
 * Quiet best-effort deleteMessage helper used to immediately erase user password
 * messages from Telegram chat history without spamming admin logs if already removed.
 */
async function tgDeleteMessage(
  env: Env,
  chatId: number,
  messageId: number
): Promise<boolean> {
  const botToken = resolveBotToken(env);
  if (!botToken || !messageId) return false;
  try {
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/deleteMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        message_id: messageId,
      }),
    });
    return resp.ok;
  } catch {
    return false;
  }
}

const BROADCAST_BATCH_SIZE = 20;
let broadcastBatchDelayMs = 1000;

export function _setBroadcastBatchDelayMsForTests(ms: number): void {
  broadcastBatchDelayMs = Math.max(0, Math.floor(ms));
}

function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface QuietTgCallResult {
  ok: boolean;
  status: number;
  errorCode?: number;
  description?: string;
  messageId?: number;
}

/**
 * Quiet Telegram API helper for Broadcast, Pin/Unpin, and non-critical user DMs.
 * Never logs `console.error` or dispatches `sendErrorAlert` on 403/blocked/deactivated/
 * chat-not-found/unpin-not-found responses.
 */
async function tgCallQuiet(
  env: Env,
  method: string,
  payload: Record<string, unknown>
): Promise<QuietTgCallResult> {
  const botToken = resolveBotToken(env);
  if (!botToken) {
    return { ok: false, status: 0, description: 'MISSING_BOT_TOKEN' };
  }
  try {
    const safePayload = sanitizeTelegramPayload(payload, method);
    const resp = await fetch(`https://api.telegram.org/bot${botToken}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(safePayload),
    });
    const rawText = await resp.text();
    let parsed: {
      ok?: boolean;
      error_code?: number;
      description?: string;
      result?: { message_id?: number };
    } | null = null;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      parsed = null;
    }
    const ok = Boolean(resp.ok && parsed && parsed.ok === true);
    const messageId =
      typeof parsed?.result?.message_id === 'number' ? parsed.result.message_id : undefined;
    return {
      ok,
      status: resp.status,
      errorCode: parsed?.error_code,
      description: safeTruncate(
        parsed?.description ?? (ok ? '' : rawText),
        200
      ) || undefined,
      messageId,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      description: err instanceof Error ? err.message : String(err),
    };
  }
}

interface BroadcastDraftState {
  fromChatId?: number;
  sourceMessageId?: number;
  pinMessage: boolean;
  buttonText?: string | null;
  buttonUrl?: string | null;
}

function validateBroadcastButtonUrl(rawUrl: string): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, error: 'آدرس لینک خالی یا بیش از حد طولانی است.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'فرمت آدرس URL معتبر نیست. مثال: https://example.com' };
  }
  if (parsed.protocol !== 'https:') {
    return { ok: false, error: 'فقط لینک‌های امن با پروتکل https:// مجاز هستند.' };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    !host ||
    !host.includes('.') ||
    host === 'localhost' ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^(\d{1,3}\.){3}\d{1,3}$/.test(host) ||
    host.startsWith('[')
  ) {
    return { ok: false, error: 'دامنه لینک باید عمومی و معتبر باشد (مثل t.me یا *.pages.dev).' };
  }
  return { ok: true, url: parsed.toString() };
}

function parseBroadcastButtonInput(
  rawInput: string
): { ok: true; clear: boolean; text?: string; url?: string } | { ok: false; error: string } {
  const trimmed = rawInput.trim();
  if (/^(حذف|remove|clear|none)$/i.test(trimmed)) {
    return { ok: true, clear: true };
  }
  const pipeIdx = trimmed.indexOf('|');
  if (pipeIdx <= 0) {
    return {
      ok: false,
      error: 'فرمت صحیح نیست. لطفاً به شکل «متن دکمه | https://...» ارسال کنید یا برای حذف کلمه «حذف» را بفرستید.',
    };
  }
  const btnText = sanitizeUtf8(trimmed.slice(0, pipeIdx)).trim();
  const rawUrl = trimmed.slice(pipeIdx + 1).trim();
  if (!btnText || Array.from(btnText).length > 64) {
    return { ok: false, error: 'متن دکمه باید بین ۱ تا ۶۴ کاراکتر باشد.' };
  }
  const urlCheck = validateBroadcastButtonUrl(rawUrl);
  if (!urlCheck.ok) {
    return { ok: false, error: urlCheck.error };
  }
  return { ok: true, clear: false, text: btnText, url: urlCheck.url };
}

function buildBroadcastPreviewMarkup(draft: BroadcastDraftState): Record<string, unknown> {
  const rows: Array<Array<{ text: string; callback_data?: string; url?: string }>> = [];
  if (draft.buttonText && draft.buttonUrl) {
    rows.push([{ text: `🔗 پیش‌نمایش: ${draft.buttonText}`, url: draft.buttonUrl }]);
  }
  rows.push([
    {
      text: draft.pinMessage ? '📌 پین کردن در چت: روشن' : '📌 پین کردن در چت: خاموش',
      callback_data: 'admin_broadcast_toggle_pin',
    },
  ]);
  rows.push([
    {
      text: draft.buttonText ? '✏️ ویرایش دکمه شیشه‌ای' : '🔗 افزودن دکمه شیشه‌ای',
      callback_data: 'admin_broadcast_set_btn',
    },
  ]);
  rows.push([{ text: '✅ ارسال به همه کاربران', callback_data: 'admin_broadcast_confirm:all' }]);
  rows.push([
    { text: '💎 فقط کاربران دارای اشتراک فعال', callback_data: 'admin_broadcast_confirm:active' },
  ]);
  rows.push([{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }]);
  return { inline_keyboard: rows };
}

function buildBroadcastPreviewText(draft: BroadcastDraftState): string {
  const pinLabel = draft.pinMessage ? '🟢 روشن (پین خودکار در چت کاربران)' : '⚪️ خاموش';
  const btnLabel =
    draft.buttonText && draft.buttonUrl
      ? `<b>${escapeHtml(draft.buttonText)}</b> → <code>${escapeHtml(draft.buttonUrl)}</code>`
      : '<i>بدون دکمه شیشه‌ای</i>';
  return (
    `📢 <b>پیش‌نمایش و تنظیمات پیام همگانی</b>\n\n` +
    `📌 <b>پین خودکار:</b> ${pinLabel}\n` +
    `🔗 <b>دکمه شیشه‌ای:</b> ${btnLabel}\n\n` +
    `در صورت تأیید، گروه مخاطبان هدف را از دکمه‌های زیر انتخاب کنید:`
  );
}

async function runAsyncBroadcastDelivery(
  env: Env,
  adminChatId: number,
  draft: BroadcastDraftState,
  audience: 'all' | 'active'
): Promise<void> {
  if (!draft.fromChatId || !draft.sourceMessageId) {
    await tgSendMessage(env, adminChatId, '❌ پیش‌نویس پیام همگانی نامعتبر یا منقضی شده است.');
    return;
  }

  await ensureSchemaColumns(env.DB);

  const query =
    audience === 'active'
      ? `SELECT DISTINCT u.telegram_id
         FROM users u
         JOIN subscriptions s ON s.user_id = u.id
         WHERE u.telegram_id IS NOT NULL
           AND u.status != 'banned'
           AND s.status = 'active'
           AND datetime(s.expires_at) > datetime('now')`
      : `SELECT DISTINCT telegram_id
         FROM users
         WHERE telegram_id IS NOT NULL
           AND status != 'banned'`;

  const recipientsRes = await env.DB.prepare(query).all<{ telegram_id: number }>();
  const recipientIds = (recipientsRes.results || [])
    .map((r) => Number(r.telegram_id))
    .filter((id) => Number.isSafeInteger(id) && id > 0);

  const attachedMarkup =
    draft.buttonText && draft.buttonUrl
      ? { inline_keyboard: [[{ text: draft.buttonText, url: draft.buttonUrl }]] }
      : undefined;

  let sent = 0;
  let pinned = 0;
  let skipped = 0;

  for (let i = 0; i < recipientIds.length; i += BROADCAST_BATCH_SIZE) {
    const batch = recipientIds.slice(i, i + BROADCAST_BATCH_SIZE);
    const pinInsertStmts: D1PreparedStatement[] = [];

    for (const targetId of batch) {
      const copyPayload: Record<string, unknown> = {
        chat_id: targetId,
        from_chat_id: draft.fromChatId,
        message_id: draft.sourceMessageId,
      };
      if (attachedMarkup) {
        copyPayload.reply_markup = attachedMarkup;
      }

      const copyRes = await tgCallQuiet(env, 'copyMessage', copyPayload);
      if (copyRes.ok) {
        sent += 1;
        if (draft.pinMessage && copyRes.messageId) {
          const pinRes = await tgCallQuiet(env, 'pinChatMessage', {
            chat_id: targetId,
            message_id: copyRes.messageId,
            disable_notification: true,
          });
          if (pinRes.ok) {
            pinned += 1;
            pinInsertStmts.push(
              env.DB.prepare(
                `INSERT OR IGNORE INTO broadcast_pins (chat_id, message_id) VALUES (?, ?)`
              ).bind(targetId, copyRes.messageId)
            );
          }
        }
      } else {
        skipped += 1;
      }
    }

    if (pinInsertStmts.length > 0) {
      await executeD1Batch(env.DB, pinInsertStmts).catch(() => undefined);
    }

    if (i + BROADCAST_BATCH_SIZE < recipientIds.length) {
      await sleepMs(broadcastBatchDelayMs);
    }
  }

  const audienceLabel = audience === 'active' ? 'کاربران دارای اشتراک فعال' : 'همه کاربران';
  await tgSendMessage(
    env,
    adminChatId,
    `✅ <b>ارسال پیام همگانی به پایان رسید</b>\n\n` +
      `🎯 مخاطبان: <b>${audienceLabel}</b>\n` +
      `👥 کل گیرندگان: <b>${recipientIds.length}</b>\n` +
      `📨 ارسال موفق: <b>${sent}</b>\n` +
      `📌 پین‌شده: <b>${pinned}</b>\n` +
      `⏭ ردشده (مسدود/نامعتبر): <b>${skipped}</b>`,
    { inline_keyboard: [[{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]] }
  );
}

async function runAsyncUnpinBroadcasts(env: Env, adminChatId: number): Promise<void> {
  await ensureSchemaColumns(env.DB);
  const rowsRes = await env.DB.prepare(
    `SELECT id, chat_id, message_id FROM broadcast_pins ORDER BY id ASC`
  ).all<{ id: number; chat_id: number; message_id: number }>();

  const rows = rowsRes.results || [];
  let unpinned = 0;
  let skipped = 0;

  for (let i = 0; i < rows.length; i += BROADCAST_BATCH_SIZE) {
    const batch = rows.slice(i, i + BROADCAST_BATCH_SIZE);
    const deleteStmts: D1PreparedStatement[] = [];

    for (const row of batch) {
      const res = await tgCallQuiet(env, 'unpinChatMessage', {
        chat_id: row.chat_id,
        message_id: row.message_id,
      });
      if (res.ok) {
        unpinned += 1;
      } else {
        skipped += 1;
      }
      deleteStmts.push(env.DB.prepare('DELETE FROM broadcast_pins WHERE id = ?').bind(row.id));
    }

    if (deleteStmts.length > 0) {
      await executeD1Batch(env.DB, deleteStmts).catch(() => undefined);
    }

    if (i + BROADCAST_BATCH_SIZE < rows.length) {
      await sleepMs(broadcastBatchDelayMs);
    }
  }

  await tgSendMessage(
    env,
    adminChatId,
    `🧹 <b>عملیات برداشتن پین همگانی‌ها تکمیل شد</b>\n\n` +
      `📌 کل پیام‌های ثبت‌شده: <b>${rows.length}</b>\n` +
      `✅ پین برداشته شد: <b>${unpinned}</b>\n` +
      `⏭ از قبل حذف/ناموجود: <b>${skipped}</b>`,
    { inline_keyboard: [[{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]] }
  );
}

function isUnifiedRegisteredAccount(user: UserRow | null | undefined): boolean {
  return Boolean(user && user.username && user.password_hash);
}

async function tgSendDocumentByFileId(
  env: Env,
  chatId: number,
  fileId: string,
  caption: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  return await tgApi(env, 'sendDocument', {
    chat_id: chatId,
    document: fileId,
    caption,
    parse_mode: 'HTML',
    ...(replyMarkup ? { reply_markup: replyMarkup } : {}),
  });
}

async function tgSendJsonDocument(
  env: Env,
  chatId: number,
  filename: string,
  jsonContent: string,
  caption: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  const botToken = resolveBotToken(env);
  if (!botToken) {
    console.error('MISSING TELEGRAM_BOT_TOKEN');
    return false;
  }

  try {
    const form = new FormData();
    form.append('chat_id', String(chatId));
    form.append('caption', sanitizeTelegramText(caption, 1024));
    form.append('parse_mode', 'HTML');
    if (replyMarkup) {
      form.append('reply_markup', JSON.stringify(sanitizeTelegramReplyMarkup(replyMarkup)));
    }
    form.append(
      'document',
      new Blob([jsonContent], { type: 'application/json; charset=utf-8' }),
      filename
    );

    const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
      method: 'POST',
      body: form,
    });
    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      const desc = safeTruncate(parsed?.description ?? rawText, 500);
      console.error('[Telegram sendDocument Error]', {
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: desc,
      });
      await sendErrorAlert(
        env,
        'Telegram API (sendDocument JSON)',
        `HTTP ${resp.status} | code=${parsed?.error_code ?? 'unknown'} | ${desc}`
      );
      return false;
    }
    return true;
  } catch (err) {
    console.error('[Telegram sendDocument Fetch Error]', err);
    await sendErrorAlert(env, 'Telegram API Fetch (sendDocument JSON)', err);
    return false;
  }
}

async function tgSendTextDocument(
  env: Env,
  chatId: number,
  filename: string,
  content: string,
  caption: string,
  replyMarkup?: Record<string, unknown>
): Promise<boolean> {
  const botToken = resolveBotToken(env);
  if (!botToken) {
    console.error('MISSING TELEGRAM_BOT_TOKEN');
    return false;
  }

  try {
    const form = new FormData();
    form.append('chat_id', String(chatId));
    form.append('caption', sanitizeTelegramText(caption, 1024));
    form.append('parse_mode', 'HTML');
    if (replyMarkup) {
      form.append('reply_markup', JSON.stringify(sanitizeTelegramReplyMarkup(replyMarkup)));
    }
    form.append(
      'document',
      new Blob([content], { type: 'text/plain; charset=utf-8' }),
      filename
    );

    const resp = await fetch(`https://api.telegram.org/bot${botToken}/sendDocument`, {
      method: 'POST',
      body: form,
    });
    const rawText = await resp.text();
    let parsed: TelegramApiResponse | null = null;
    try {
      parsed = JSON.parse(rawText) as TelegramApiResponse;
    } catch {
      parsed = null;
    }

    if (!resp.ok || !parsed || parsed.ok !== true) {
      const desc = safeTruncate(parsed?.description ?? rawText, 500);
      console.error('[Telegram sendDocument Text Error]', {
        http_status: resp.status,
        error_code: parsed?.error_code ?? null,
        description: desc,
      });
      await sendErrorAlert(
        env,
        'Telegram API (sendDocument Text)',
        `HTTP ${resp.status} | code=${parsed?.error_code ?? 'unknown'} | ${desc}`
      );
      return false;
    }
    return true;
  } catch (err) {
    console.error('[Telegram sendDocument Text Fetch Error]', err);
    await sendErrorAlert(env, 'Telegram API Fetch (sendDocument Text)', err);
    return false;
  }
}

function detectReleaseBinary(
  doc: TelegramDocument | null | undefined,
  captionOrText = ''
): { platform: 'android' | 'windows'; fileName: string; version: string | null } | null {
  if (!doc?.file_id) return null;
  const fileName = (doc.file_name || '').trim();
  const lowerName = fileName.toLowerCase();
  const lowerMime = (doc.mime_type || '').toLowerCase();
  const combinedText = `${captionOrText} ${fileName}`;

  let platform: 'android' | 'windows' | null = null;
  if (lowerName.endsWith('.apk') || lowerMime === 'application/vnd.android.package-archive') {
    platform = 'android';
  } else if (
    lowerName.endsWith('.exe') ||
    lowerName.endsWith('.msi') ||
    lowerMime === 'application/x-msdownload' ||
    lowerMime === 'application/x-msdos-program'
  ) {
    platform = 'windows';
  } else if (
    lowerName.endsWith('.zip') &&
    /(windows|win64|win32|portable|sentra.*x64)/i.test(combinedText)
  ) {
    platform = 'windows';
  }

  if (!platform) return null;
  const versionMatch = /v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?/.exec(combinedText);
  return {
    platform,
    fileName: fileName || (platform === 'android' ? 'SentraVPN-Android-Universal.apk' : 'SentraVPN-Windows-Setup-x64.exe'),
    version: versionMatch ? versionMatch[0] : null,
  };
}

async function saveTelegramReleaseFile(
  env: Env,
  params: {
    platform: 'android' | 'windows';
    fileId: string;
    fileName?: string;
    captionOrText?: string;
    versionHint?: string | null;
  }
): Promise<{ platform: 'android' | 'windows'; version: string; githubUrl: string; fileName: string }> {
  await ensureSchemaColumns(env.DB);
  const existingRel = await env.DB.prepare(
    'SELECT version, github_url FROM app_release_files WHERE platform = ? LIMIT 1'
  )
    .bind(params.platform)
    .first<{ version: string; github_url: string }>();

  const versionMatch = /v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.]+)?/.exec(
    `${params.captionOrText || ''} ${params.fileName || ''}`
  );
  const version =
    params.versionHint ||
    (versionMatch ? versionMatch[0] : null) ||
    existingRel?.version ||
    'latest';

  const defaultGithubUrl =
    params.platform === 'android'
      ? `${GITHUB_RELEASES_BASE_URL}/SentraVPN-Android-Universal.apk`
      : `${GITHUB_RELEASES_BASE_URL}/SentraVPN-Windows-Setup-x64.exe`;
  const githubUrl = existingRel?.github_url || defaultGithubUrl;

  await env.DB.prepare(
    `INSERT INTO app_release_files (platform, version, github_url, telegram_file_id, updated_at)
     VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
     ON CONFLICT(platform) DO UPDATE SET
       version = excluded.version,
       github_url = excluded.github_url,
       telegram_file_id = excluded.telegram_file_id,
       updated_at = CURRENT_TIMESTAMP`
  )
    .bind(params.platform, version, githubUrl, params.fileId)
    .run();

  invalidateAppReleaseVersionsCache(env.DB);
  await invalidateEdgeVersionCache();

  return {
    platform: params.platform,
    version,
    githubUrl,
    fileName:
      params.fileName ||
      (params.platform === 'android'
        ? 'SentraVPN-Android-Universal.apk'
        : 'SentraVPN-Windows-Setup-x64.exe'),
  };
}

const REMOVE_LEGACY_KEYBOARD_MARKUP: Record<string, unknown> = {
  remove_keyboard: true,
};

function buildBackToMainInlineMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [[{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }]],
  };
}

async function hasActiveGamingOutbounds(
  db: D1Database,
  kv?: KVNamespace
): Promise<boolean> {
  return await getCachedHasActiveGaming(db, kv);
}

async function getUserAndSubByTelegramId(
  db: D1Database,
  telegramId: number
): Promise<{ user: UserRow; sub: SubscriptionRow | null } | null> {
  const user = await db
    .prepare('SELECT * FROM users WHERE telegram_id = ? LIMIT 1')
    .bind(telegramId)
    .first<UserRow>();
  if (!user) return null;

  const sub = await db
    .prepare('SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1')
    .bind(user.id)
    .first<SubscriptionRow>();
  return { user, sub: sub || null };
}

/**
 * Ensures the Telegram user exists in `users` and has an initial active subscription
 * in `subscriptions` using the exact columns defined in `schema.sql`.
 */
async function ensureTelegramUserAndSubscription(
  db: D1Database,
  tgUser: TelegramUser,
  isAdmin: boolean
): Promise<{ user: UserRow; sub: SubscriptionRow; isNewUser: boolean }> {
  const existing = await getUserAndSubByTelegramId(db, tgUser.id);
  let user = existing?.user ?? null;
  let isNewUser = false;

  if (!user) {
    const userUuid = crypto.randomUUID();
    let safeUsername: string | null = tgUser.username?.trim() || null;
    if (safeUsername) {
      const taken = await db
        .prepare('SELECT id FROM users WHERE lower(username) = lower(?) LIMIT 1')
        .bind(safeUsername)
        .first<{ id: number }>();
      if (taken) {
        safeUsername = null;
      }
    }

    await db
      .prepare(
        `INSERT INTO users (
           user_uuid, telegram_id, username, email, password_hash,
           first_name, last_name, role, status, outbound_reward_banned
         ) VALUES (?, ?, ?, NULL, NULL, ?, ?, ?, 'active', 0)`
      )
      .bind(
        userUuid,
        tgUser.id,
        safeUsername,
        (tgUser.first_name || 'کاربر سنترا').trim() || 'کاربر سنترا',
        tgUser.last_name || null,
        isAdmin ? 'admin' : 'user'
      )
      .run();

    user = await db
      .prepare('SELECT * FROM users WHERE telegram_id = ? LIMIT 1')
      .bind(tgUser.id)
      .first<UserRow>();

    if (!user) {
      throw new Error('Failed to load newly inserted user from D1');
    }
    const assignedRefCode = await ensureUserReferralCode(db, user.id, user.referral_code);
    user = { ...user, referral_code: assignedRefCode };
    isNewUser = true;
  } else {
    if (!user.referral_code) {
      const assignedRefCode = await ensureUserReferralCode(db, user.id, null);
      user = { ...user, referral_code: assignedRefCode };
    }
    if (isAdmin && user.role !== 'admin') {
      await db
        .prepare("UPDATE users SET role = 'admin', updated_at = CURRENT_TIMESTAMP WHERE id = ?")
        .bind(user.id)
        .run();
      user = { ...user, role: 'admin' };
    }
  }

  let sub = existing?.sub ?? null;
  if (!sub) {
    const token = generateSubscriptionToken();
    const connectCode = await generateUniqueConnectCode(db);
    const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

    await db
      .prepare(
        `INSERT INTO subscriptions (
           user_id, tier, plan_tier, connect_code, token, status,
           upload_bytes, download_bytes, traffic_limit_bytes, speed_limit_bps,
           max_concurrent_devices, web_browsing_used_mb, download_used_mb,
           static_ip_used_mb, web_used_bytes, download_used_bytes,
           special_quota_bytes, special_used_bytes, has_used_special_trial, expires_at
         ) VALUES (?, 'Sentra Lite', 'free', ?, ?, 'active', 0, 0, ?, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, ?)`
      )
      .bind(user.id, connectCode, token, 10 * GIB_BYTES, expiresAt)
      .run();

    sub = await db
      .prepare('SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1')
      .bind(user.id)
      .first<SubscriptionRow>();

    if (!sub) {
      throw new Error('Failed to load newly inserted subscription from D1');
    }
  } else if (!sub.connect_code) {
    const connectCode = await generateUniqueConnectCode(db);
    await db
      .prepare(
        'UPDATE subscriptions SET connect_code = ?, account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
      )
      .bind(connectCode, sub.id)
      .run();
    sub = {
      ...sub,
      connect_code: connectCode,
      account_rev: Number(sub.account_rev ?? 1) + 1,
    };
  }

  return { user, sub, isNewUser };
}

async function setBotState(
  db: D1Database,
  telegramId: number,
  stateType: string,
  payload: Record<string, unknown> = {}
): Promise<void> {
  if (activeWebhookEnv && getUpstashCredentials(activeWebhookEnv)) {
    const savedRedis = await setTelegramWizardStateRedis(
      activeWebhookEnv,
      telegramId,
      stateType,
      JSON.stringify(payload)
    );
    if (savedRedis) {
      // Best-effort clear any stale D1 row without writing new wizard state to D1
      await db
        .prepare('DELETE FROM telegram_states WHERE telegram_id = ?')
        .bind(telegramId)
        .run()
        .catch(() => {});
      return;
    }
  }
  await db
    .prepare(
      `INSERT INTO telegram_states (telegram_id, state_type, payload_json, updated_at)
       VALUES (?, ?, ?, CURRENT_TIMESTAMP)
       ON CONFLICT(telegram_id) DO UPDATE SET
         state_type = excluded.state_type,
         payload_json = excluded.payload_json,
         updated_at = CURRENT_TIMESTAMP`
    )
    .bind(telegramId, stateType, JSON.stringify(payload))
    .run();
}

async function getBotState(db: D1Database, telegramId: number): Promise<BotStateRow | null> {
  if (activeWebhookEnv && getUpstashCredentials(activeWebhookEnv)) {
    const redisState = await getTelegramWizardStateRedis(activeWebhookEnv, telegramId);
    if (redisState) {
      return {
        telegram_id: telegramId,
        state_type: redisState.state_type,
        payload_json: redisState.payload_json || '{}',
      };
    }
  }
  return (
    (await db
      .prepare('SELECT * FROM telegram_states WHERE telegram_id = ? LIMIT 1')
      .bind(telegramId)
      .first<BotStateRow>()) || null
  );
}

async function clearBotState(db: D1Database, telegramId: number): Promise<void> {
  if (activeWebhookEnv && getUpstashCredentials(activeWebhookEnv)) {
    await clearTelegramWizardStateRedis(activeWebhookEnv, telegramId);
  }
  await db
    .prepare('DELETE FROM telegram_states WHERE telegram_id = ?')
    .bind(telegramId)
    .run()
    .catch(() => {});
}

async function insertOfficialOutboundD1(
  db: D1Database,
  parsed: Awaited<ReturnType<typeof parseOutboundInput>>,
  allocationMode: string,
  kv?: KVNamespace,
  bypassConditions = false,
  upstashEnv?: (UpstashEnvLike & { PUBLIC_BASE_URL?: string }) | null
): Promise<{ inserted: boolean; duplicate: boolean }> {
  await ensureSchemaColumns(db);
  const existing = await db
    .prepare('SELECT id FROM donated_outbounds WHERE fingerprint_sha256 = ? LIMIT 1')
    .bind(parsed.fingerprint_sha256)
    .first<{ id: number }>();
  if (existing) {
    return { inserted: false, duplicate: true };
  }

  const allowWeb = ['free_only', 'both', 'all', 'auto', 'web_browsing'].includes(allocationMode) ? 1 : 0;
  const allowDownload = ['free_only', 'both', 'all', 'auto', 'download'].includes(allocationMode) ? 1 : 0;
  const allowGaming = ['gaming_only', 'all', 'gaming'].includes(allocationMode) ? 1 : 0;
  const allowStatic = ['static_only', 'both', 'all', 'static_ip'].includes(allocationMode) ? 1 : 0;
  const assignedTier =
    allocationMode === 'gaming_only' || allocationMode === 'gaming'
      ? 'gaming'
      : allocationMode === 'static_only' || allocationMode === 'static_ip'
      ? 'static_ip'
      : allocationMode === 'download'
      ? 'download'
      : 'web_browsing';

  await db
    .prepare(
      `INSERT INTO donated_outbounds (
         donor_user_id, tag, protocol, server_address, server_port, config_json,
         compiled_outbound_json, validation_error,
         latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
         raw_link, fingerprint_sha256, is_official, label, country_code, country_name,
         allow_web, allow_download, allow_gaming, allow_static_ip, allocation_mode,
         bypass_conditions, last_online_at, last_checked_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, 'active', 0, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
    )
    .bind(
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
    .run();

  await invalidateNodesCache(db, kv, upstashEnv?.PUBLIC_BASE_URL || null, upstashEnv);
  if (upstashEnv) {
    await flushNodeAndSubCachesUpstash(upstashEnv);
  }
  return { inserted: true, duplicate: false };
}

async function batchInsertOfficialOutboundsD1(
  db: D1Database,
  nodes: Array<Awaited<ReturnType<typeof parseOutboundInput>>>,
  allocationMode: string,
  kv?: KVNamespace,
  bypassConditions = false,
  upstashEnv?: (UpstashEnvLike & { PUBLIC_BASE_URL?: string }) | null
): Promise<{ added: number; duplicates: number }> {
  await ensureSchemaColumns(db);
  const limited = nodes.slice(0, 100);
  if (limited.length === 0) return { added: 0, duplicates: 0 };

  const allFps = Array.from(new Set(limited.map((n) => n.fingerprint_sha256).filter(Boolean)));
  const existingFps = new Set<string>();
  if (allFps.length > 0) {
    // Check existing SHA-256 fingerprints in chunks of 50 using unique index
    const lookupStmts: D1PreparedStatement[] = [];
    for (let i = 0; i < allFps.length; i += 50) {
      const chunk = allFps.slice(i, i + 50);
      const placeholders = chunk.map(() => '?').join(', ');
      lookupStmts.push(
        db
          .prepare(
            `SELECT fingerprint_sha256 FROM donated_outbounds WHERE fingerprint_sha256 IN (${placeholders})`
          )
          .bind(...chunk)
      );
    }
    const lookupRes = await executeD1Batch<{ fingerprint_sha256: string }>(db, lookupStmts);
    for (const res of lookupRes) {
      for (const row of res.results || []) {
        if (row.fingerprint_sha256) existingFps.add(String(row.fingerprint_sha256));
      }
    }
  }

  const allowWeb = ['free_only', 'both', 'all', 'auto', 'web_browsing'].includes(allocationMode) ? 1 : 0;
  const allowDownload = ['free_only', 'both', 'all', 'auto', 'download'].includes(allocationMode) ? 1 : 0;
  const allowGaming = ['gaming_only', 'all', 'gaming'].includes(allocationMode) ? 1 : 0;
  const allowStatic = ['static_only', 'both', 'all', 'static_ip'].includes(allocationMode) ? 1 : 0;
  const assignedTier =
    allocationMode === 'gaming_only' || allocationMode === 'gaming'
      ? 'gaming'
      : allocationMode === 'static_only' || allocationMode === 'static_ip'
      ? 'static_ip'
      : allocationMode === 'download'
      ? 'download'
      : 'web_browsing';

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
      db
        .prepare(insertSql)
        .bind(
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
    await executeD1Batch(db, insertStmts);
    await invalidateNodesCache(db, kv, upstashEnv?.PUBLIC_BASE_URL || null, upstashEnv);
    if (upstashEnv) {
      await flushNodeAndSubCachesUpstash(upstashEnv);
    }
  }

  return { added: insertStmts.length, duplicates };
}

async function handleAdminOutboundSubmission(
  env: Env,
  chatId: number,
  text: string,
  allocationMode: string,
  bypassConditions = false
): Promise<void> {
  await ensureSchemaColumns(env.DB);
  const trimmed = text.trim();
  const bypassBadge = bypassConditions ? '\n🔓 حالت واردسازی: <b>بدون شرایط (Bypass Filter)</b>' : '';

  // Subscription URL support (Pasargad / Marzban / X-UI / Hiddify / Clash YAML / sing-box JSON)
  if (/^https?:\/\/\S+$/i.test(trimmed) && !trimmed.includes('\n') && !trimmed.includes('\r')) {
    const fetchDiag = await fetchAndParseSubscriptionUrl(trimmed, { bypassConditions });
    if (!fetchDiag.ok) {
      const httpLine = fetchDiag.httpStatus ? `\n📡 کد HTTP: <code>${fetchDiag.httpStatus}</code>` : '';
      const snippetLine = fetchDiag.payloadSnippet
        ? `\n📄 نمونه پاسخ دریافتی:\n<code>${escapeHtml(fetchDiag.payloadSnippet)}</code>`
        : '';
      const sampleReason = fetchDiag.rejectionReasons[0]
        ? `\n📌 دلیل نمونه رد شدن:\n<i>${escapeHtml(fetchDiag.rejectionReasons[0])}</i>`
        : '';
      await tgSendMessage(
        env,
        chatId,
        `❌ <b>خطا در پردازش لینک سابسکریپشن</b>\n\n` +
          `${escapeHtml(fetchDiag.errorSummary ?? 'خطا در پردازش لینک سابسکریپشن.')}${httpLine}${sampleReason}${snippetLine}`
      );
      return;
    }

    const { added, duplicates } = await batchInsertOfficialOutboundsD1(
      env.DB,
      fetchDiag.nodes,
      allocationMode,
      env.SENTRA_KV,
      bypassConditions,
      env
    );

    const category =
      allocationMode === 'gaming_only' || allocationMode === 'gaming'
        ? 'gaming'
        : allocationMode === 'static_only' || allocationMode === 'static_ip'
        ? 'static_ip'
        : allocationMode === 'download'
        ? 'download'
        : 'web_browsing';

    await env.DB.prepare(
      `INSERT INTO subscription_sources (
         category, sub_url, tag, submitted_by_user_id, status,
         total_nodes, healthy_nodes, bypass_conditions, last_sync_at
       ) VALUES (?, ?, ?, NULL, 'active', ?, ?, ?, CURRENT_TIMESTAMP)`
    )
      .bind(
        category,
        fetchDiag.url,
        bypassConditions ? `Sub Bypass (${category})` : `Sub (${category})`,
        fetchDiag.nodes.length,
        added,
        bypassConditions ? 1 : 0
      )
      .run();

    await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
    await flushNodeAndSubCachesUpstash(env);
    await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

    const gamingNote =
      allocationMode === 'gaming_only' || allocationMode === 'all'
        ? '\n\n🎮 <b>بخش گیمینگ به صورت خودکار در کل اکوسیستم فعال شد!</b>'
        : '';

    await tgSendMessage(
      env,
      chatId,
      `✅ <b>سابسکریپشن با موفقیت پردازش و ثبت شد</b>\n\n` +
        `🔹 نودهای اضافه شده: <b>${added}</b>\n` +
        `♻️ نودهای تکراری (SHA-256): <b>${duplicates}</b>\n` +
        `⚠️ خطوط نامعتبر: <b>${fetchDiag.skipped}</b>\n` +
        `📦 فرمت شناسایی‌شده: <code>${escapeHtml(fetchDiag.detectedFormat)}</code>\n` +
        `🎯 تخصیص: <code>${escapeHtml(allocationMode)}</code>${bypassBadge}${gamingNote}`
    );
    return;
  }

  // Multi-line URIs, full sing-box/Xray JSON configs, or Clash YAML pasted directly
  const isMultiOrComplex =
    trimmed.includes('\n') ||
    trimmed.includes('\r') ||
    trimmed.startsWith('[') ||
    (() => {
      if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
        try {
          const obj = JSON.parse(trimmed) as Record<string, unknown>;
          return Array.isArray(obj.outbounds) || typeof obj.protocol === 'string';
        } catch {
          return false;
        }
      }
      return false;
    })();

  if (isMultiOrComplex) {
    const parsedMulti = await parseSubscriptionPayload(trimmed, { bypassConditions });
    if (parsedMulti.nodes.length === 0) {
      const sampleReason = parsedMulti.rejectionReasons[0]
        ? `\n\n📌 دلیل نمونه رد شدن:\n<i>${escapeHtml(parsedMulti.rejectionReasons[0])}</i>`
        : '';
      await tgSendMessage(
        env,
        chatId,
        `❌ هیچ نود معتبری در ورودی ارسال‌شده شناسایی نشد (فرمت: <code>${escapeHtml(
          parsedMulti.detectedFormat
        )}</code>).${sampleReason}`
      );
      return;
    }

    const { added, duplicates } = await batchInsertOfficialOutboundsD1(
      env.DB,
      parsedMulti.nodes,
      allocationMode,
      env.SENTRA_KV,
      bypassConditions,
      env
    );
    await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

    const gamingNote =
      allocationMode === 'gaming_only' || allocationMode === 'all'
        ? '\n\n🎮 <b>بخش گیمینگ به صورت خودکار در کل اکوسیستم فعال شد!</b>'
        : '';

    await tgSendMessage(
      env,
      chatId,
      `✅ <b>نودهای ارسال‌شده با موفقیت ثبت شدند</b>\n\n` +
        `🔹 نودهای اضافه شده: <b>${added}</b>\n` +
        `♻️ نودهای تکراری (SHA-256): <b>${duplicates}</b>\n` +
        `⚠️ موارد ردشده: <b>${parsedMulti.skipped}</b>\n` +
        `📦 فرمت: <code>${escapeHtml(parsedMulti.detectedFormat)}</code>\n` +
        `🎯 تخصیص: <code>${escapeHtml(allocationMode)}</code>${bypassBadge}${gamingNote}`
    );
    return;
  }

  // Single proxy URI or raw Sing-box JSON
  let parsed: Awaited<ReturnType<typeof parseOutboundInput>>;
  try {
    parsed = await parseOutboundInput(trimmed, { bypassConditions });
  } catch (err) {
    await tgSendMessage(
      env,
      chatId,
      `❌ ${escapeHtml(err instanceof Error ? err.message : 'لینک نامعتبر است.')}`
    );
    return;
  }

  const audit = auditOutboundSecurity(parsed.protocol, parsed.config_json, { bypassConditions });
  if (!audit.passed) {
    await tgSendMessage(
      env,
      chatId,
      `🚫 <b>رد امنیتی اوتباند:</b> ${escapeHtml(audit.reason || 'پروتکل ناامن')}`
    );
    return;
  }

  const res = await insertOfficialOutboundD1(
    env.DB,
    parsed,
    allocationMode,
    env.SENTRA_KV,
    bypassConditions,
    env
  );
  if (res.duplicate) {
    await tgSendMessage(
      env,
      chatId,
      '⚠️ این نود با اثرانگشت SHA-256 یکسان قبلاً در دیتابیس ثبت شده است.'
    );
    return;
  }
  await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

  const gamingNote =
    allocationMode === 'gaming_only' || allocationMode === 'all'
      ? '\n\n🎮 <b>بخش گیمینگ در کل اکوسیستم (ربات و اپلیکیشن‌ها) فعال شد!</b>'
      : '';

  await tgSendMessage(
    env,
    chatId,
    `✅ <b>اوتباند رسمی با موفقیت اضافه شد</b>\n\n` +
      `🏷 برچسب: <b>${escapeHtml(parsed.tag)}</b>\n` +
      `📡 پروتکل: <code>${escapeHtml(parsed.protocol)}</code>\n` +
      `🌍 کشور: ${escapeHtml(parsed.country_name)}\n` +
      `🔐 اثرانگشت: <code>${parsed.fingerprint_sha256.slice(0, 16)}...</code>\n` +
      `🎯 تخصیص: <code>${escapeHtml(allocationMode)}</code>${bypassBadge}${gamingNote}`
  );
}

const ADMIN_TIER_CONFIG: Record<
  string,
  { tier: string; planTier: 'free' | 'pro' | 'flow_plus'; limitBytes: number; specialQuotaBytes: number; label: string }
> = {
  lite: {
    tier: 'Sentra Lite',
    planTier: 'free',
    limitBytes: 10 * GIB_BYTES,
    specialQuotaBytes: 0,
    label: 'Free (رایگان)',
  },
  gaming: {
    tier: 'Sentra Flow+',
    planTier: 'flow_plus',
    limitBytes: 500 * GIB_BYTES,
    specialQuotaBytes: FLOW_PLUS_SPECIAL_QUOTA_BYTES,
    label: 'Flow+ (50GB Special)',
  },
  static: {
    tier: 'Sentra Pro',
    planTier: 'pro',
    limitBytes: 200 * GIB_BYTES,
    specialQuotaBytes: PRO_SPECIAL_QUOTA_BYTES,
    label: 'Pro (30GB Static IP)',
  },
  pro: {
    tier: 'Sentra Pro',
    planTier: 'pro',
    limitBytes: 200 * GIB_BYTES,
    specialQuotaBytes: PRO_SPECIAL_QUOTA_BYTES,
    label: 'Pro (30GB Static IP)',
  },
  flow: {
    tier: 'Sentra Flow+',
    planTier: 'flow_plus',
    limitBytes: 500 * GIB_BYTES,
    specialQuotaBytes: FLOW_PLUS_SPECIAL_QUOTA_BYTES,
    label: 'Flow+ (50GB Special)',
  },
};

function buildAdminPanelHomeView(
  access: AdminAccess = { isAdmin: true, isSuperAdmin: true, permissions: ['*'] },
  wgGamingEnabled = false,
  firefoxSubEnabled = true
): { text: string; replyMarkup: Record<string, unknown> } {
  const rows: Array<Array<{ text: string; callback_data: string }>> = [];

  if (hasAdminPermission(access, 'outbounds')) {
    rows.push([
      { text: '➕ افزودن نود رسمی', callback_data: 'adm_add_node' },
      { text: '➕ افزودن نود بدون شرایط', callback_data: 'adm_add_node_bypass' },
    ]);
    rows.push([
      { text: '📋 مدیریت نودها (مشاهده / حذف)', callback_data: 'adm_list_nodes' },
      { text: '🔗 منابع سابسکریپشن', callback_data: 'adm_sub_sources' },
    ]);
    rows.push([
      { text: '📥 اوتباندهای اهدایی (در انتظار)', callback_data: 'adm_pending_nodes' },
    ]);
    rows.push([
      { text: '🛰 نودهای وایرگارد گیمینگ', callback_data: 'adm_wg_nodes_menu' },
    ]);
  }

  if (hasAdminPermission(access, 'users')) {
    rows.push([
      { text: '👥 مدیریت کاربران', callback_data: 'adm_manage_subs' },
      { text: '💳 فیش‌های مالی (در انتظار)', callback_data: 'adm_pending_donations' },
    ]);
  }

  if (hasAdminPermission(access, 'licenses')) {
    rows.push([{ text: '🎟 کد تخفیف و لایسنس', callback_data: 'adm_licenses_menu' }]);
  }

  if (hasAdminPermission(access, 'broadcast')) {
    rows.push([
      { text: '📢 پیام همگانی', callback_data: 'admin_broadcast' },
      { text: '🧹 برداشتن پین همگانی‌ها', callback_data: 'admin_unpin_broadcasts' },
    ]);
  }

  if (access.isSuperAdmin) {
    rows.push([{ text: '🖥 مدیریت پنل‌های هسته', callback_data: 'admin_panels_menu' }]);
    rows.push([
      { text: '➕ اهدای پنل VPN', callback_data: 'panel_mgr:donate' },
      { text: '📋 پنل‌های اهدایی', callback_data: 'panel_mgr:list' },
    ]);
    rows.push([{ text: '📊 آمار مصرف پنل‌ها', callback_data: 'panel_mgr:usage' }]);
    rows.push([
      {
        text: wgGamingEnabled
          ? '🎮 وایرگارد گیمینگ: 🟢 فعال'
          : '🎮 وایرگارد گیمینگ: 🔴 غیرفعال (قفل)',
        callback_data: 'admin_toggle_wg_gaming',
      },
    ]);
    rows.push([
      {
        text: '🌀 تولید خودکار اکانت WARP رایگان',
        callback_data: 'admin_provision_warp',
      },
    ]);
    rows.push([
      {
        text: firefoxSubEnabled
          ? '🦊 فایرفاکس در سابسکریپشن: 🟢 فعال'
          : '🦊 فایرفاکس در سابسکریپشن: 🔴 غیرفعال',
        callback_data: 'admin_toggle_firefox_sub',
      },
    ]);
    rows.push([{ text: '🛡 مدیریت ادمین‌ها', callback_data: 'adm_admins' }]);
    rows.push([
      { text: '📦 بروزرسانی فایل نصبی ربات', callback_data: 'adm_update_release_file' },
      { text: '💾 دریافت بکاپ فوری', callback_data: 'adm_backup_now' },
    ]);
    rows.push([{ text: '📊 آمار سیستم', callback_data: 'adm_stats' }]);
  }

  rows.push([{ text: '🏠 بازگشت به منوی اصلی', callback_data: 'user_menu_home' }]);

  const roleDesc = access.isSuperAdmin
    ? 'مدیر کل (دسترسی کامل)'
    : `ادمین سطح‌بندی‌شده (${access.permissions.length > 0 ? access.permissions.join(', ') : 'بدون دسترسی فعال'})`;

  return {
    text:
      `🛠 <b>پنل مدیریت Sentra Platform (Cloudflare D1)</b>\n` +
      `🛡 نقش شما: <b>${escapeHtml(roleDesc)}</b>\n` +
      `🎮 تونل وایرگارد گیمینگ: <b>${wgGamingEnabled ? '🟢 فعال' : '🔴 غیرفعال (قفل)'}</b>\n` +
      `🦊 سرورهای Edge فایرفاکس در سابسکریپشن: <b>${firefoxSubEnabled ? '🟢 فعال' : '🔴 غیرفعال'}</b>\n\n` +
      `از منوی زیر بخش مورد نظر خود را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: rows,
    },
  };
}

async function buildAdminPanelHomeViewWithFlags(
  env: Env,
  access: AdminAccess = { isAdmin: true, isSuperAdmin: true, permissions: ['*'] }
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const [wgEnabled, ffEnabled] = await Promise.all([
    isWgGamingEnabled(env.DB, env.SENTRA_KV),
    getFirefoxEdgeSubEnabled(env),
  ]);
  return buildAdminPanelHomeView(access, wgEnabled, ffEnabled);
}

async function buildAdminWgNodesView(
  env: Env,
  access: AdminAccess
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const wgEnabled = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
  const nodes = await listWgGamingNodes(env.DB, false);
  const lines = nodes.map((n) => {
    const statusIcon = n.is_active === 1 ? '🟢' : '🔴';
    return (
      `${statusIcon} <b>#${n.id} ${escapeHtml(n.name)}</b> [${escapeHtml(n.region)}]\n` +
      `   🌐 <code>${escapeHtml(n.endpoint)}</code> | MTU: <code>${n.mtu}</code> | 🎮 <code>${escapeHtml(n.supported_games)}</code>`
    );
  });

  const rows: Array<Array<{ text: string; callback_data: string }>> = [];
  if (access.isSuperAdmin) {
    rows.push([
      {
        text: wgEnabled
          ? '🎮 وایرگارد گیمینگ: 🟢 فعال (کلیک برای قفل)'
          : '🎮 وایرگارد گیمینگ: 🔴 غیرفعال (کلیک برای فعال‌سازی)',
        callback_data: 'admin_toggle_wg_gaming',
      },
    ]);
  }
  rows.push([{ text: '➕ افزودن نود وایرگارد گیمینگ', callback_data: 'adm_wg_node_add' }]);

  for (const n of nodes.slice(0, 12)) {
    const safeWgName = sanitizeTelegramText(n.name, 14, 'WG');
    rows.push([
      {
        text: `${n.is_active === 1 ? '⏸ غیرفعال‌سازی' : '▶️ فعال‌سازی'} #${n.id} ${safeWgName}`,
        callback_data: `adm_wg_node_toggle:${n.id}`,
      },
      {
        text: `🗑 حذف #${n.id}`,
        callback_data: `adm_wg_node_del:${n.id}`,
      },
    ]);
  }
  rows.push([{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]);

  return {
    text:
      `🛰 <b>مدیریت نودهای وایرگارد گیمینگ (wg_gaming_nodes)</b>\n` +
      `🔐 وضعیت سراسری: <b>${wgEnabled ? '🟢 فعال' : '🔴 غیرفعال (قفل توسط ادمین)'}</b>\n` +
      `📊 تعداد نودها: <b>${nodes.length}</b> (${nodes.filter((n) => n.is_active === 1).length} فعال)\n\n` +
      (lines.length > 0
        ? lines.join('\n')
        : '<i>هنوز نود وایرگارد گیمینگی ثبت نشده است.</i>'),
    replyMarkup: { inline_keyboard: rows },
  };
}

function buildCorePanelCancelMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [[{ text: '❌ انصراف', callback_data: 'admin_add_panel_cancel' }]],
  };
}

function buildCorePanelInboundMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [
      [{ text: '✅ استفاده از پیش‌فرض (1)', callback_data: 'admin_add_panel_inbound_default' }],
      [{ text: '❌ انصراف', callback_data: 'admin_add_panel_cancel' }],
    ],
  };
}

function buildCorePanelAuthRetryMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [
      [
        { text: '👤 تغییر نام کاربری', callback_data: 'admin_add_panel_retry_username' },
        { text: '🌐 تغییر آدرس پنل (URL)', callback_data: 'admin_add_panel_retry_url' },
      ],
      [{ text: '❌ انصراف', callback_data: 'admin_add_panel_cancel' }],
    ],
  };
}

function buildCorePanelApiKeyRetryMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [
      [{ text: '🌐 تغییر آدرس پنل (URL)', callback_data: 'admin_add_panel_retry_url' }],
      [{ text: '❌ انصراف', callback_data: 'admin_add_panel_cancel' }],
    ],
  };
}

function buildAdminAddPanelTypeView(): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `➕ <b>افزودن پنل هسته جدید (مرحله ۱)</b>\n\n` +
      `لطفاً نوع پنل بالادستی مورد نظر خود را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '🛡 پاسارگارد (PasarGuard)', callback_data: 'admin_add_panel_type:pasarguard' }],
        [{ text: '🌐 مرزبان (Marzban)', callback_data: 'admin_add_panel_type:marzban' }],
        [{ text: '⚡ 3x-ui (X-UI)', callback_data: 'admin_add_panel_type:3xui' }],
        [{ text: '🚀 هیدیفای (Hiddify)', callback_data: 'admin_add_panel_type:hiddify' }],
        [{ text: '❌ انصراف', callback_data: 'admin_add_panel_cancel' }],
      ],
    },
  };
}

async function verifyAndSaveWizardCorePanel(
  env: Env,
  params: {
    chatId: number;
    telegramId: number;
    panelType: 'pasarguard' | 'marzban' | '3xui' | 'hiddify';
    name: string;
    baseUrl: string;
    username: string | null;
    secret: string;
    inboundId: number;
  }
): Promise<void> {
  const renormalized = normalizeCorePanelBaseUrl(params.baseUrl);
  const effectiveBaseUrl = renormalized.ok ? renormalized.baseUrl : params.baseUrl.replace(/\/+$/, '');

  const liveTest = await testCorePanelConnection(env, {
    id: 0,
    panel_type: params.panelType,
    base_url: effectiveBaseUrl,
    username: params.username,
    secret: params.secret,
    inbound_id: params.inboundId,
  });

  if (!liveTest.ok) {
    if (params.panelType === 'hiddify') {
      await setBotState(env.DB, params.telegramId, 'awaiting_panel_api_key', {
        panelType: params.panelType,
        name: params.name,
        baseUrl: effectiveBaseUrl,
      });
      await tgSendMessage(
        env,
        params.chatId,
        `❌ <b>احراز هویت / اتصال به پنل ناموفق بود!</b>\n` +
          `🌐 آدرس تست‌شده: <code>${escapeHtml(sanitizeTelegramText(effectiveBaseUrl, 140))}</code>\n` +
          `🔍 خطا: <code>${escapeHtml(sanitizeTelegramText(liveTest.error || 'Auth failed', 280))}</code>\n\n` +
          `لطفاً کلید API صحیح را دوباره ارسال کنید، آدرس پنل را اصلاح کنید یا انصراف دهید:`,
        buildCorePanelApiKeyRetryMarkup()
      );
      return;
    }

    await setBotState(env.DB, params.telegramId, 'awaiting_panel_password', {
      panelType: params.panelType,
      name: params.name,
      baseUrl: effectiveBaseUrl,
      username: params.username,
      inboundId: params.inboundId,
    });
    await tgSendMessage(
      env,
      params.chatId,
      `❌ <b>احراز هویت / اتصال به پنل ناموفق بود!</b>\n` +
        `🌐 آدرس تست‌شده: <code>${escapeHtml(sanitizeTelegramText(effectiveBaseUrl, 140))}</code>\n` +
        `🔍 خطا: <code>${escapeHtml(sanitizeTelegramText(liveTest.error || 'Auth failed', 280))}</code>\n\n` +
        `لطفاً رمز عبور (Password) صحیح را دوباره وارد کنید، نام کاربری یا آدرس پنل را تغییر دهید یا انصراف دهید:`,
      buildCorePanelAuthRetryMarkup()
    );
    return;
  }

  const created = await createCorePanelRecord(env.DB, {
    name: params.name,
    panelType: params.panelType,
    baseUrl: liveTest.normalizedBaseUrl || effectiveBaseUrl,
    username: params.username,
    secret: params.secret,
    inboundId: params.inboundId,
    lastHealthMs: liveTest.latencyMs,
  });

  await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
  await flushNodeAndSubCachesUpstash(env);
  await clearBotState(env.DB, params.telegramId);
  await tgSendMessage(
    env,
    params.chatId,
    `✅ پنل با موفقیت متصل و ذخیره شد (${liveTest.latencyMs}ms)\n\n` +
      `🖥 نام: <b>${escapeHtml(sanitizeTelegramText(created.name, 48, 'Panel'))}</b>\n` +
      `🔸 نوع: <code>${escapeHtml(created.panel_type)}</code>\n` +
      `🌐 آدرس: <code>${escapeHtml(sanitizeTelegramText(created.base_url, 128))}</code>`,
    {
      inline_keyboard: [
        [{ text: '🖥 مدیریت پنل‌های هسته', callback_data: 'admin_panels_menu' }],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    }
  );
}

async function buildAdminPanelsMenuView(
  env: Env,
  noticeHtml?: string
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const panels = await listCorePanels(env.DB);
  const countsMap = new Map<number, number>();
  try {
    const countRows = await env.DB
      .prepare('SELECT panel_id, COUNT(*) AS cnt FROM users WHERE panel_id IS NOT NULL GROUP BY panel_id')
      .all<{ panel_id: number; cnt: number }>();
    for (const r of countRows.results || []) {
      countsMap.set(Number(r.panel_id), Number(r.cnt || 0));
    }
  } catch {
    // non-fatal
  }

  const lines = panels.map((p) => {
    const icon = p.is_active === 1 ? '🟢' : '🔴';
    const safeName = sanitizeTelegramText(p.name, 32, 'Panel');
    const healthLabel =
      typeof p.last_health_ms === 'number' && p.last_health_ms > 0
        ? `${p.last_health_ms}ms`
        : 'تست‌نشده';
    const assignedCount = countsMap.get(p.id) ?? 0;
    return (
      `${icon} <b>${escapeHtml(safeName)}</b> | <code>${escapeHtml(p.panel_type)}</code> | ` +
      `<code>${escapeHtml(healthLabel)}</code> (👥 ${assignedCount})\n` +
      `   🌐 <code>${escapeHtml(sanitizeTelegramText(p.base_url, 64))}</code>`
    );
  });

  const rows: Array<Array<{ text: string; callback_data: string }>> = panels.map((p) => {
    const icon = p.is_active === 1 ? '🟢' : '🔴';
    const safeName = truncateTelegramText(p.name, 18, 'Panel');
    const healthText =
      typeof p.last_health_ms === 'number' && p.last_health_ms > 0
        ? `${p.last_health_ms}ms`
        : '-';
    return [
      {
        text: sanitizeTelegramText(`${icon} ${safeName} | ${p.panel_type} | ${healthText}`, 64, 'Panel'),
        callback_data: `admin_panel_view:${p.id}`,
      },
    ];
  });

  rows.push([{ text: '➕ افزودن پنل جدید', callback_data: 'admin_add_panel_start' }]);
  rows.push([{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]);

  const prefix = noticeHtml ? `${noticeHtml}\n\n` : '';
  return {
    text:
      `${prefix}🖥 <b>مدیریت پنل‌های هسته (Multi-Panel Core Manager)</b>\n` +
      `📊 تعداد پنل‌های ثبت‌شده: <b>${panels.length}</b> (${panels.filter((p) => p.is_active === 1).length} فعال)\n\n` +
      (lines.length > 0
        ? lines.join('\n')
        : '<i>هنوز هیچ پنل بالادستی (PasarGuard / Marzban / 3x-ui / Hiddify) ثبت نشده است.</i>'),
    replyMarkup: { inline_keyboard: rows },
  };
}

async function buildAdminPanelDetailView(
  env: Env,
  panelId: number,
  noticeHtml?: string
): Promise<{ text: string; replyMarkup: Record<string, unknown> } | null> {
  const panel = await getCorePanelById(env.DB, panelId);
  if (!panel) return null;

  let assignedUsers = 0;
  try {
    const cntRow = await env.DB
      .prepare('SELECT COUNT(*) AS cnt FROM users WHERE panel_id = ?')
      .bind(panel.id)
      .first<{ cnt: number }>();
    assignedUsers = Number(cntRow?.cnt || 0);
  } catch {
    assignedUsers = 0;
  }

  const safeName = sanitizeTelegramText(panel.name, 48, 'Panel');
  const statusLabel = panel.is_active === 1 ? '🟢 فعال' : '🔴 غیرفعال';
  const healthText =
    typeof panel.last_health_ms === 'number' && panel.last_health_ms > 0
      ? `${panel.last_health_ms}ms`
      : 'نامشخص';
  const prefix = noticeHtml ? `${noticeHtml}\n\n` : '';

  return {
    text:
      `${prefix}🖥 <b>جزئیات پنل #${panel.id} — ${escapeHtml(safeName)}</b>\n\n` +
      `🔸 نوع پنل: <code>${escapeHtml(panel.panel_type)}</code> (${escapeHtml(CORE_PANEL_TYPE_LABELS[panel.panel_type])})\n` +
      `📌 وضعیت: <b>${statusLabel}</b>\n` +
      `🌐 آدرس: <code>${escapeHtml(sanitizeTelegramText(panel.base_url, 128))}</code>\n` +
      (panel.username
        ? `👤 نام کاربری ادمین: <code>${escapeHtml(sanitizeTelegramText(panel.username, 64))}</code>\n`
        : '') +
      (panel.panel_type === '3xui' ? `🎯 Inbound ID: <code>${panel.inbound_id}</code>\n` : '') +
      `⚡️ پینگ آخرین تست: <code>${escapeHtml(healthText)}</code>\n` +
      `👥 کاربران متصل به این پنل: <b>${assignedUsers}</b>`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🔌 تست اتصال', callback_data: `admin_panel_test:${panel.id}` },
          { text: '⏯ فعال/غیرفعال', callback_data: `admin_panel_toggle:${panel.id}` },
        ],
        [{ text: '🗑 حذف پنل', callback_data: `admin_panel_delete:${panel.id}` }],
        [{ text: '🔙 بازگشت به لیست پنل‌ها', callback_data: 'admin_panels_menu' }],
      ],
    },
  };
}

async function tryProvisionCoreAccount(
  env: Env,
  params: {
    userId: number;
    subscriptionId?: number | null;
    connectCode?: string | null;
    dataLimitBytes: number;
    expiresAtIso: string;
  }
): Promise<CoreProvisionResult | null> {
  try {
    return await provisionCoreUserForAccount(env, params);
  } catch (err) {
    console.warn('[Sentra CorePanel Provision Warning]', err);
    return null;
  }
}

async function buildAdminAdminsView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const admins = await listBotAdmins(env.DB);
  const lines = admins.map((a) => {
    const permsLabel =
      a.permissions.length > 0 ? a.permissions.map((p) => `<code>${escapeHtml(p)}</code>`).join(', ') : '<i>بدون دسترسی</i>';
    return `• <b>${escapeHtml(a.name)}</b> (<code>${a.telegram_id}</code>)\n   🔑 دسترسی‌ها: ${permsLabel}`;
  });

  const adminRows: Array<Array<{ text: string; callback_data: string }>> = admins.map((a) => [
    {
      text: `⚙️ ${sanitizeTelegramText(a.name, 22, 'Admin')} (${a.telegram_id})`,
      callback_data: `adm_admin_view_${a.telegram_id}`,
    },
  ]);

  return {
    text:
      `🛡 <b>مدیریت ادمین‌های ربات (RBAC)</b>\n\n` +
      (lines.length > 0
        ? lines.join('\n')
        : '<i>هیچ ادمین فرعی در جدول bot_admins ثبت نشده است.</i>') +
      `\n\nبرای افزودن ادمین جدید یا تنظیم دسترسی‌ها از دکمه‌های زیر استفاده کنید:`,
    replyMarkup: {
      inline_keyboard: [
        ...adminRows,
        [{ text: '➕ افزودن ادمین', callback_data: 'adm_admin_add' }],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    },
  };
}

async function buildAdminAdminDetailView(
  env: Env,
  targetTelegramId: number
): Promise<{ text: string; replyMarkup: Record<string, unknown> } | null> {
  const admin = await getBotAdmin(env.DB, targetTelegramId);
  if (!admin) return null;

  const permSet = new Set<AdminPermission>(admin.permissions);
  const toggleRows: Array<Array<{ text: string; callback_data: string }>> = ADMIN_PERMISSIONS.map(
    (perm) => [
      {
        text: `${permSet.has(perm) ? '✅' : '❌'} ${ADMIN_PERMISSION_LABELS[perm]}`,
        callback_data: `adm_admin_perm_${admin.telegram_id}_${perm}`,
      },
    ]
  );

  return {
    text:
      `⚙️ <b>تنظیم دسترسی ادمین</b>\n\n` +
      `👤 نام: <b>${escapeHtml(admin.name)}</b>\n` +
      `🆔 Telegram ID: <code>${admin.telegram_id}</code>\n\n` +
      `با کلیک روی هر بخش، دسترسی آن را فعال (✅) یا غیرفعال (❌) کنید:`,
    replyMarkup: {
      inline_keyboard: [
        ...toggleRows,
        [{ text: '🗑 حذف این ادمین', callback_data: `adm_admin_del_${admin.telegram_id}` }],
        [
          { text: '🛡 لیست ادمین‌ها', callback_data: 'adm_admins' },
          { text: '🔙 پنل مدیریت', callback_data: 'adm_panel_home' },
        ],
      ],
    },
  };
}

async function buildAdminLicensesMenuView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const promos = await listRecentPromoCodes(env.DB, 5);
  const promoLines = promos.map(
    (p) =>
      `• <code>${escapeHtml(p.code)}</code> — <b>${p.discount_percent}%</b> | مصرف: ${p.used_count}/${p.max_uses} | انقضا: <code>${escapeHtml(p.expires_at.slice(0, 10))}</code>`
  );

  return {
    text:
      `🎟 <b>مدیریت کد تخفیف و صدور لایسنس</b>\n\n` +
      (promoLines.length > 0
        ? `<b>آخرین کدهای تخفیف ثبت‌شده:</b>\n${promoLines.join('\n')}\n\n`
        : '<i>هنوز کد تخفیفی ثبت نشده است.</i>\n\n') +
      `گزینه مورد نظر خود را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '➕ ساخت کد تخفیف جدید', callback_data: 'create_promo' }],
        [{ text: '🔑 صدور و ارسال کد لایسنس', callback_data: 'create_license' }],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    },
  };
}

function buildAdminCreateLicensePlanView(): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `🔑 <b>صدور کد لایسنس جدید (SENTRA-XXXX-XXXX)</b>\n\n` +
      `ابتدا پلن مورد نظر برای لایسنس را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🚀 لایسنس Sentra Pro', callback_data: 'adm_lic_plan_pro' },
          { text: '🔥 لایسنس Sentra Flow+', callback_data: 'adm_lic_plan_flow_plus' },
        ],
        [{ text: '🔙 بازگشت', callback_data: 'adm_licenses_menu' }],
      ],
    },
  };
}

const VALID_SUB_SOURCE_CATEGORIES = ['web_browsing', 'download', 'gaming', 'static_ip'] as const;
type SubSourceCategory = (typeof VALID_SUB_SOURCE_CATEGORIES)[number];

async function buildAdminSubSourcesView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  await ensureSchemaColumns(env.DB);
  const rows = await env.DB.prepare(
    `SELECT id, category, sub_url, tag, status, submitted_by_user_id, total_nodes, healthy_nodes, bypass_conditions, last_sync_at
     FROM subscription_sources
     ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
     LIMIT 10`
  ).all<{
    id: number;
    category: string;
    sub_url: string;
    tag: string | null;
    status: string | null;
    submitted_by_user_id: number | null;
    total_nodes: number;
    healthy_nodes: number;
    bypass_conditions?: number;
    last_sync_at: string;
  }>();

  const list = rows.results || [];
  const lines = list.map((s) => {
    const shortUrl = truncateTelegramText(s.sub_url, 49, s.sub_url);
    const statusIcon =
      s.status === 'pending' ? '⏳' : s.status === 'rejected' ? '❌' : '🟢';
    const bypassFlag = Number(s.bypass_conditions || 0) === 1 ? ' | 🔓 بدون شرایط' : '';
    const submitterTag = s.submitted_by_user_id ? ` | اهدایی کاربر #${s.submitted_by_user_id}` : '';
    return (
      `${statusIcon} <b>#${s.id}</b> [<code>${escapeHtml(s.category)}</code>] — نودها: <b>${s.healthy_nodes}/${s.total_nodes}</b>${bypassFlag}${submitterTag}\n` +
      `   🔗 <code>${escapeHtml(shortUrl)}</code>`
    );
  });

  const actionButtons: Array<Array<{ text: string; callback_data: string }>> = [];
  for (const src of list) {
    if (src.status === 'pending') {
      actionButtons.push([
        { text: `✅ تأیید سابلینک #${src.id}`, callback_data: `adm_subsrc_approve_${src.id}` },
        { text: `❌ رد سابلینک #${src.id}`, callback_data: `adm_subsrc_reject_${src.id}` },
      ]);
    }
  }
  const activeOrRejected = list.filter((s) => s.status !== 'pending');
  for (let i = 0; i < activeOrRejected.length; i += 2) {
    const rowBtns: Array<{ text: string; callback_data: string }> = [];
    for (const src of activeOrRejected.slice(i, i + 2)) {
      rowBtns.push({
        text: `🗑 حذف #${src.id} (${src.category})`,
        callback_data: `adm_subsrc_del_${src.id}`,
      });
    }
    actionButtons.push(rowBtns);
  }

  return {
    text:
      `🔗 <b>مدیریت منابع سابسکریپشن (subscription_sources)</b>\n\n` +
      (lines.length > 0 ? lines.join('\n') : '<i>هیچ منبع سابسکریپشنی هنوز ثبت نشده است.</i>'),
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '➕ افزودن سابلینک (استاندارد)', callback_data: 'adm_subsrc_add' },
          { text: '🔓 افزودن سابلینک بدون شرایط', callback_data: 'adm_subsrc_bypass_add' },
        ],
        ...actionButtons,
        [
          { text: '🔄 بروزرسانی', callback_data: 'adm_sub_sources' },
          { text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' },
        ],
      ],
    },
  };
}

function buildAdminAddSubSourceCategoryView(bypassConditions = false): {
  text: string;
  replyMarkup: Record<string, unknown>;
} {
  const prefix = bypassConditions ? 'adm_subsrc_bypass_cat_' : 'adm_subsrc_cat_';
  const modeHeader = bypassConditions
    ? '🔓 <b>افزودن منبع سابسکریپشن بدون شرایط (Bypass Filter)</b>\n\n' +
      'در این حالت تمام نودهای قابل‌پارس بدون فیلترهای سخت‌گیرانه TLS/Reality/Transport ذخیره می‌شوند (فقط بررسی اتصال و مسدودسازی آدرس‌های داخلی انجام می‌شود).\n\n'
    : '🔗 <b>افزودن منبع سابسکریپشن جدید</b>\n\n';

  return {
    text: `${modeHeader}ابتدا دسته‌بندی هدف برای این لینک سابسکریپشن را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🌐 وب‌گردی (web_browsing)', callback_data: `${prefix}web_browsing` },
          { text: '📥 دانلود (download)', callback_data: `${prefix}download` },
        ],
        [
          { text: '🎮 گیمینگ (gaming)', callback_data: `${prefix}gaming` },
          { text: '💎 آی‌پی ثابت (static_ip)', callback_data: `${prefix}static_ip` },
        ],
        [{ text: '🔙 بازگشت به منابع سابسکریپشن', callback_data: 'adm_sub_sources' }],
      ],
    },
  };
}

async function handleAdminSubSourceSubmission(
  env: Env,
  chatId: number,
  rawUrl: string,
  category: SubSourceCategory,
  bypassConditions = false
): Promise<void> {
  await ensureSchemaColumns(env.DB);
  let validUrl: URL;
  try {
    validUrl = validateExternalHttpsUrl(rawUrl.trim());
  } catch (err) {
    await tgSendMessage(
      env,
      chatId,
      `❌ ${escapeHtml(err instanceof Error ? err.message : 'لینک سابسکریپشن نامعتبر است.')}`,
      { inline_keyboard: [[{ text: '🔙 منابع سابسکریپشن', callback_data: 'adm_sub_sources' }]] }
    );
    return;
  }

  let totalNodes = 0;
  let addedNodes = 0;
  let duplicates = 0;
  let skipped = 0;
  let detectedFormat = 'unknown';
  let fetchWarning = '';

  const fetchDiag = await fetchAndParseSubscriptionUrl(validUrl.toString(), { bypassConditions });
  if (fetchDiag.ok) {
    totalNodes = fetchDiag.nodes.length;
    skipped = fetchDiag.skipped;
    detectedFormat = fetchDiag.detectedFormat;
    const batchRes = await batchInsertOfficialOutboundsD1(
      env.DB,
      fetchDiag.nodes,
      category,
      env.SENTRA_KV,
      bypassConditions,
      env
    );
    addedNodes = batchRes.added;
    duplicates = batchRes.duplicates;
  } else {
    skipped = fetchDiag.skipped;
    detectedFormat = fetchDiag.detectedFormat;
    const snippetInfo = fetchDiag.payloadSnippet
      ? `\n📄 نمونه پاسخ: <code>${escapeHtml(fetchDiag.payloadSnippet)}</code>`
      : '';
    fetchWarning =
      `\n⚠️ <b>هشدار دریافت اولیه:</b> ${escapeHtml(fetchDiag.errorSummary ?? 'خطا در دریافت اولیه سابسکریپشن.')}${snippetInfo}\n` +
      `<i>منبع در دیتابیس ذخیره شد تا در اجرای بعدی Quality Engine مجدداً بررسی شود.</i>`;
  }

  await env.DB.prepare(
    `INSERT INTO subscription_sources (
       category, sub_url, tag, submitted_by_user_id, status,
       total_nodes, healthy_nodes, bypass_conditions, last_sync_at
     ) VALUES (?, ?, ?, NULL, 'active', ?, ?, ?, CURRENT_TIMESTAMP)`
  )
    .bind(
      category,
      validUrl.toString(),
      bypassConditions ? `Source Bypass (${category})` : `Source (${category})`,
      totalNodes,
      addedNodes,
      bypassConditions ? 1 : 0
    )
    .run();

  await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
  await flushNodeAndSubCachesUpstash(env);
  await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

  const gamingNote =
    category === 'gaming' && addedNodes > 0
      ? '\n\n🎮 <b>بخش گیمینگ به صورت خودکار در کل اکوسیستم فعال شد!</b>'
      : '';
  const bypassNote = bypassConditions ? '\n🔓 حالت: <b>بدون شرایط (Bypass Filter)</b>' : '';

  await tgSendMessage(
    env,
    chatId,
    `✅ <b>منبع سابسکریپشن جدید ثبت شد</b>\n\n` +
      `📂 دسته‌بندی: <code>${escapeHtml(category)}</code>${bypassNote}\n` +
      `📦 فرمت: <code>${escapeHtml(detectedFormat)}</code>\n` +
      `🔗 آدرس: <code>${escapeHtml(validUrl.toString())}</code>\n` +
      `🔹 نودهای ثبت‌شده: <b>${addedNodes}</b> از <b>${totalNodes}</b> (تکراری: ${duplicates} | نامعتبر: ${skipped})${fetchWarning}${gamingNote}`,
    {
      inline_keyboard: [
        [{ text: '🔗 مشاهده لیست منابع', callback_data: 'adm_sub_sources' }],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    }
  );
}

interface PendingNodeRow {
  id: number;
  donor_user_id: number | null;
  tag: string;
  protocol: string;
  server_address: string;
  server_port: number;
  country_name: string;
  created_at: string;
  donor_telegram_id: number | null;
  donor_first_name: string | null;
  donor_username: string | null;
}

async function buildAdminPendingNodesView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const rows = await env.DB.prepare(
    `SELECT
       d.id, d.donor_user_id, d.tag, d.protocol, d.server_address, d.server_port,
       d.country_name, d.created_at,
       u.telegram_id AS donor_telegram_id, u.first_name AS donor_first_name, u.username AS donor_username
     FROM donated_outbounds d
     LEFT JOIN users u ON u.id = d.donor_user_id
     WHERE d.status = 'pending'
     ORDER BY d.id ASC
     LIMIT 5`
  ).all<PendingNodeRow>();

  const list = rows.results || [];
  const lines = list.map((n) => {
    const donor = n.donor_username
      ? `@${escapeHtml(n.donor_username)}`
      : n.donor_first_name
      ? escapeHtml(n.donor_first_name)
      : 'ناشناس';
    return (
      `🔹 <b>نود #${n.id}</b> — <code>${escapeHtml(n.protocol)}</code>\n` +
      `   🏷 ${escapeHtml(sanitizeTelegramText(n.tag, 32, 'Node'))} | 🌍 ${escapeHtml(n.country_name)}\n` +
      `   🌐 <code>${escapeHtml(n.server_address)}:${n.server_port}</code> | 👤 اهداکننده: ${donor}`
    );
  });

  const actionRows: Array<Array<{ text: string; callback_data: string }>> = list.map((n) => [
    { text: `✅ تأیید اوتباند #${n.id}`, callback_data: `adm_node_approve_${n.id}` },
    { text: `❌ رد اوتباند #${n.id}`, callback_data: `adm_node_reject_${n.id}` },
  ]);

  return {
    text:
      `📥 <b>اوتباندهای اهدایی در انتظار تأیید (${list.length})</b>\n\n` +
      (lines.length > 0 ? lines.join('\n\n') : '<i>✅ هیچ اوتباند/سابلینک اهدایی در انتظار تأیید وجود ندارد.</i>'),
    replyMarkup: {
      inline_keyboard: [
        ...actionRows,
        [
          { text: '🔄 بروزرسانی', callback_data: 'adm_pending_nodes' },
          { text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' },
        ],
      ],
    },
  };
}

interface PendingDonationRow {
  id: number;
  user_id: number;
  amount: number;
  receipt_file_id: string;
  status: string;
  created_at: string;
  telegram_id: number | null;
  username: string | null;
  first_name: string;
}

async function buildAdminPendingDonationsView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const rows = await env.DB.prepare(
    `SELECT
       d.id, d.user_id, d.amount, d.receipt_file_id, d.status, d.created_at,
       u.telegram_id, u.username, u.first_name
     FROM donations d
     JOIN users u ON u.id = d.user_id
     WHERE d.status = 'pending'
     ORDER BY d.id ASC
     LIMIT 5`
  ).all<PendingDonationRow>();

  const list = rows.results || [];
  const lines = list.map((d) => {
    const userLabel = d.username
      ? `${escapeHtml(d.first_name)} (@${escapeHtml(d.username)})`
      : `${escapeHtml(d.first_name)} (ID:${d.telegram_id ?? 'N/A'})`;
    const refPreview = d.receipt_file_id.startsWith('text_ref:')
      ? `کد پیگیری: <code>${escapeHtml(safeTruncate(d.receipt_file_id.slice('text_ref:'.length), 51))}</code>`
      : `فایل فیش: <code>${escapeHtml(safeTruncate(d.receipt_file_id, 24))}...</code>`;
    return (
      `💳 <b>فیش #DON-${d.id}</b> — <b>${d.amount.toLocaleString('en-US')} تومان</b>\n` +
      `   👤 ${userLabel}\n` +
      `   🧾 ${refPreview} | 📅 ${escapeHtml(d.created_at.slice(0, 16))}`
    );
  });

  const actionRows: Array<Array<{ text: string; callback_data: string }>> = list.map((d) => [
    { text: `✅ تأیید #DON-${d.id}`, callback_data: `adm_don_approve_${d.id}` },
    { text: `❌ رد #DON-${d.id}`, callback_data: `adm_don_reject_${d.id}` },
  ]);

  return {
    text:
      `💳 <b>فیش‌های مالی در انتظار تأیید (${list.length})</b>\n\n` +
      (lines.length > 0 ? lines.join('\n\n') : '<i>✅ هیچ فیش مالی در انتظار بررسی وجود ندارد.</i>'),
    replyMarkup: {
      inline_keyboard: [
        ...actionRows,
        [
          { text: '🔄 بروزرسانی', callback_data: 'adm_pending_donations' },
          { text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' },
        ],
      ],
    },
  };
}

function buildAdminAddNodeView(bypassConditions = false): {
  text: string;
  replyMarkup: Record<string, unknown>;
} {
  const prefix = bypassConditions ? 'adm_ob_bypass_alloc_' : 'adm_ob_alloc_';
  const header = bypassConditions
    ? '🔓 <b>افزودن نود بدون شرایط (Bypass Filter)</b>\n\n' +
      'در این حالت تمام محدودیت‌های سخت‌گیرانه TLS / Reality / SNI / ALPN و لیست سفید ترنسپورت‌ها (مثل xhttp، splithttp، kcp و JSON خام sing-box) نادیده گرفته می‌شوند و تنظیمات اصلی نود بدون تغییر حفظ می‌گردد.\n\n'
    : '➕ <b>افزودن نود یا ساب‌لینک (Serverless D1)</b>\n\n';

  const modeSwitchRow = bypassConditions
    ? [{ text: '🔒 تغییر به حالت استاندارد (فیلتر امنیتی)', callback_data: 'adm_add_node' }]
    : [{ text: '➕ افزودن نود بدون شرایط', callback_data: 'adm_add_node_bypass' }];

  return {
    text: `${header}بخش هدف برای تخصیص نود یا لینک سابسکریپشن را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '🌐 بخش رایگان (وب‌گردی + دانلود)', callback_data: `${prefix}free_only` }],
        [{ text: '🎮 بخش گیمینگ (فعال‌سازی خودکار گیمینگ)', callback_data: `${prefix}gaming_only` }],
        [{ text: '💎 بخش آی‌پی ثابت (ترید و جمنای)', callback_data: `${prefix}static_only` }],
        [{ text: '🔥 کل اکوسیستم (همه حالت‌ها)', callback_data: `${prefix}all` }],
        modeSwitchRow,
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    },
  };
}

function formatManagedNodeShortButton(node: ManagedAdminNode): string {
  const shortTag =
    node.badge === '[Admin]'
      ? '🛡'
      : node.badge === '[WG-Gaming]'
        ? '🛰'
        : '🌾';
  const nameTrimmed = truncateTelegramText(node.name, 18, 'Node');
  const pingPart = node.latencyMs > 0 ? ` · ${node.latencyMs}ms` : '';
  return sanitizeTelegramText(
    `${shortTag} #${node.id} ${nameTrimmed} (${node.countryCode}${pingPart})`,
    undefined,
    'Node'
  );
}

async function buildAdminNodesView(
  env: Env,
  requestedPage = 0,
  noticeHtml?: string
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const pageData = await getManagedNodesPage(env.DB, requestedPage, ADMIN_NODES_PAGE_SIZE);

  const lines = pageData.items.map((n, idx) => {
    const num = pageData.page * pageData.pageSize + idx + 1;
    const pingText = n.latencyMs > 0 ? ` · <b>${n.latencyMs}ms</b>` : '';
    const safeName = sanitizeTelegramText(n.name, 32, 'Node');
    return (
      `${num}. 🟢 <code>${escapeHtml(n.badge)}</code> <b>#${n.id}</b> ` +
      `<code>${escapeHtml(n.protocol)}</code> | ${escapeHtml(safeName)} ` +
      `(${escapeHtml(n.countryCode)})${pingText}\n` +
      `   ↳ <code>${escapeHtml(n.endpoint)}</code> · ${escapeHtml(sanitizeTelegramText(n.extraInfo, 64))}`
    );
  });

  const headerNotice = noticeHtml ? `${noticeHtml}\n\n` : '';
  const text =
    `${headerNotice}📋 <b>مدیریت نودهای فعال (مشاهده / حذف)</b>\n\n` +
    `🔹 کل نودهای فعال: <b>${pageData.total}</b> ` +
    `(صفحه <b>${pageData.page + 1}</b> از <b>${pageData.totalPages}</b>)\n` +
    `🛡 <code>[Admin]</code>: <b>${pageData.counts.admin}</b> | ` +
    `🛰 <code>[WG-Gaming]</code>: <b>${pageData.counts.wgGaming}</b> | ` +
    `🌾 <code>[Harvested]</code>: <b>${pageData.counts.harvested}</b>\n\n` +
    (lines.length > 0
      ? lines.join('\n')
      : '<i>هیچ نود فعالی در دیتابیس یافت نشد.</i>');

  const keyboard: Array<Array<{ text: string; callback_data: string }>> = [];

  for (const node of pageData.items) {
    keyboard.push([
      {
        text: formatManagedNodeShortButton(node),
        callback_data: `adm_mnode_view:${node.source}:${node.id}:${pageData.page}`,
      },
      {
        text: '🗑 حذف',
        callback_data: `adm_mnode_del:${node.source}:${node.id}:${pageData.page}`,
      },
    ]);
  }

  if (pageData.totalPages > 1) {
    const navRow: Array<{ text: string; callback_data: string }> = [];
    if (pageData.page > 0) {
      navRow.push({
        text: '⬅️ قبلی',
        callback_data: `adm_list_nodes:${pageData.page - 1}`,
      });
    }
    navRow.push({
      text: `📄 ${pageData.page + 1}/${pageData.totalPages}`,
      callback_data: `adm_list_nodes:${pageData.page}`,
    });
    if (pageData.page < pageData.totalPages - 1) {
      navRow.push({
        text: 'بعدی ➡️',
        callback_data: `adm_list_nodes:${pageData.page + 1}`,
      });
    }
    keyboard.push(navRow);
  }

  keyboard.push([
    { text: '🧹 پاک‌سازی نودهای آفلاین / خراب', callback_data: 'adm_nodes_prune' },
  ]);
  keyboard.push([
    { text: '➕ افزودن نود جدید', callback_data: 'adm_add_node' },
    { text: '➕ افزودن نود بدون شرایط', callback_data: 'adm_add_node_bypass' },
  ]);
  keyboard.push([
    { text: '🔄 بروزرسانی', callback_data: `adm_list_nodes:${pageData.page}` },
    { text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' },
  ]);

  return {
    text,
    replyMarkup: { inline_keyboard: keyboard },
  };
}

function buildManagedNodeDetailView(
  node: ManagedAdminNode,
  page: number
): { text: string; replyMarkup: Record<string, unknown> } {
  const pingLabel = node.latencyMs > 0 ? `${node.latencyMs}ms` : 'نامشخص';
  return {
    text:
      `🔎 <b>جزئیات نود فعال</b>\n\n` +
      `🏷 دسته: <code>${escapeHtml(node.badge)}</code> (<code>${escapeHtml(node.source)}</code>)\n` +
      `🆔 شناسه: <code>#${node.id}</code>\n` +
      `📛 نام: <b>${escapeHtml(node.name)}</b>\n` +
      `⚙️ پروتکل: <code>${escapeHtml(node.protocol)}</code>\n` +
      `🌍 منطقه/کشور: <code>${escapeHtml(node.countryCode)}</code>\n` +
      `🌐 آدرس (Endpoint): <code>${escapeHtml(node.endpoint)}</code>\n` +
      `⚡ تأخیر (Ping): <b>${escapeHtml(pingLabel)}</b>\n` +
      `📌 وضعیت: <code>${escapeHtml(node.status)}</code>\n` +
      `ℹ️ جزئیات: ${escapeHtml(node.extraInfo)}`,
    replyMarkup: {
      inline_keyboard: [
        [
          {
            text: '🗑 حذف دائمی این نود',
            callback_data: `adm_mnode_del:${node.source}:${node.id}:${page}`,
          },
        ],
        [
          { text: '🔙 بازگشت به لیست نودها', callback_data: `adm_list_nodes:${page}` },
        ],
      ],
    },
  };
}

function buildManagedNodeDeleteConfirmView(
  node: ManagedAdminNode,
  page: number
): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `⚠️ <b>تأیید حذف نود</b>\n\n` +
      `آیا از حذف دائمی نود زیر مطمئن هستید؟\n\n` +
      `🏷 <code>${escapeHtml(node.badge)}</code> <b>#${node.id}</b> — <b>${escapeHtml(node.name)}</b>\n` +
      `⚙️ <code>${escapeHtml(node.protocol)}</code> | 🌐 <code>${escapeHtml(node.endpoint)}</code>\n\n` +
      `پس از تأیید، نود از دیتابیس D1 حذف و تمام کش‌های لبه (Upstash/KV/Snapshot) بلافاصله پاک‌سازی می‌شوند.`,
    replyMarkup: {
      inline_keyboard: [
        [
          {
            text: '✅ بله، حذف قطعی',
            callback_data: `adm_mnode_del_ok:${node.source}:${node.id}:${page}`,
          },
          {
            text: '❌ انصراف',
            callback_data: `adm_list_nodes:${page}`,
          },
        ],
      ],
    },
  };
}

function buildAdminPruneNodesConfirmView(): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `🧹 <b>تأیید پاک‌سازی نودهای آفلاین و خراب</b>\n\n` +
      `این عملیات تمام نودهای غیرفعال، ردشده، قرنطینه‌شده، دارای خطای متوالی بالا (<code>fail_count ≥ 3</code> یا <code>consecutive_failures ≥ 2</code>) و نودهای وایرگارد غیرفعال را از D1 پاک کرده و کش‌های سیستم را بلافاصله بروزرسانی می‌کند.\n\n` +
      `آیا ادامه می‌دهید؟`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '✅ بله، پاک‌سازی شود', callback_data: 'adm_nodes_prune_ok' },
          { text: '❌ انصراف', callback_data: 'adm_list_nodes:0' },
        ],
      ],
    },
  };
}

function parseManagedNodeCallbackPayload(
  rawSuffix: string
): { source: AdminNodeSource; nodeId: number; page: number } | null {
  const parts = rawSuffix.split(':');
  if (parts.length < 2) return null;
  const source = parseAdminNodeSource(parts[0]);
  const nodeId = Number(parts[1]);
  const page = Math.max(0, Math.floor(Number(parts[2] || 0) || 0));
  if (!source || !Number.isSafeInteger(nodeId) || nodeId <= 0) {
    return null;
  }
  return { source, nodeId, page };
}

interface AdminSubSummaryRow {
  id: number;
  user_id: number;
  tier: string;
  connect_code?: string | null;
  token: string;
  status: string;
  upload_bytes: number;
  download_bytes: number;
  used_bytes?: number;
  quota_bytes?: number;
  traffic_limit_bytes: number;
  expires_at: string;
  telegram_id: number | null;
  username: string | null;
  first_name: string;
}

async function buildAdminSubscriptionsView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const rows = await env.DB.prepare(
    `SELECT
       s.id, s.user_id, s.tier, s.connect_code, s.token, s.status,
       s.upload_bytes, s.download_bytes, s.used_bytes, s.quota_bytes, s.traffic_limit_bytes, s.expires_at,
       u.telegram_id, u.username, u.first_name
     FROM subscriptions s
     JOIN users u ON u.id = s.user_id
     ORDER BY s.id DESC
     LIMIT 8`
  ).all<AdminSubSummaryRow>();

  const list = rows.results || [];
  const lines = list.map((r) => {
    const icon = r.status === 'active' ? '🟢' : '🔴';
    const rawUsed = Math.max(Number(r.used_bytes || 0), Number(r.upload_bytes || 0) + Number(r.download_bytes || 0));
    const rawQuota = Number(r.quota_bytes || 0) > 0 ? Number(r.quota_bytes) : Number(r.traffic_limit_bytes || 0);
    const usedGb = formatGb(rawUsed);
    const limitGb = formatGb(rawQuota);
    const identity = r.username
      ? `@${escapeHtml(r.username)}`
      : r.telegram_id
      ? `ID:${r.telegram_id}`
      : escapeHtml(r.first_name);
    const codePart = r.connect_code ? ` | کد: <code>${escapeHtml(r.connect_code)}</code>` : '';
    return (
      `${icon} <b>#${r.id}</b> ${identity} — <b>${escapeHtml(r.tier)}</b>${codePart}\n` +
      `   📊 ${usedGb}/${limitGb} GB | 📅 ${escapeHtml(r.expires_at.slice(0, 10))}`
    );
  });

  const subButtons: Array<Array<{ text: string; callback_data: string }>> = [];
  for (let i = 0; i < list.length; i += 2) {
    const rowBtns: Array<{ text: string; callback_data: string }> = [];
    for (const item of list.slice(i, i + 2)) {
      const label = item.username
        ? `@${sanitizeTelegramText(item.username, 24)}`
        : `#${item.id} (${sanitizeTelegramText(item.first_name, 10, 'User')})`;
      rowBtns.push({ text: `⚙️ ${label}`, callback_data: `adm_sub_view_${item.id}` });
    }
    subButtons.push(rowBtns);
  }

  return {
    text:
      `👥 <b>مدیریت سابسکریپشن‌ها و کاربران</b>\n\n` +
      (lines.length > 0 ? lines.join('\n') : '<i>هیچ سابسکریپشنی یافت نشد.</i>') +
      `\n\nبرای دادن/گرفتن اشتراک یا ویرایش پلن، کاربر را انتخاب کنید یا با Telegram ID، @username یا کد اتصال ۸ رقمی جستجو کنید:`,
    replyMarkup: {
      inline_keyboard: [
        ...subButtons,
        [
          { text: '🔎 جستجوی کاربر (ID / @user / کد ۸ رقمی)', callback_data: 'adm_sub_search' },
          { text: '🔄 بروزرسانی', callback_data: 'adm_manage_subs' },
        ],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    },
  };
}

function formatDeviceOsIcon(os: string | null | undefined): string {
  const normalized = (os || '').toLowerCase();
  if (normalized.includes('win')) return '💻';
  if (normalized.includes('android')) return '📱';
  if (normalized.includes('ios')) return '🍏';
  if (normalized.includes('mac')) return '🖥';
  if (normalized.includes('linux')) return '🐧';
  return '🌐';
}

function formatDeviceLastSeen(raw: string | null | undefined): string {
  const trimmed = (raw || '').trim();
  if (!trimmed) return 'نامشخص';
  return trimmed.replace('T', ' ').slice(0, 16);
}

function buildDevicesListSectionHtml(
  devices: DeviceSessionSummary[],
  maxConcurrentDevices: number
): string {
  const maxSlots = Math.max(1, Number(maxConcurrentDevices || 3));
  const header = `📱 <b>دستگاه‌های متصل (${devices.length} از ${maxSlots}):</b>`;
  if (devices.length === 0) {
    return `${header}\n   • <i>هیچ دستگاه فعالی ثبت نشده است.</i>`;
  }
  const lines = devices.slice(0, 8).map((d, idx) => {
    const icon = formatDeviceOsIcon(d.os);
    const name = escapeHtml(sanitizeUtf8(d.device_name || 'Sentra Client'));
    const ver = d.app_version ? ` <code>v${escapeHtml(sanitizeUtf8(d.app_version))}</code>` : '';
    const seen = escapeHtml(formatDeviceLastSeen(d.last_seen_at));
    return `   ${idx + 1}. ${icon} <b>${name}</b>${ver} — <code>${seen}</code>`;
  });
  return `${header}\n${lines.join('\n')}`;
}

async function buildAdminSubscriptionDetailView(
  env: Env,
  subId: number
): Promise<{ text: string; replyMarkup: Record<string, unknown> } | null> {
  const row = await env.DB.prepare(
    `SELECT
       s.id, s.user_id, s.tier, s.connect_code, s.token, s.status,
       s.upload_bytes, s.download_bytes, s.used_bytes, s.quota_bytes, s.traffic_limit_bytes,
       s.max_concurrent_devices, s.expires_at,
       u.telegram_id, u.username, u.first_name
     FROM subscriptions s
     JOIN users u ON u.id = s.user_id
     WHERE s.id = ?
     LIMIT 1`
  )
    .bind(subId)
    .first<AdminSubSummaryRow & { max_concurrent_devices?: number }>();

  if (!row) return null;

  const rawUsed = Math.max(Number(row.used_bytes || 0), Number(row.upload_bytes || 0) + Number(row.download_bytes || 0));
  const rawQuota = Number(row.quota_bytes || 0) > 0 ? Number(row.quota_bytes) : Number(row.traffic_limit_bytes || 0);
  const usedGb = formatGb(rawUsed);
  const limitGb = formatGb(rawQuota);
  const statusLabel = row.status === 'active' ? '🟢 فعال' : `🔴 ${escapeHtml(row.status)}`;
  const activeDevices = await listSubscriptionDevices(env.DB, row.id).catch(() => []);
  const devicesBlock = buildDevicesListSectionHtml(
    activeDevices,
    Number(row.max_concurrent_devices || 3)
  );

  return {
    text:
      `⚙️ <b>پروفایل و مدیریت اشتراک #${row.id}</b>\n\n` +
      `👤 کاربر: <b>${escapeHtml(row.first_name)}</b>` +
      (row.username ? ` (@${escapeHtml(row.username)})` : '') +
      `\n🆔 Telegram ID: <code>${row.telegram_id ?? 'N/A'}</code>\n` +
      `🔑 کد اتصال ۸ رقمی: <code>${escapeHtml(row.connect_code || 'ثبت نشده')}</code>\n` +
      `💎 پلن فعلی: <b>${escapeHtml(row.tier)}</b>\n` +
      `📌 وضعیت: ${statusLabel}\n` +
      `📊 مصرف: <b>${usedGb} GB</b> از <b>${limitGb} GB</b>\n` +
      `📅 انقضا: <code>${escapeHtml(row.expires_at.slice(0, 10))}</code>\n` +
      `🔐 توکن: <code>${escapeHtml(row.token)}</code>\n\n` +
      `${devicesBlock}`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '➕ دادن اشتراک Pro (۳۰ روز)', callback_data: `adm_sub_grant_pro_${row.id}` },
        ],
        [
          { text: '➕ دادن اشتراک Flow+ (۳۰ روز)', callback_data: `adm_sub_grant_flow_${row.id}` },
        ],
        [
          { text: '⏳ افزودن زمان/حجم دلخواه', callback_data: `adm_sub_custom_${row.id}` },
          { text: '♻️ ریست حجم', callback_data: `adm_sub_rst_${row.id}` },
        ],
        [
          { text: '🔄 بازنشانی دستگاه‌ها', callback_data: `adm_sub_reset_devices_${row.id}` },
        ],
        [
          { text: '⬇️ تغییر به رایگان (Lite)', callback_data: `adm_sub_downgrade_${row.id}` },
          { text: '🚫 لغو و گرفتن اشتراک', callback_data: `adm_sub_revoke_${row.id}` },
        ],
        [
          { text: '👥 لیست کاربران', callback_data: 'adm_manage_subs' },
          { text: '🔙 پنل مدیریت', callback_data: 'adm_panel_home' },
        ],
      ],
    },
  };
}

async function findSubscriptionForAdmin(db: D1Database, rawQuery: string): Promise<number | null> {
  const q = rawQuery.trim();
  if (!q) return null;

  const cleanHandle = q.replace(/^@/, '');
  const numericVal = /^\d+$/.test(cleanHandle) ? Number(cleanHandle) : null;

  // 1. Check 8-digit connect_code first (exact match on subscriptions.connect_code)
  const byConnectCode = await db
    .prepare('SELECT id FROM subscriptions WHERE connect_code = ? ORDER BY id DESC LIMIT 1')
    .bind(cleanHandle)
    .first<{ id: number }>();
  if (byConnectCode) return byConnectCode.id;

  if (numericVal !== null) {
    const byTg = await db
      .prepare(
        `SELECT s.id FROM subscriptions s
         JOIN users u ON u.id = s.user_id
         WHERE u.telegram_id = ?
         ORDER BY s.id DESC LIMIT 1`
      )
      .bind(numericVal)
      .first<{ id: number }>();
    if (byTg) return byTg.id;

    const bySubId = await db
      .prepare('SELECT id FROM subscriptions WHERE id = ? LIMIT 1')
      .bind(numericVal)
      .first<{ id: number }>();
    if (bySubId) return bySubId.id;
  }

  const byToken = await db
    .prepare('SELECT id FROM subscriptions WHERE token = ? LIMIT 1')
    .bind(q)
    .first<{ id: number }>();
  if (byToken) return byToken.id;

  const byUsername = await db
    .prepare(
      `SELECT s.id FROM subscriptions s
       JOIN users u ON u.id = s.user_id
       WHERE lower(u.username) = lower(?)
       ORDER BY s.id DESC LIMIT 1`
    )
    .bind(cleanHandle)
    .first<{ id: number }>();
  return byUsername?.id ?? null;
}

async function buildAdminStatsView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const [
    userStatsRes,
    subStatsRes,
    tierBreakdownRes,
    nodeStatsRes,
    sourceStatsRes,
    pendingStatsRes,
  ] = await executeD1Batch<Record<string, unknown>>(env.DB, [
    env.DB.prepare(
      `SELECT
         COUNT(*) AS total_users,
         SUM(CASE WHEN role = 'admin' THEN 1 ELSE 0 END) AS admin_users,
         SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_users
       FROM users`
    ),
    env.DB.prepare(
      `SELECT
         COUNT(*) AS total_subs,
         SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_subs,
         SUM(upload_bytes + download_bytes) AS total_bytes
       FROM subscriptions`
    ),
    env.DB.prepare(
      `SELECT tier, COUNT(*) AS cnt FROM subscriptions WHERE status = 'active' GROUP BY tier`
    ),
    env.DB.prepare(
      `SELECT
         COUNT(*) AS total_nodes,
         SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_nodes,
         SUM(CASE WHEN is_official = 1 THEN 1 ELSE 0 END) AS official_nodes,
         SUM(CASE WHEN status = 'active' AND allow_gaming = 1 THEN 1 ELSE 0 END) AS gaming_nodes,
         SUM(CASE WHEN status = 'active' AND allow_static_ip = 1 THEN 1 ELSE 0 END) AS static_nodes
       FROM donated_outbounds`
    ),
    env.DB.prepare('SELECT COUNT(*) AS total_sources FROM subscription_sources'),
    env.DB.prepare(
      `SELECT
         (SELECT COUNT(*) FROM donated_outbounds WHERE status = 'pending') AS pending_nodes,
         (SELECT COUNT(*) FROM donations WHERE status = 'pending') AS pending_donations,
         (SELECT COUNT(*) FROM support_tickets WHERE status = 'open') AS open_tickets`
    ),
  ]);

  const userStats = (userStatsRes?.results?.[0] as unknown as
    | { total_users: number; admin_users: number | null; active_users: number | null }
    | undefined) ?? null;
  const subStats = (subStatsRes?.results?.[0] as unknown as
    | { total_subs: number; active_subs: number | null; total_bytes: number | null }
    | undefined) ?? null;
  const tierBreakdown = {
    results: ((tierBreakdownRes?.results || []) as unknown) as Array<{ tier: string; cnt: number }>,
  };
  const nodeStats = (nodeStatsRes?.results?.[0] as unknown as
    | {
        total_nodes: number;
        active_nodes: number | null;
        official_nodes: number | null;
        gaming_nodes: number | null;
        static_nodes: number | null;
      }
    | undefined) ?? null;
  const sourceStats = (sourceStatsRes?.results?.[0] as unknown as
    | { total_sources: number }
    | undefined) ?? null;
  const pendingStats = (pendingStatsRes?.results?.[0] as unknown as
    | { pending_nodes: number; pending_donations: number; open_tickets: number }
    | undefined) ?? null;

  const gamingLive =
    (nodeStats?.gaming_nodes || 0) > 0 || (await hasActiveGamingOutbounds(env.DB, env.SENTRA_KV));
  const tierLines = (tierBreakdown.results || [])
    .map((t) => `   • ${escapeHtml(t.tier)}: <b>${t.cnt}</b>`)
    .join('\n');

  const text =
    `📊 <b>آمار زنده Sentra Platform (Cloudflare D1)</b>\n\n` +
    `👥 <b>کاربران:</b> ${userStats?.total_users || 0} (فعال: ${userStats?.active_users || 0} | ادمین: ${userStats?.admin_users || 0})\n` +
    `🎫 <b>سابسکریپشن‌ها:</b> ${subStats?.total_subs || 0} (فعال: ${subStats?.active_subs || 0})\n` +
    (tierLines ? `${tierLines}\n` : '') +
    `📈 <b>کل ترافیک مصرفی:</b> ${formatGb(subStats?.total_bytes || 0)} GB\n\n` +
    `🌐 <b>نودها و اوتباندها:</b> ${nodeStats?.total_nodes || 0} (سالم/فعال: ${nodeStats?.active_nodes || 0} | رسمی: ${nodeStats?.official_nodes || 0})\n` +
    `   • گیمینگ فعال: <b>${nodeStats?.gaming_nodes || 0}</b> | آی‌پی ثابت: <b>${nodeStats?.static_nodes || 0}</b>\n` +
    `   • منابع سابسکریپشن ثبت‌شده: <b>${sourceStats?.total_sources || 0}</b>\n\n` +
    `⏳ <b>صف بررسی مدیریت:</b> اوتباند اهدایی (${pendingStats?.pending_nodes || 0}) | فیش مالی (${pendingStats?.pending_donations || 0}) | تیکت باز (${pendingStats?.open_tickets || 0})\n` +
    `🎮 <b>وضعیت بخش گیمینگ:</b> ${gamingLive ? 'فعال ✅' : 'به‌زودی ⏳'}`;

  return {
    text,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '🔄 بروزرسانی آمار', callback_data: 'adm_stats' }],
        [
          { text: '🔙 پنل مدیریت', callback_data: 'adm_panel_home' },
          { text: '🏠 منوی اصلی', callback_data: 'user_menu_home' },
        ],
      ],
    },
  };
}

async function sendOrEditView(
  env: Env,
  chatId: number,
  messageId: number | undefined,
  view: { text: string; replyMarkup: Record<string, unknown> }
): Promise<void> {
  if (messageId) {
    const edited = await tgEditMessageText(env, chatId, messageId, view.text, view.replyMarkup);
    if (edited) return;
  }
  await tgSendMessage(env, chatId, view.text, view.replyMarkup);
}

// ==============================================================================
// User Panel View Builders (Shared between Reply Keyboard & Inline Callbacks)
// ==============================================================================

function buildCancelStateInlineMarkup(): Record<string, unknown> {
  return {
    inline_keyboard: [[{ text: '❌ انصراف و بازگشت', callback_data: 'user_cancel_state' }]],
  };
}

function buildUserMenuHomeView(
  user: UserRow | null,
  sub: SubscriptionRow | null,
  isAdmin: boolean,
  _env?: Env
): { text: string; replyMarkup: Record<string, unknown> } {
  const isPaidActive = isActivePaidSubscription(sub);
  const planStatusLabel = isPaidActive ? 'اشتراک فعال (Paid)' : 'رایگان (Free)';
  const safeName = user ? escapeTelegramHtml(user.first_name || 'کاربر عزیز') : '';

  const greeting = user
    ? `✨ <b>به SentraVPN خوش آمدید، ${safeName}!</b>\n\n` +
      `🛡 اتصال سریع، پایدار و ضدفیلتر با مسیریابی هوشمند.\n\n` +
      `💎 وضعیت اشتراک: <b>${escapeTelegramHtml(planStatusLabel)}</b>\n\n` +
      `👇 از <b>منوی اصلی SentraVPN</b> بخش مورد نظر خود را انتخاب کنید:`
    : `✨ <b>به SentraVPN خوش آمدید!</b>\n\n` +
      `🛡 اتصال سریع، پایدار و ضدفیلتر با مسیریابی هوشمند.\n\n` +
      `برای شروع، ثبت‌نام یا ورود انجام دهید:`;

  const inlineRows: Array<Array<{ text: string; callback_data: string }>> = user
    ? [
        [{ text: '👤 حساب کاربری', callback_data: 'user_account' }],
        [
          { text: '🆓 اتصال رایگان', callback_data: 'free_connect_guide' },
          {
            text: isActivePaidSubscription(sub) ? '🔄 تمدید اشتراک جامع' : '💎 خرید اشتراک جامع',
            callback_data: 'user_upgrade',
          },
        ],
        [
          { text: '🤝 اهدای اوتباند / سابلینک', callback_data: 'user_donate_outbound' },
          { text: '🍎 اتصال آیفون (ویژه اشتراکی)', callback_data: 'ios_connect_guide' },
        ],
        [
          { text: '📥 دانلود اپلیکیشن', callback_data: 'user_download_app' },
          { text: '📖 راهنمای اتصال', callback_data: 'user_guide' },
        ],
        [
          { text: '🎁 دعوت از دوستان', callback_data: 'user_referral_menu' },
          { text: '🎫 پشتیبانی و تیکت', callback_data: 'user_support' },
        ],
      ]
    : [
        [{ text: '📝 ثبت‌نام جدید', callback_data: 'auth_register_new' }],
        [{ text: '🔑 ورود به حساب موجود (اتصال به اپلیکیشن)', callback_data: 'auth_login_app' }],
      ];

  if (isAdmin) {
    inlineRows.push([{ text: '🛠 ورود به پنل مدیریت', callback_data: 'adm_panel_home' }]);
  }

  return {
    text: greeting,
    replyMarkup: { inline_keyboard: inlineRows },
  };
}

function buildUnlinkedAccountAuthView(): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `👋 <b>به بخش حساب کاربری SentraVPN خوش آمدید!</b>\n\n` +
      `برای دریافت <b>کد اتصال ۸ رقمی اختصاصی</b>، مشاهده وضعیت مصرف و همگام‌سازی یکپارچه حساب خود بین ربات تلگرام و اپلیکیشن SentraVPN، لطفاً یکی از گزینه‌های زیر را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '📝 ثبت‌نام جدید', callback_data: 'auth_register_new' }],
        [{ text: '🔑 ورود به حساب موجود (اتصال به اپلیکیشن)', callback_data: 'auth_login_app' }],
      ],
    },
  };
}

async function ensureSubscriptionConnectCode(
  db: D1Database,
  sub: SubscriptionRow
): Promise<string> {
  if (sub.connect_code && /^\d{8}$/.test(sub.connect_code)) {
    return sub.connect_code;
  }
  const code = await generateUniqueConnectCode(db);
  await db
    .prepare(
      'UPDATE subscriptions SET connect_code = ?, account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
    )
    .bind(code, sub.id)
    .run();
  sub.connect_code = code;
  sub.account_rev = Number(sub.account_rev ?? 1) + 1;
  return code;
}

async function buildUserAccountView(
  env: Env,
  user: UserRow,
  sub: SubscriptionRow
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const connectCode = await ensureSubscriptionConnectCode(env.DB, sub);
  const planTier = resolvePlanTier(sub);
  const statusLabel =
    planTier === 'free' && sub.status !== 'disabled'
      ? '🟢 فعال'
      : sub.status === 'active'
      ? '🟢 فعال'
      : sub.status === 'expired'
      ? '🟡 منقضی‌شده'
      : sub.status === 'depleted'
      ? '🟠 اتمام حجم'
      : '🔴 غیرفعال';

  let planHeader = '🆓 <b>پلن فعلی:</b> رایگان (Free)';
  let quotaSection = '';
  const hasUsedTrial = Number(sub.has_used_special_trial || 0) === 1;
  const specialQuotaBytes = Math.max(0, Number(sub.special_quota_bytes || 0));
  const specialUsedBytes = Math.max(
    Number(sub.special_used_bytes || 0),
    Math.round(Number(sub.static_ip_used_mb || 0) * MIB_BYTES)
  );
  const liveUsedBytes = Math.max(
    Number(sub.used_bytes || 0),
    Number(sub.upload_bytes || 0) + Number(sub.download_bytes || 0)
  );
  const explicitQuotaBytes = Math.max(0, Number(sub.quota_bytes || 0));

  const isPaidActive = isActivePaidSubscription(sub);
  const dualQuotas = resolveDualQuotaSnapshot(sub);
  const strictMaxDevices = resolveStrictMaxDevices(sub.max_concurrent_devices);

  if (!isPaidActive) {
    quotaSection =
      `📊 <b>حجم:</b> نامحدود ♾️ (فقط در Hiddify / sing-box)\n` +
      `💡 <i>برای استفاده از اپلیکیشن رسمی، آی‌پی ثابت (۵۰ گیگ) و وایرگارد گیمینگ (۲۰ گیگ) اشتراک جامع تهیه کنید.</i>`;
  } else {
    planHeader = `💎 <b>پلن فعلی:</b> ${UNIFIED_PLAN_DISPLAY_FA}`;
    const staticUsedGb = formatGb(dualQuotas.used_static_bytes);
    const staticTotalGb = formatGb(dualQuotas.quota_static_bytes);
    const staticRemGb = formatGb(dualQuotas.static_ip.remaining_bytes);
    const gamingUsedGb = formatGb(dualQuotas.used_gaming_bytes);
    const gamingTotalGb = formatGb(dualQuotas.quota_gaming_bytes);
    const gamingRemGb = formatGb(dualQuotas.gaming_wireguard.remaining_bytes);
    quotaSection =
      `🛡 <b>سهمیه آی‌پی ثابت (Static IP):</b>\n` +
      `   • مصرف: <b>${staticUsedGb} GB</b> از <b>${staticTotalGb} GB</b> (باقیمانده: <b>${staticRemGb} GB</b>)\n` +
      `   • <code>${buildProgressBar(dualQuotas.used_static_bytes, dualQuotas.quota_static_bytes)}</code>\n\n` +
      `🎮 <b>سهمیه وایرگارد گیمینگ (Gaming WireGuard):</b> 🟢 فعال\n` +
      `   • مصرف: <b>${gamingUsedGb} GB</b> از <b>${gamingTotalGb} GB</b> (باقیمانده: <b>${gamingRemGb} GB</b>)\n` +
      `   • <code>${buildProgressBar(dualQuotas.used_gaming_bytes, dualQuotas.quota_gaming_bytes)}</code>\n` +
      `🎯 <b>DNS هوشمند گیمینگ:</b> 🟢 فعال (بدون مصرف حجم VPN)`;
  }

  const inlineRows: Array<Array<{ text: string; callback_data: string }>> = [];
  if (isPaidActive) {
    inlineRows.push([
      {
        text: '🔐 تنظیم / تغییر نام کاربری و رمز عبور',
        callback_data: 'user_setup_credentials',
      },
    ]);
    inlineRows.push([
      {
        text: '🍎 اتصال آیفون (ویژه اشتراکی)',
        callback_data: 'ios_connect_guide',
      },
    ]);
  } else {
    inlineRows.push([
      {
        text: '🆓 اتصال رایگان (Hiddify / sing-box)',
        callback_data: 'free_connect_guide',
      },
    ]);
  }
  inlineRows.push([
    { text: '🎁 دعوت از دوستان', callback_data: 'user_referral_menu' },
    { text: '🔄 بازنشانی دستگاه‌ها', callback_data: 'user_reset_devices' },
  ]);
  inlineRows.push([
    { text: isPaidActive ? '🔄 تمدید اشتراک جامع' : '💎 خرید اشتراک جامع', callback_data: 'user_upgrade' },
    { text: '📥 دانلود اپلیکیشن', callback_data: 'user_download_app' },
  ]);
  inlineRows.push([
    { text: '🎫 تیکت‌های من', callback_data: 'user_support' },
    { text: '🔄 بروزرسانی', callback_data: 'user_account' },
  ]);
  inlineRows.push([{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }]);

  const activeDevices = await listSubscriptionDevices(env.DB, sub.id, strictMaxDevices).catch(() => []);
  const devicesBlock = buildDevicesListSectionHtml(
    activeDevices,
    strictMaxDevices
  );

  const botUsername = (env.BOT_USERNAME || 'sentraconnect_bot').replace(/^@/, '').trim();
  const referralCode = await ensureUserReferralCode(env.DB, user.id, user.referral_code);
  const referralCount = Math.max(0, Number(user.referral_count || 0));
  const referralBonusDays = Math.max(0, Number(user.referral_bonus_days || 0));
  const referralLink = buildReferralDeepLink(botUsername, referralCode);

  const displayName =
    [user.first_name, user.last_name].filter(Boolean).join(' ').trim() ||
    user.username ||
    'کاربر SentraVPN';
  const numericUserId = user.telegram_id ? String(user.telegram_id) : String(user.id);
  const expiresMs = Date.parse(sub.expires_at);
  const remainingDays = Number.isFinite(expiresMs)
    ? Math.max(0, Math.ceil((expiresMs - Date.now()) / (24 * 60 * 60 * 1000)))
    : 0;
  const validityLine =
    planTier === 'free'
      ? `⏳ <b>اعتبار:</b> دائمی (بدون محدودیت زمانی)`
      : `⏳ <b>اعتبار زمانی باقیمانده:</b> <b>${remainingDays} روز</b> (تا <code>${escapeHtml(sub.expires_at.slice(0, 10))}</code>)`;

  return {
    text:
      `👤 <b>حساب کاربری SentraVPN</b>\n\n` +
      `🪪 <b>نام:</b> ${escapeHtml(displayName)}\n` +
      `🆔 <b>آیدی عددی:</b> <code>${escapeHtml(numericUserId)}</code>\n` +
      `🔑 <b>کد اتصال ۸ رقمی اختصاصی (برای کپی ضربه بزنید):</b>\n` +
      `<code>${escapeHtml(connectCode)}</code>\n\n` +
      (sub.core_sub_url
        ? `🔗 <b>لینک سابسکریپشن مستقیم (Core):</b>\n<code>${escapeHtml(sanitizeTelegramText(sub.core_sub_url, 256))}</code>\n\n`
        : '') +
      `${planHeader}\n` +
      `📌 <b>وضعیت:</b> ${statusLabel}\n` +
      `${validityLine}\n\n` +
      `${devicesBlock}\n\n` +
      `${quotaSection}\n\n` +
      `🎁 <b>دعوت دوستان (+${REFERRAL_BONUS_DAYS} روز هدیه برای هر دعوت):</b>\n` +
      `   • تعداد دعوت موفق: <b>${referralCount}</b> نفر (پاداش: <b>+${referralBonusDays} روز</b>)\n` +
      `   • لینک دعوت اختصاصی:\n<code>${escapeHtml(referralLink)}</code>\n\n` +
      `💡 <i>این کد ۸ رقمی را مستقیماً داخل اپلیکیشن رسمی SentraVPN وارد کنید.</i>`,
    replyMarkup: { inline_keyboard: inlineRows },
  };
}

async function buildUserReferralView(
  env: Env,
  user: UserRow
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const botUsername = (env.BOT_USERNAME || 'sentraconnect_bot').replace(/^@/, '').trim();
  const referralCode = await ensureUserReferralCode(env.DB, user.id, user.referral_code);
  const referralCount = Math.max(0, Number(user.referral_count || 0));
  const referralBonusDays = Math.max(0, Number(user.referral_bonus_days || 0));
  const referralLink = buildReferralDeepLink(botUsername, referralCode);

  const text = sanitizeTelegramText(
    `🎁 <b>دعوت از دوستان و دریافت اشتراک هدیه</b>\n\n` +
      `با اشتراک‌گذاری لینک دعوت اختصاصی خود، به ازای هر دوست جدیدی که برای اولین‌بار اشتراک یا تست خود را در ربات فعال کند، <b>+${REFERRAL_BONUS_DAYS} روز</b> به اعتبار اشتراک شما اضافه می‌شود!\n\n` +
      `🔗 <b>لینک دعوت اختصاصی شما (برای کپی ضربه بزنید):</b>\n` +
      `<code>${escapeHtml(referralLink)}</code>\n\n` +
      `👥 <b>دوستان دعوت‌شده:</b> <b>${referralCount} نفر</b>\n` +
      `⏳ <b>مجموع روزهای هدیه دریافتی:</b> <b>+${referralBonusDays} روز</b>`,
    3800
  );

  return {
    text,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '👤 حساب کاربری', callback_data: 'user_account' }],
        [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
      ],
    },
  };
}

function buildUserUpgradeView(
  sub: SubscriptionRow | null,
  appliedPromo?: PromoCodeRow | null
): { text: string; replyMarkup: Record<string, unknown> } {
  const isPaidActive = isActivePaidSubscription(sub);
  const currentLabel = isPaidActive ? UNIFIED_PLAN_DISPLAY_FA : 'رایگان (فقط در ربات تلگرام)';

  const price1m = appliedPromo
    ? applyDiscountToman(UNIFIED_1M_PRICE_TOMAN, appliedPromo.discount_percent)
    : UNIFIED_1M_PRICE_TOMAN;
  const price3m = appliedPromo
    ? applyDiscountToman(UNIFIED_3M_PRICE_TOMAN, appliedPromo.discount_percent)
    : UNIFIED_3M_PRICE_TOMAN;

  const promoSuffix = appliedPromo ? `:${appliedPromo.id}` : '';
  const promoBanner = appliedPromo
    ? `🏷 <b>کد تخفیف فعال:</b> <code>${escapeHtml(appliedPromo.code)}</code> (<b>${appliedPromo.discount_percent}% تخفیف</b>)\n\n`
    : '';

  const price1mDisplay = appliedPromo
    ? `${price1m.toLocaleString('en-US')} تومان <s>${UNIFIED_1M_PRICE_TOMAN.toLocaleString('en-US')}</s>`
    : `${UNIFIED_1M_PRICE_TOMAN.toLocaleString('en-US')} تومان`;
  const price3mDisplay = appliedPromo
    ? `${price3m.toLocaleString('en-US')} تومان <s>${UNIFIED_3M_PRICE_TOMAN.toLocaleString('en-US')}</s>`
    : `${UNIFIED_3M_PRICE_TOMAN.toLocaleString('en-US')} تومان`;

  return {
    text:
      `💎 <b>${UNIFIED_PLAN_DISPLAY_FA}</b>\n\n` +
      `وضعیت فعلی شما: <b>${escapeHtml(currentLabel)}</b>\n` +
      `${promoBanner}` +
      `تمام امکانات SentraVPN در یک اشتراک یکپارچه و بدون قفل در اختیار شماست:\n\n` +
      `• 🛡 <b>۵۰ گیگابایت سهمیه آی‌پی ثابت (Static IP)</b> مخصوص ترید، هوش مصنوعی و حساب‌های بین‌المللی\n` +
      `• 🎮 <b>۲۰ گیگابایت سهمیه وایرگارد گیمینگ (Gaming WireGuard)</b> با تونل اختصاصی هر بازی\n` +
      `• 🎯 <b>DNS هوشمند گیمینگ و رفع تحریم</b> فعال و نامحدود (بدون سربار VPN)\n` +
      `• 📱 اتصال هم‌زمان تا <b>حداکثر ${STRICT_MAX_DEVICES} دستگاه</b> (ویندوز، اندروید و آیفون)\n\n` +
      `📦 <b>دوره‌های اشتراک جامع:</b>\n` +
      `• <b>۱ ماهه (۳۰ روز):</b> <b>${price1mDisplay}</b>\n` +
      `• <b>۳ ماهه (۹۰ روز):</b> <b>${price3mDisplay}</b>\n\n` +
      `💡 برای استفاده رایگان، از بخش «🆓 اتصال رایگان» (Hiddify / sing-box) استفاده کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [
          {
            text: `💎 اشتراک ۱ ماهه (۳۰ روز · ${price1m.toLocaleString('en-US')} تومان)`,
            callback_data: `user_submit_receipt_1m${promoSuffix}`,
          },
        ],
        [
          {
            text: `🔥 اشتراک ۳ ماهه (۹۰ روز · ${price3m.toLocaleString('en-US')} تومان)`,
            callback_data: `user_submit_receipt_3m${promoSuffix}`,
          },
        ],
        [
          { text: '🔑 فعال‌سازی کد لایسنس', callback_data: 'user_redeem_license' },
          { text: '🏷 اعمال کد تخفیف', callback_data: 'user_apply_promo' },
        ],
        [
          { text: '🆓 اتصال رایگان (Hiddify / sing-box)', callback_data: 'free_connect_guide' },
        ],
        [{ text: '🤝 اهدای اوتباند / سابلینک (دریافت اشتراک هدیه)', callback_data: 'user_donate_outbound' }],
        [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
      ],
    },
  };
}

function buildUserDonateMenuView(): { text: string; replyMarkup: Record<string, unknown> } {
  return {
    text:
      `🤝 <b>اهدای اوتباند/سابلینک به اکوسیستم SentraVPN</b>\n\n` +
      `با اشتراک‌گذاری اوتباند/سابلینک سالم خود، به پایداری شبکه آزاد کمک کنید و اشتراک ویژه هدیه بگیرید:\n\n` +
      `🎁 <b>توجه:</b> اگر کاربری اوتباند/سابلینکی با حجم <b>۲۰۰ گیگابایت یا بیشتر</b> اهدا کند اشتراک <b>Sentra Pro</b>، و در صورت اهدای اوتباند/سابلینک با حجم <b>۳۰۰ گیگابایت یا بیشتر</b>، اشتراک <b>Sentra Flow+</b> به‌عنوان هدیه دریافت خواهد کرد.\n\n` +
      `روش اهدا را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [{ text: '➕ اهدای اوتباند / سابلینک (کانفیگ تکی)', callback_data: 'user_donate_single_node' }],
        [{ text: '🔗 اهدای سابلینک (Subscription)', callback_data: 'user_donate_sublink' }],
        [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
      ],
    },
  };
}

function buildUserGuideView(
  platform: 'overview' | 'android' | 'windows' = 'overview'
): { text: string; replyMarkup: Record<string, unknown> } {
  let text =
    '📖 <b>راهنمای اتصال به SentraVPN</b>\n\n' +
    'اتصال به سرویس SentraVPN به‌صورت اختصاصی از طریق <b>اپلیکیشن رسمی SentraVPN</b> و <b>کد اتصال ۸ رقمی</b> انجام می‌شود.\n\n' +
    'سیستم‌عامل خود را انتخاب کنید:';

  if (platform === 'android') {
    text =
      '🤖 <b>راهنمای اتصال در اندروید</b>\n\n' +
      '۱. از بخش «📥 دانلود اپلیکیشن»، نسخه رسمی اندروید <b>SentraVPN</b> را دانلود و نصب کنید.\n' +
      '۲. وارد بخش «👤 حساب کاربری» در همین ربات شوید و روی <b>کد اتصال ۸ رقمی</b> خود ضربه بزنید تا کپی شود.\n' +
      '۳. اپلیکیشن SentraVPN را باز کرده، کد ۸ رقمی را وارد کنید و روی دکمه ورود بزنید.\n' +
      '۴. حالت دلخواه (وبگردی، دانلود، آیپی ثابت یا گیمینگ) را انتخاب کرده و متصل شوید.';
  } else if (platform === 'windows') {
    text =
      '🪟 <b>راهنمای اتصال در ویندوز</b>\n\n' +
      '۱. از بخش «📥 دانلود اپلیکیشن»، نسخه <b>Setup x64</b> یا <b>Portable x64</b> ویندوز را دریافت کنید.\n' +
      '۲. از بخش «👤 حساب کاربری» در ربات، <b>کد اتصال ۸ رقمی</b> اختصاصی خود را کپی کنید.\n' +
      '۳. برنامه SentraVPN را اجرا کرده و با کد ۸ رقمی وارد حساب خود شوید.\n' +
      '۴. سرور و حالت اتصال را انتخاب کرده و دکمه اتصال را بزنید.';
  }

  return {
    text,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🤖 راهنمای اندروید', callback_data: 'user_guide_android' },
          { text: '🪟 راهنمای ویندوز', callback_data: 'user_guide_windows' },
        ],
        [
          { text: '📥 دانلود اپلیکیشن', callback_data: 'user_download_app' },
          { text: '👤 مشاهده کد اتصال ۸ رقمی', callback_data: 'user_account' },
        ],
        [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
      ],
    },
  };
}

function formatReleasePublishedDate(iso: string | null): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  return new Date(parsed).toISOString().slice(0, 10);
}

async function buildUserDownloadAppView(
  env: Env
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const release = await getLatestGithubRelease(env);
  const publicBaseUrl = resolveIosPublicOrigin(env);
  const rawVersion = (release.version || '').trim();
  const versionLabel =
    !rawVersion || rawVersion === 'latest'
      ? 'latest'
      : rawVersion.startsWith('v')
      ? rawVersion
      : `v${rawVersion}`;
  const publishedDate = formatReleasePublishedDate(release.publishedAt);
  const androidSizeText =
    release.androidSizeMb !== null ? `${release.androidSizeMb} MB` : null;
  const windowsSizeText =
    release.windowsSizeMb !== null ? `${release.windowsSizeMb} MB` : null;

  const androidBtnLabel = androidSizeText
    ? `🤖 دانلود نسخه اندروید (${versionLabel} - ${androidSizeText})`
    : `🤖 دانلود نسخه اندروید (${versionLabel})`;
  const windowsBtnLabel = windowsSizeText
    ? `💻 دانلود نسخه ویندوز (${versionLabel} - ${windowsSizeText})`
    : `💻 دانلود نسخه ویندوز (${versionLabel})`;

  const androidDownloadUrl = `${publicBaseUrl}/api/v1/download/android`;
  const windowsDownloadUrl = `${publicBaseUrl}/api/v1/download/windows`;

  const metaLines: string[] = [
    `🏷 <b>آخرین نسخه رسمی:</b> <code>${escapeHtml(versionLabel)}</code>`,
  ];
  if (publishedDate) {
    metaLines.push(`📅 <b>تاریخ انتشار:</b> <code>${escapeHtml(publishedDate)}</code>`);
  }
  metaLines.push(
    `🤖 <b>اندروید (Android):</b> ${
      androidSizeText
        ? `حجم <code>${escapeHtml(androidSizeText)}</code> · فایل <code>${escapeHtml(release.androidFilename)}</code>`
        : 'آماده دانلود مستقیم (APK)'
    }`,
    `💻 <b>ویندوز (Windows):</b> ${
      windowsSizeText
        ? `حجم <code>${escapeHtml(windowsSizeText)}</code> · فایل <code>${escapeHtml(release.windowsFilename)}</code>`
        : 'آماده دانلود مستقیم (EXE / MSI)'
    }`
  );

  return {
    text:
      `📥 <b>دانلود اپلیکیشن رسمی SentraVPN</b>\n\n` +
      `${metaLines.join('\n')}\n\n` +
      `⚡️ لینک‌های زیر به‌صورت مستقیم از طریق سرور اختصاصی SentraVPN (بدون نیاز به فیلترشکن یا دسترسی مستقیم به گیتهاب) دانلود می‌شوند:`,
    replyMarkup: {
      inline_keyboard: [
        [
          {
            text: androidBtnLabel,
            url: androidDownloadUrl,
          },
        ],
        [
          {
            text: windowsBtnLabel,
            url: windowsDownloadUrl,
          },
        ],
        [
          { text: '🍎 اتصال آیفون (iOS)', callback_data: 'ios_connect_guide' },
        ],
        [
          { text: '👤 مشاهده کد اتصال ۸ رقمی', callback_data: 'user_account' },
          { text: '🔙 منوی اصلی', callback_data: 'user_menu_home' },
        ],
      ],
    },
  };
}

function buildFreeConnectGuideView(
  env?: Env,
  connectCode?: string | null,
  telegramUserId?: number | string | null
): { text: string; replyMarkup: Record<string, unknown> } {
  const apiBase = env ? resolveIosPublicOrigin(env) : DEFAULT_IOS_PUBLIC_ORIGIN;
  const cleanCode = (connectCode || '').trim();
  const encodedToken = cleanCode ? encodeURIComponent(cleanCode) : '';
  const shardSeed =
    telegramUserId !== undefined && telegramUserId !== null && String(telegramUserId).trim() !== ''
      ? String(telegramUserId).trim()
      : cleanCode || '0';
  const staticShardUrls = env?.STATIC_EDGE_BASE_URL
    ? buildStaticFreeShardUrls(env.STATIC_EDGE_BASE_URL, shardSeed)
    : null;

  const autoSubUrl = staticShardUrls
    ? staticShardUrls.hiddifySubUrl
    : encodedToken
      ? `${apiBase}/sub/${encodedToken}`
      : '';
  const singboxAutoSubUrl = staticShardUrls ? staticShardUrls.singboxSubUrl : '';
  const hiddifyOpenUrl = staticShardUrls
    ? staticShardUrls.hiddifyOpenUrl
    : encodedToken
      ? `${apiBase}/open/hiddify/${encodedToken}`
      : '';
  const singboxOpenUrl = staticShardUrls
    ? staticShardUrls.singboxOpenUrl
    : encodedToken
      ? `${apiBase}/open/singbox/${encodedToken}`
      : '';

  const inlineKeyboard: Array<Array<{ text: string; url?: string; callback_data?: string }>> = [];
  if (hiddifyOpenUrl && singboxOpenUrl) {
    inlineKeyboard.push([
      { text: '🚀 افزودن به Hiddify', url: hiddifyOpenUrl },
      { text: '⚡ افزودن به sing-box', url: singboxOpenUrl },
    ]);
  }
  inlineKeyboard.push([
    { text: '📦 فایل آفلاین (.json)', callback_data: 'ios_export_file:lite' },
  ]);
  inlineKeyboard.push([
    { text: '📥 نصب Hiddify', url: HIDDIFY_IOS_APP_STORE_URL },
    { text: '📥 نصب sing-box', url: IOS_APP_STORE_URL },
  ]);
  inlineKeyboard.push([{ text: '💎 ارتقای اشتراک', callback_data: 'user_upgrade' }]);
  inlineKeyboard.push([{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }]);

  const manualLinkSection = autoSubUrl
    ? singboxAutoSubUrl
      ? `\n\n🔗 <b>لینک اشتراک خودآپدیت Hiddify (افزودن دستی):</b>\n<code>${escapeHtml(autoSubUrl)}</code>` +
        `\n⚡ <b>لینک اشتراک خودآپدیت sing-box:</b>\n<code>${escapeHtml(singboxAutoSubUrl)}</code>`
      : `\n\n🔗 <b>لینک اشتراک خودآپدیت (برای افزودن دستی):</b>\n<code>${escapeHtml(autoSubUrl)}</code>`
    : '';

  return {
    text:
      `🆓 <b>اتصال رایگان SentraVPN</b>\n\n` +
      `حجم: <b>نامحدود ♾️</b> | اعتبار: <b>دائمی (بدون محدودیت زمانی)</b>\n\n` +
      `نسخه رایگان با <b>لینک اشتراک خودآپدیت</b> (آپدیت خودکار سرورها) روی <b>Hiddify</b> و <b>sing-box</b> ارائه می‌شود:\n\n` +
      `۱️⃣ یکی از برنامه‌های <b>Hiddify</b> یا <b>sing-box</b> را نصب کنید.\n` +
      `۲️⃣ دکمه <b>«🚀 افزودن به Hiddify»</b> یا <b>«⚡ افزودن به sing-box»</b> را بزنید تا لینک خودآپدیت به‌صورت خودکار اضافه شود.` +
      manualLinkSection +
      `\n\n💎 <i>برای دسترسی به اپلیکیشن رسمی اندروید و ویندوز، DNS گیمینگ و اتصال اختصاصی آیفون، اشتراک جامع SentraVPN را تهیه کنید.</i>`,
    replyMarkup: {
      inline_keyboard: inlineKeyboard,
    },
  };
}

async function buildPaidIosConnectGuideView(
  env: Env,
  sub: SubscriptionRow
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const origin = resolveIosPublicOrigin(env);
  const encodedToken = encodeURIComponent(sub.token);
  const v2raySubUrl = `${origin}/sub/${encodedToken}?format=v2ray`;

  const [wgNodes, openVpnConfigs] = await Promise.all([
    listWgGamingNodes(env.DB, true).catch(() => []),
    listActiveOpenVpnConfigs(env.DB).catch(() => []),
  ]);

  const rows: Array<Array<{ text: string; callback_data?: string; url?: string }>> = [];
  rows.push([
    { text: '📥 نصب Hiddify / V2Box', url: HIDDIFY_IOS_APP_STORE_URL },
    { text: '📥 نصب sing-box', url: IOS_APP_STORE_URL },
  ]);

  if (wgNodes.length > 0) {
    for (const node of wgNodes.slice(0, 4)) {
      rows.push([
        {
          text: `🎮 دانلود WireGuard (${sanitizeTelegramText(node.name, 28)})`,
          callback_data: `paid_wg_export:${node.id}`,
        },
      ]);
    }
  }

  if (openVpnConfigs.length > 0) {
    for (const ovpn of openVpnConfigs.slice(0, 4)) {
      rows.push([
        {
          text: `🛡 دانلود OpenVPN (${sanitizeTelegramText(ovpn.name, 28)})`,
          callback_data: `paid_ovpn_export:${ovpn.id}`,
        },
      ]);
    }
  }

  rows.push([{ text: '📥 فایل پشتیبان آفلاین (Pro .json)', callback_data: 'ios_export_file:pro' }]);
  rows.push([
    { text: '👤 حساب کاربری', callback_data: 'user_account' },
    { text: '🔙 منوی اصلی', callback_data: 'user_menu_home' },
  ]);

  const wgNote =
    wgNodes.length > 0
      ? `🎮 <b>WireGuard گیمینگ:</b> <b>${wgNodes.length}</b> پروفایل فعال آماده دانلود (.conf) در دکمه‌های زیر.`
      : '🎮 <b>WireGuard گیمینگ:</b> در حال حاضر پروفایل فعالی ثبت نشده است.';
  const ovpnNote =
    openVpnConfigs.length > 0
      ? `🛡 <b>OpenVPN:</b> <b>${openVpnConfigs.length}</b> پروفایل فعال آماده دانلود (.ovpn) در دکمه‌های زیر.`
      : '🛡 <b>OpenVPN:</b> در حال حاضر کانفیگ OpenVPN فعالی وجود ندارد.';

  return {
    text:
      `🍎 <b>اتصال آیفون (ویژه اشتراکی SentraVPN)</b>\n\n` +
      `🔗 <b>لینک اشتراک اختصاصی V2Ray (سازگار با V2Box، Streisand، Shadowrocket و Hiddify):</b>\n` +
      `<code>${escapeHtml(v2raySubUrl)}</code>\n\n` +
      `${wgNote}\n` +
      `${ovpnNote}\n\n` +
      `💡 لینک بالا را در برنامه دلخواه خود Import کنید یا فایل‌های آماده را از دکمه‌های زیر دریافت نمایید.`,
    replyMarkup: { inline_keyboard: rows },
  };
}

function buildIosConnectGuideView(
  env: Env,
  connectCode: string,
  userPlanTier: 'free' | 'pro' | 'flow_plus' = 'free'
): { text: string; replyMarkup: Record<string, unknown> } {
  if (userPlanTier === 'free') {
    return buildFreeConnectGuideView(env, connectCode);
  }
  const origin = resolveIosPublicOrigin(env);
  const encodedCode = encodeURIComponent(connectCode);
  const v2raySubUrl = `${origin}/sub/${encodedCode}?format=v2ray`;
  return {
    text:
      `🍎 <b>اتصال آیفون (ویژه اشتراکی SentraVPN)</b>\n\n` +
      `🔗 <b>لینک اشتراک V2Ray:</b>\n<code>${escapeHtml(v2raySubUrl)}</code>`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '📥 نصب Hiddify / V2Box', url: HIDDIFY_IOS_APP_STORE_URL },
          { text: '📥 نصب sing-box', url: IOS_APP_STORE_URL },
        ],
        [{ text: '📥 فایل پشتیبان آفلاین (Pro .json)', callback_data: 'ios_export_file:pro' }],
        [
          { text: '👤 حساب کاربری', callback_data: 'user_account' },
          { text: '🔙 منوی اصلی', callback_data: 'user_menu_home' },
        ],
      ],
    },
  };
}

async function sendPlatformReleaseDownload(
  env: Env,
  chatId: number,
  platform: 'android' | 'windows'
): Promise<void> {
  let relFile: AppReleaseFileRow | null = null;
  try {
    await ensureSchemaColumns(env.DB);
    relFile = await env.DB.prepare(
      'SELECT platform, version, github_url, telegram_file_id, updated_at FROM app_release_files WHERE platform = ? LIMIT 1'
    )
      .bind(platform)
      .first<AppReleaseFileRow>();
  } catch {
    relFile = null;
  }

  let fileId = relFile?.telegram_file_id || null;
  let version = relFile?.version || 'latest';

  if (!fileId) {
    try {
      const legacy = await env.DB.prepare(
        'SELECT version, telegram_file_id FROM app_releases WHERE platform = ? LIMIT 1'
      )
        .bind(platform)
        .first<{ version: string; telegram_file_id: string }>();
      if (legacy?.telegram_file_id) {
        fileId = legacy.telegram_file_id;
        if (!relFile?.version && legacy.version) {
          version = legacy.version;
        }
      }
    } catch {
      // ignore if legacy table is empty
    }
  }

  const base = GITHUB_RELEASES_BASE_URL;
  const isAndroid = platform === 'android';
  const urlButtons: Array<Array<{ text: string; url?: string; callback_data?: string }>> = isAndroid
    ? [
        [{ text: '📱 دانلود Universal APK (پیشنهادی)', url: `${base}/SentraVPN-Android-Universal.apk` }],
        [
          { text: '📱 ARMv8 (۶۴ بیتی)', url: `${base}/SentraVPN-Android-ARMv8.apk` },
          { text: '📱 ARMv7 (۳۲ بیتی)', url: `${base}/SentraVPN-Android-ARMv7.apk` },
        ],
        [{ text: '📱 x64 (شبیه‌ساز / تبلت)', url: `${base}/SentraVPN-Android-x64.apk` }],
        [{ text: '👤 مشاهده کد اتصال ۸ رقمی', callback_data: 'user_account' }],
      ]
    : [
        [{ text: '💿 دانلود Windows Setup x64 (.exe)', url: `${base}/SentraVPN-Windows-Setup-x64.exe` }],
        [{ text: '📦 دانلود Windows Portable x64 (.zip)', url: `${base}/SentraVPN-Windows-Portable-x64.zip` }],
        [{ text: '👤 مشاهده کد اتصال ۸ رقمی', callback_data: 'user_account' }],
      ];

  const installGuide = isAndroid
    ? `📌 <b>راهنمای نصب:</b> فایل را نصب کرده، سپس کد اتصال ۸ رقمی یا نام کاربری خود را در برنامه وارد کنید.`
    : `📌 <b>راهنمای نصب:</b> فایل نصبی را اجرا کرده (Run as Administrator در صورت نیاز) و با کد اتصال ۸ رقمی یا نام کاربری وارد شوید.`;

  if (fileId) {
    // Instant CDN delivery straight from Telegram servers using cached telegram_file_id
    await tgSendDocumentByFileId(
      env,
      chatId,
      fileId,
      `⚡️ <b>SentraVPN (${isAndroid ? 'Android' : 'Windows'}) — نسخه <code>${escapeHtml(version)}</code></b>\n\n` +
        `${installGuide}`
    );

    await tgSendMessage(
      env,
      chatId,
      `🌐 <b>لینک‌های جایگزین (GitHub Releases) — ${isAndroid ? 'اندروید' : 'ویندوز'}</b>\n` +
        `در صورت نیاز به معماری خاص یا دانلود از خارج تلگرام، از دکمه‌های زیر استفاده کنید:`,
      { inline_keyboard: urlButtons }
    );
    return;
  }

  await tgSendMessage(
    env,
    chatId,
    `📥 <b>دانلود نسخه رسمی ${isAndroid ? 'اندروید (Android)' : 'ویندوز (Windows)'} SentraVPN</b>\n\n` +
      `🔹 نسخه: <code>${escapeHtml(version)}</code>\n` +
      `🌐 لینک‌های مستقیم آخرین نسخه از GitHub Releases (illidan904/SentraVpn):\n\n` +
      `${installGuide}`,
    { inline_keyboard: urlButtons }
  );
}

function buildAdminUpdateReleaseFileView(): {
  text: string;
  replyMarkup: Record<string, unknown>;
} {
  return {
    text:
      '📦 <b>بروزرسانی فایل نصبی ربات (Telegram file_id)</b>\n\n' +
      'پلتفرم مورد نظر را انتخاب کنید تا فایل نصبی (APK یا EXE/ZIP) را فوروارد یا ارسال کرده و در دیتابیس D1 ثبت نمایید:',
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🤖 فایل نصبی اندروید (APK)', callback_data: 'adm_rel_pick_android' },
          { text: '🪟 فایل نصبی ویندوز (EXE / ZIP)', callback_data: 'adm_rel_pick_windows' },
        ],
        [{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
      ],
    },
  };
}

async function buildUserSupportView(
  env: Env,
  user: UserRow
): Promise<{ text: string; replyMarkup: Record<string, unknown> }> {
  const tickets = await env.DB.prepare(
    `SELECT ticket_number, category, subject, status, created_at
     FROM support_tickets
     WHERE user_id = ?
     ORDER BY id DESC
     LIMIT 5`
  )
    .bind(user.id)
    .all<{
      ticket_number: string;
      category: string;
      subject: string;
      status: string;
      created_at: string;
    }>();

  const list = tickets.results || [];
  const statusMap: Record<string, string> = {
    open: '🟢 باز',
    awaiting_user: '🟡 در انتظار پاسخ شما',
    investigating: '🔵 در حال بررسی',
    resolved: '✅ حل‌شده',
    closed: '⚪️ بسته‌شده',
  };

  const ticketLines = list.map(
    (t) =>
      `• <code>${escapeHtml(t.ticket_number)}</code> — ${statusMap[t.status] || escapeHtml(t.status)}\n` +
      `  ${escapeHtml(sanitizeTelegramText(t.subject, 60))}`
  );

  return {
    text:
      `🎫 <b>پشتیبانی Sentra Platform</b>\n\n` +
      (ticketLines.length > 0
        ? `<b>آخرین تیکت‌های شما:</b>\n${ticketLines.join('\n')}\n\n`
        : '<i>شما هنوز تیکت پشتیبانی ثبت نکرده‌اید.</i>\n\n') +
      `برای ثبت تیکت جدید، موضوع مشکل خود را انتخاب کنید:`,
    replyMarkup: {
      inline_keyboard: [
        [
          { text: '🌐 مشکل اتصال', callback_data: 'user_ticket_new_connection' },
          { text: '💳 پرداخت و اشتراک', callback_data: 'user_ticket_new_billing' },
        ],
        [
          { text: '📱 راه‌اندازی دستگاه', callback_data: 'user_ticket_new_device_setup' },
          { text: '💬 سایر موارد', callback_data: 'user_ticket_new_other' },
        ],
        [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
      ],
    },
  };
}

// ==============================================================================
// Callback Query Handler (Inline Keyboards)
// ==============================================================================

function resolveAdminCallbackScope(
  data: string
): AdminPermission | 'super' | 'any' {
  if (data === 'adm_panel_home' || data === 'admin_panel_home') {
    return 'any';
  }
  if (
    data.startsWith('admin_broadcast') ||
    data.startsWith('admin_unpin_broadcasts')
  ) {
    return 'broadcast';
  }
  if (
    data === 'adm_add_node' ||
    data === 'adm_add_node_bypass' ||
    data === 'adm_list_nodes' ||
    data.startsWith('adm_list_nodes:') ||
    data.startsWith('adm_mnode_') ||
    data === 'adm_nodes_prune' ||
    data === 'adm_nodes_prune_ok' ||
    data === 'adm_sub_sources' ||
    data.startsWith('adm_subsrc_') ||
    data === 'adm_pending_nodes' ||
    data.startsWith('adm_node_') ||
    data.startsWith('adm_ob_alloc_') ||
    data.startsWith('adm_ob_bypass_alloc_') ||
    data === 'adm_wg_nodes_menu' ||
    data === 'adm_wg_node_add' ||
    data.startsWith('adm_wg_node_del:') ||
    data.startsWith('adm_wg_node_toggle:')
  ) {
    return 'outbounds';
  }
  if (
    data === 'adm_pending_donations' ||
    data.startsWith('adm_don_') ||
    data.startsWith('approve_pay:') ||
    data.startsWith('reject_pay:') ||
    data === 'adm_manage_subs' ||
    data.startsWith('adm_sub_')
  ) {
    return 'users';
  }
  if (
    data === 'adm_licenses_menu' ||
    data === 'create_promo' ||
    data === 'create_license' ||
    data.startsWith('adm_lic_') ||
    data.startsWith('adm_promo_')
  ) {
    return 'licenses';
  }
  return 'super';
}

function isAdminAllowedScope(
  access: AdminAccess,
  scope: AdminPermission | 'super' | 'any'
): boolean {
  if (!access.isAdmin) return false;
  if (scope === 'any') return true;
  if (scope === 'super') return access.isSuperAdmin;
  return hasAdminPermission(access, scope);
}

async function notifyUserAboutSubChange(
  env: Env,
  subId: number,
  messageHtml: string
): Promise<void> {
  try {
    const target = await env.DB.prepare(
      `SELECT u.telegram_id FROM subscriptions s
       JOIN users u ON u.id = s.user_id
       WHERE s.id = ? LIMIT 1`
    )
      .bind(subId)
      .first<{ telegram_id: number | null }>();
    if (target?.telegram_id) {
      await tgSendMessage(env, target.telegram_id, messageHtml);
    }
  } catch {
    // Non-fatal notification failure
  }
}

async function handleCallbackQuery(
  env: Env,
  q: TelegramCallbackQuery,
  ctx?: ExecutionContext
): Promise<void> {
  const chatId = q.message?.chat.id || q.from.id;
  const messageId = q.message?.message_id;
  const editableMessageId = canEditCallbackMessageText(q.message) ? messageId : undefined;
  const threadId =
    typeof q.message?.message_thread_id === 'number' ? q.message.message_thread_id : undefined;
  const telegramId = q.from.id;
  const data = (q.data || '').trim();

  // 1. ALWAYS acknowledge the callback query first with await to clear Telegram's loading spinner
  await tgAnswerCallbackQuery(env, q.id);

  try {
    const adminAccess = await resolveAdminAccess(env, telegramId);
    const isAdmin = adminAccess.isAdmin;

    // --- Multi-Panel Tier Subscription Callback (`get_sub_tier:<slug>`) ---
    const panelCallbackHandled = await tryHandleTelegramPanelCallback({
      env,
      chatId,
      telegramId,
      data,
      deps: {
        sendMessage: async (targetChatId, body, markup) => {
          await tgSendMessage(env, targetChatId, body, markup);
        },
        deleteMessage: async (targetChatId, targetMessageId) =>
          await tgDeleteMessage(env, targetChatId, targetMessageId),
        sendPhoto: async (targetChatId, pngBytes, caption) =>
          await tgSendPhoto(env, targetChatId, pngBytes, caption),
      },
    });
    if (panelCallbackHandled) return;

    // --- Group Donated Outbound Tier Management (`outbound_tier:<id>:<action>`) ---
    if (data.startsWith('outbound_tier:')) {
      if (!hasAdminPermission(adminAccess, 'outbounds')) {
        await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز', undefined, {
          ...(threadId ? { message_thread_id: threadId } : {}),
          ...(messageId ? { reply_to_message_id: messageId } : {}),
        });
        return;
      }

      const match = /^outbound_tier:(\d+):(free|pro|flow_plus|delete)$/.exec(data);
      if (!match) return;
      const outboundId = Number(match[1]);
      const action = match[2] as DonatedOutboundTierAction;

      const result = await applyDonatedOutboundTierAction(env.DB, outboundId, action);
      if (!result.ok || !result.outbound) {
        await tgSendMessage(env, chatId, '❌ اوتباند مورد نظر یافت نشد.', undefined, {
          ...(threadId ? { message_thread_id: threadId } : {}),
        });
        return;
      }

      await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
      await flushNodeAndSubCachesUpstash(env);
      await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

      let donorName = 'نامشخص';
      let donorUsername: string | null = null;
      let donorTelegramId = 0;
      let donorConnectCode: string | null = null;

      if (result.outbound.donor_user_id) {
        const donorRow = await env.DB.prepare(
          `SELECT u.first_name, u.last_name, u.username, u.telegram_id, s.connect_code
           FROM users u
           LEFT JOIN subscriptions s ON s.user_id = u.id
           WHERE u.id = ?
           ORDER BY s.id DESC
           LIMIT 1`
        )
          .bind(result.outbound.donor_user_id)
          .first<{
            first_name: string;
            last_name: string | null;
            username: string | null;
            telegram_id: number | null;
            connect_code: string | null;
          }>();
        if (donorRow) {
          donorName = [donorRow.first_name, donorRow.last_name].filter(Boolean).join(' ').trim() || donorRow.first_name;
          donorUsername = donorRow.username;
          donorTelegramId = Number(donorRow.telegram_id || 0);
          donorConnectCode = donorRow.connect_code;
        }
      }

      const updatedReport = buildDonatedOutboundGroupReport({
        outboundId: result.outbound.id,
        donorName,
        donorUsername,
        donorTelegramId,
        donorConnectCode,
        protocol: result.outbound.protocol,
        serverAddress: result.outbound.server_address,
        serverPort: result.outbound.server_port,
        countryName: result.outbound.country_name || 'Global 🌐',
        rawLink: result.outbound.raw_link || result.outbound.tag,
        tierStatusLabel: result.tierStatusLabel,
      });

      if (editableMessageId) {
        await tgEditMessageText(
          env,
          chatId,
          editableMessageId,
          updatedReport.text,
          updatedReport.replyMarkup
        );
      } else {
        await tgSendMessage(env, chatId, updatedReport.text, updatedReport.replyMarkup, {
          ...(threadId ? { message_thread_id: threadId } : {}),
        });
      }
      return;
    }

    // --- Group Support Management Callbacks (Admin Only) ---
    if (data.startsWith('support_reply:')) {
      if (!isAdmin) {
        await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز', undefined, {
          ...(threadId ? { message_thread_id: threadId } : {}),
          ...(messageId ? { reply_to_message_id: messageId } : {}),
        });
        return;
      }

      const parts = data.split(':');
      const targetUserId = Number(parts[1]);
      const userMessageId = Number(parts[2] || 0);
      if (!Number.isSafeInteger(targetUserId) || targetUserId <= 0) {
        return;
      }

      await setBotState(env.DB, telegramId, 'admin_awaiting_support_reply', {
        targetUserId,
        userMessageId: Number.isSafeInteger(userMessageId) && userMessageId > 0 ? userMessageId : null,
        groupChatId: chatId,
        groupThreadId: threadId ?? null,
      });

      await tgSendMessage(
        env,
        chatId,
        `💬 <b>حالت پاسخ به کاربر فعال شد</b>\n` +
          `🆔 شناسه کاربر: <code>${targetUserId}</code>\n\n` +
          `لطفاً پاسخ خود را (متن، عکس یا فایل) همینجا ارسال یا روی این پیام Reply کنید تا مستقیماً به پیام اصلی کاربر ارسال شود.`,
        {
          inline_keyboard: [
            [{ text: '❌ انصراف از پاسخ', callback_data: 'cancel_support_reply' }],
          ],
        },
        {
          ...(threadId ? { message_thread_id: threadId } : {}),
          ...(messageId ? { reply_to_message_id: messageId, allow_sending_without_reply: true } : {}),
        }
      );
      return;
    }

    if (data === 'cancel_support_reply') {
      if (!isAdmin) return;
      await clearBotState(env.DB, telegramId);
      const cancelMsg = '❌ حالت پاسخ به کاربر لغو شد.';
      if (editableMessageId) {
        await tgEditMessageText(env, chatId, editableMessageId, cancelMsg);
      } else {
        await tgSendMessage(env, chatId, cancelMsg, undefined, {
          ...(threadId ? { message_thread_id: threadId } : {}),
        });
      }
      return;
    }

    if (data.startsWith('close_support_topic:')) {
      if (!isAdmin) {
        await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز', undefined, {
          ...(threadId ? { message_thread_id: threadId } : {}),
        });
        return;
      }

      const parts = data.split(':');
      const targetUserId = Number(parts[1]);
      const topicThreadId = Number(parts[2] || threadId || 0);
      if (!Number.isSafeInteger(targetUserId) || targetUserId <= 0) {
        return;
      }

      // 1. Mark session closed in D1 so future messages start a fresh cycle
      await closeSupportSession(env.DB, {
        userId: targetUserId,
        topicThreadId: Number.isSafeInteger(topicThreadId) && topicThreadId > 0 ? topicThreadId : null,
      });

      // 2. Best-effort close any open support_tickets for this user
      try {
        await env.DB.prepare(
          `UPDATE support_tickets
           SET status = 'closed', updated_at = CURRENT_TIMESTAMP
           WHERE user_id IN (SELECT id FROM users WHERE telegram_id = ?)
             AND status IN ('open', 'awaiting_user', 'investigating')`
        )
          .bind(targetUserId)
          .run();
      } catch {
        // Non-fatal ticket sync failure
      }

      // 3. Delete the dedicated Forum Topic via Telegram Bot API
      if (Number.isSafeInteger(topicThreadId) && topicThreadId > 0) {
        await deleteSupportForumTopic(env, topicThreadId);
      }

      // 4. Notify user in private chat that the support session was closed
      await tgSendMessage(env, targetUserId, '🔒 گفتگوی پشتیبانی توسط پشتیبانی بسته شد.');
      return;
    }

    // --- Telegram 2FA Approval / Denial Callbacks (`approve_login:<id>` / `deny_login:<id>`) ---
    if (data.startsWith('approve_login:') || data.startsWith('deny_login:')) {
      await ensureSchemaColumns(env.DB);
      const isApprove = data.startsWith('approve_login:');
      const pendingId = data.slice(isApprove ? 'approve_login:'.length : 'deny_login:'.length).trim();
      if (!/^[a-zA-Z0-9_-]{8,64}$/.test(pendingId)) return;

      const row = await env.DB.prepare(
        `SELECT p.id, p.user_id, p.subscription_id, p.subscription_code, p.device_id, p.device_name,
                p.device_os, p.app_version, p.ip, p.country, p.status, p.expires_at,
                u.telegram_id AS owner_telegram_id
         FROM pending_logins p
         JOIN users u ON u.id = p.user_id
         WHERE p.id = ?
         LIMIT 1`
      )
        .bind(pendingId)
        .first<{
          id: string;
          user_id: number;
          subscription_id: number;
          subscription_code: string;
          device_id: string;
          device_name: string;
          device_os: string;
          app_version: string;
          ip: string;
          country: string;
          status: string;
          expires_at: string;
          owner_telegram_id: number | null;
        }>();

      if (!row) {
        const missingMsg = '❌ درخواست ورود یافت نشد یا منقضی شده است.';
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, missingMsg);
        } else {
          await tgSendMessage(env, chatId, missingMsg);
        }
        return;
      }

      if (!row.owner_telegram_id || Number(row.owner_telegram_id) !== Number(telegramId)) {
        await tgSendMessage(env, chatId, '⛔ شما مجاز به تغییر وضعیت این درخواست ورود نیستید.');
        return;
      }

      const expMs = Date.parse(row.expires_at);
      if (row.status === 'pending' && Number.isFinite(expMs) && expMs <= Date.now()) {
        await env.DB.prepare(
          `UPDATE pending_logins SET status = 'expired' WHERE id = ? AND status = 'pending'`
        )
          .bind(pendingId)
          .run();
        const expiredMsg =
          `⌛ <b>مهلت تأیید این درخواست ورود به پایان رسیده است</b>\n\n` +
          `📱 دستگاه: <b>${escapeHtml(row.device_name)}</b> (${escapeHtml(row.device_os)})`;
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, expiredMsg);
        } else {
          await tgSendMessage(env, chatId, expiredMsg);
        }
        return;
      }

      if (row.status !== 'pending') {
        const alreadyLabel =
          row.status === 'approved'
            ? '✅ این درخواست ورود قبلاً تایید شده است.'
            : row.status === 'denied'
            ? '❌ این درخواست ورود قبلاً رد شده است.'
            : '⌛ این درخواست ورود منقضی شده است.';
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, alreadyLabel);
        } else {
          await tgSendMessage(env, chatId, alreadyLabel);
        }
        return;
      }

      if (isApprove) {
        await env.DB.prepare(
          `UPDATE pending_logins
           SET status = 'approved',
               approved_at = CURRENT_TIMESTAMP
           WHERE id = ? AND status = 'pending'`
        )
          .bind(pendingId)
          .run();

        if (row.device_id && row.device_id !== 'unknown' && row.device_id.length >= 4) {
          const targetSub = await env.DB.prepare(
            `SELECT id, max_concurrent_devices, connect_code FROM subscriptions WHERE id = ? LIMIT 1`
          )
            .bind(row.subscription_id)
            .first<{ id: number; max_concurrent_devices: number; connect_code: string | null }>();
          if (targetSub) {
            await registerOrUpdateDeviceSession(
              env.DB,
              targetSub,
              {
                deviceId: row.device_id,
                deviceName: row.device_name,
                os: row.device_os,
                appVersion: row.app_version || '1.0.0',
                ipAddress: row.ip,
                platform: row.device_os,
                subscriptionCode: row.subscription_code,
              },
              {
                enforceLimit: false,
                issueSessionToken: true,
                clearRevoked: true,
                isTrusted: true,
                subscriptionCode: row.subscription_code,
              }
            ).catch(() => undefined);
          }
        }

        const approvedMsg =
          `✅ <b>ورود دستگاه با موفقیت تایید شد</b>\n\n` +
          `📱 دستگاه: <b>${escapeHtml(row.device_name)}</b> (${escapeHtml(row.device_os)})\n` +
          `🌐 IP: <code>${escapeHtml(row.ip)}</code> (${escapeHtml(row.country)})\n` +
          `🔑 کد اشتراک: <code>${escapeHtml(row.subscription_code)}</code>`;
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, approvedMsg);
        } else {
          await tgSendMessage(env, chatId, approvedMsg);
        }
      } else {
        await env.DB.prepare(
          `UPDATE pending_logins
           SET status = 'denied',
               denied_at = CURRENT_TIMESTAMP
           WHERE id = ? AND status = 'pending'`
        )
          .bind(pendingId)
          .run();

        const deniedMsg =
          `❌ <b>درخواست ورود رد شد</b>\n\n` +
          `📱 دستگاه: <b>${escapeHtml(row.device_name)}</b> (${escapeHtml(row.device_os)})\n` +
          `🌐 IP: <code>${escapeHtml(row.ip)}</code>\n` +
          `این دستگاه اجازه دسترسی به اشتراک شما را دریافت نکرد.`;
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, deniedMsg);
        } else {
          await tgSendMessage(env, chatId, deniedMsg);
        }
      }
      return;
    }

    // --- Remote Device Revoke Security Callback (`revoke_device:<user_id>:<session_row_id>`) ---
    if (data.startsWith('revoke_device:')) {
      const match = /^revoke_device:(\d+):(\d+)$/.exec(data);
      if (!match) return;
      const targetUserId = Number(match[1]);
      const sessionRowId = Number(match[2]);
      if (
        !Number.isSafeInteger(targetUserId) ||
        targetUserId <= 0 ||
        !Number.isSafeInteger(sessionRowId) ||
        sessionRowId <= 0
      ) {
        return;
      }

      const targetUser = await env.DB.prepare(
        `SELECT id, telegram_id, email FROM users WHERE id = ? LIMIT 1`
      )
        .bind(targetUserId)
        .first<{ id: number; telegram_id: number | null; email: string | null }>();

      let isAuthorizedOwner = Boolean(
        targetUser && targetUser.telegram_id && Number(targetUser.telegram_id) === Number(telegramId)
      );
      if (!isAuthorizedOwner && targetUser?.email) {
        const emailOwner = await env.DB.prepare(
          `SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND telegram_id = ? LIMIT 1`
        )
          .bind(targetUser.email, telegramId)
          .first<{ id: number }>();
        if (emailOwner) {
          isAuthorizedOwner = true;
        }
      }

      if (!targetUser || !isAuthorizedOwner) {
        await tgSendMessage(env, chatId, '⛔ شما مجاز به مسدودسازی دستگاه این حساب نیستید.');
        return;
      }

      const revokeRes = await revokeDeviceSessionById(env.DB, {
        userId: targetUserId,
        sessionRowId,
      });

      if (!revokeRes.ok) {
        const msg =
          revokeRes.reason === 'ALREADY_REVOKED'
            ? `ℹ️ دستگاه <b>${escapeHtml(revokeRes.deviceName || 'نامشخص')}</b> قبلاً مسدود یا از حساب خارج شده است.`
            : 'ℹ️ این نشست دستگاه هم‌اکنون غیرفعال یا حذف شده است.';
        if (editableMessageId) {
          await tgEditMessageText(env, chatId, editableMessageId, msg);
        } else {
          await tgSendMessage(env, chatId, msg);
        }
        return;
      }

      const revokedText =
        `🚫 <b>دستگاه مسدود و نشست آن فوراً لغو شد</b>\n\n` +
        `📱 دستگاه: <b>${escapeHtml(revokeRes.deviceName || 'Sentra Device')}</b> (${escapeHtml(revokeRes.deviceOs || 'unknown')})\n` +
        `🔒 دسترسی این دستگاه به VPN و حساب شما بلافاصله قطع شد.\n` +
        `💡 در صورت نیاز، تغییر رمز عبور را نیز بررسی کنید.`;

      if (editableMessageId) {
        await tgEditMessageText(env, chatId, editableMessageId, revokedText);
      } else {
        await tgSendMessage(env, chatId, revokedText);
      }
      return;
    }

    // --- Auth Callbacks ---
    if (data === 'auth_register_new') {
      const existingRecord = await getUserAndSubByTelegramId(env.DB, telegramId);
      if (existingRecord?.sub && isUnifiedRegisteredAccount(existingRecord.user)) {
        const view = await buildUserAccountView(env, existingRecord.user, existingRecord.sub);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      await setBotState(env.DB, telegramId, 'awaiting_register_username');
      await sendOrEditView(env, chatId, editableMessageId, {
        text:
          `📝 <b>ثبت‌نام حساب جدید SentraVPN (مرحله ۱ از ۳)</b>\n\n` +
          `لطفاً <b>نام کاربری (Username)</b> دلخواه خود را وارد کنید:\n` +
          `<i>• بین ۳ تا ۲۴ کاراکتر\n• فقط حروف انگلیسی، اعداد و زیرخط (_)</i>`,
        replyMarkup: buildCancelStateInlineMarkup(),
      });
      return;
    }

    if (data === 'auth_login_app') {
      await setBotState(env.DB, telegramId, 'awaiting_login_username');
      await sendOrEditView(env, chatId, editableMessageId, {
        text:
          `🔑 <b>ورود به حساب موجود (اتصال به اپلیکیشن)</b>\n\n` +
          `لطفاً <b>نام کاربری (Username)</b> حساب خود در اپلیکیشن SentraVPN را ارسال کنید:`,
        replyMarkup: buildCancelStateInlineMarkup(),
      });
      return;
    }

    // --- Cancel FSM State ---
    if (data === 'user_cancel_state') {
      await clearBotState(env.DB, telegramId);
      const record = await getUserAndSubByTelegramId(env.DB, telegramId);
      const effectiveIsAdmin = isAdmin || record?.user.role === 'admin';
      await sendOrEditView(
        env,
        chatId,
        editableMessageId,
        buildUserMenuHomeView(record?.user || null, record?.sub || null, effectiveIsAdmin, env)
      );
      return;
    }

    // --- User Home Menu ---
    if (data === 'user_menu_home' || data === 'back_to_main') {
      await clearBotState(env.DB, telegramId);
      const record = await getUserAndSubByTelegramId(env.DB, telegramId);
      const effectiveIsAdmin = isAdmin || record?.user.role === 'admin';
      await sendOrEditView(
        env,
        chatId,
        editableMessageId,
        buildUserMenuHomeView(record?.user || null, record?.sub || null, effectiveIsAdmin, env)
      );
      return;
    }

    // --- User Account Status (Unified Auth Gate) ---
    if (data === 'user_account') {
      const record = await getUserAndSubByTelegramId(env.DB, telegramId);
      if (!record || !record.sub || !isUnifiedRegisteredAccount(record.user)) {
        await sendOrEditView(env, chatId, editableMessageId, buildUnlinkedAccountAuthView());
        return;
      }
      const view = await buildUserAccountView(env, record.user, record.sub);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    // --- User Invite Friends / Referral View (`user_referral_menu`) ---
    if (data === 'user_referral_menu') {
      const ensured = await ensureTelegramUserAndSubscription(env.DB, q.from, isAdmin);
      const view = await buildUserReferralView(env, ensured.user);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    // --- User Device Slot Reset (24h cooldown for users, unlimited for admins) ---
    if (data === 'user_reset_devices') {
      const record = await getUserAndSubByTelegramId(env.DB, telegramId);
      if (!record || !record.sub) {
        await sendOrEditView(env, chatId, editableMessageId, buildUnlinkedAccountAuthView());
        return;
      }
      const adminAccess = await resolveAdminAccess(env, telegramId, record.user);
      const resetRes = await resetSubscriptionDevices(env.DB, record.sub, {
        isAdmin: adminAccess.isAdmin,
      });
      if (!resetRes.ok) {
        const remaining = formatCooldownRemainingPersian(resetRes.cooldownRemainingSeconds);
        await tgSendMessage(
          env,
          chatId,
          `⏳ <b>محدودیت بازنشانی دستگاه‌ها</b>\n\nامکان بازنشانی دستگاه‌ها هر ۲۴ ساعت یک‌بار وجود دارد.\nزمان باقی‌مانده تا بازنشانی بعدی: <b>${escapeHtml(remaining)}</b>`
        );
        return;
      }
      const notice =
        resetRes.removedCount > 0
          ? `✅ <b>بازنشانی دستگاه‌ها انجام شد!</b>\n\n${resetRes.removedCount} دستگاه ثبت‌شده پاک‌سازی شد و اکنون می‌توانید مجدداً متصل شوید.`
          : '✅ <b>لیست دستگاه‌های متصل شما هم‌اکنون خالی است</b> و آماده اتصال جدید است.';
      await tgSendMessage(env, chatId, notice);
      const refreshed = await getUserAndSubByTelegramId(env.DB, telegramId);
      if (refreshed?.sub) {
        const view = await buildUserAccountView(env, refreshed.user, refreshed.sub);
        await sendOrEditView(env, chatId, editableMessageId, view);
      }
      return;
    }

    // --- One-time 1 GB Special Trial Activation (Atomic Double-Click Guard) ---
    if (data === 'user_activate_special_trial') {
      const { user, sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      const planTier = resolvePlanTier(sub);
      if (planTier !== 'free') {
        const view = await buildUserAccountView(env, user, sub);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      const updateRes = await env.DB.prepare(
        `UPDATE subscriptions
         SET has_used_special_trial = 1,
             special_quota_bytes = CASE
               WHEN COALESCE(special_quota_bytes, 0) < ? THEN ?
               ELSE special_quota_bytes
             END,
             account_rev = COALESCE(account_rev, 1) + 1,
             updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND COALESCE(has_used_special_trial, 0) = 0`
      )
        .bind(SPECIAL_TRIAL_BYTES, SPECIAL_TRIAL_BYTES, sub.id)
        .run();

      const changes = updateRes.meta?.changes ?? 0;
      if (changes === 0) {
        const refreshed = await getUserAndSubByTelegramId(env.DB, telegramId);
        await tgSendMessage(
          env,
          chatId,
          'ℹ️ شما پیش‌تر از تست رایگان ۱ گیگابایتی بخش ویژه استفاده کرده‌اید.'
        );
        if (refreshed?.sub) {
          const view = await buildUserAccountView(env, refreshed.user, refreshed.sub);
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      // Check cached active nodes pool (zero extra D1 cost on cache hit) for active special servers
      const activePool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV);
      const hasSpecialServers =
        activePool.hasActiveGaming ||
        activePool.donated.some(
          (n) =>
            n.allow_static_ip === 1 ||
            n.allow_gaming === 1 ||
            n.assigned_tier === 'static_ip' ||
            n.assigned_tier === 'gaming'
        ) ||
        activePool.core.some(
          (c) => c.mode_category === 'static_ip' || c.mode_category === 'gaming'
        );

      sub.has_used_special_trial = 1;
      sub.special_quota_bytes = Math.max(Number(sub.special_quota_bytes || 0), SPECIAL_TRIAL_BYTES);
      sub.account_rev = Number(sub.account_rev ?? 1) + 1;

      const coreProv = await tryProvisionCoreAccount(env, {
        userId: user.id,
        subscriptionId: sub.id,
        connectCode: sub.connect_code,
        dataLimitBytes: SPECIAL_TRIAL_BYTES,
        expiresAtIso: sub.expires_at,
      });
      if (coreProv?.provisioned && coreProv.coreSubUrl) {
        sub.panel_id = coreProv.panelId ?? sub.panel_id;
        sub.core_username = coreProv.coreUsername ?? sub.core_username;
        sub.core_sub_url = coreProv.coreSubUrl;
      }

      const notice = hasSpecialServers
        ? '🎁 <b>تست رایگان ۱ گیگابایتی بخش ویژه (آیپی ثابت + گیمینگ) با موفقیت برای حساب شما فعال شد!</b>\n\nهم‌اکنون می‌توانید با کد ۸ رقمی خود داخل اپلیکیشن SentraVPN از حالت‌های آیپی ثابت و گیمینگ استفاده کنید.'
        : '🎁 <b>تست رایگان ۱ گیگابایتی بخش ویژه برای حساب شما ثبت و ذخیره شد!</b>\n\nℹ️ سرورهای اختصاصی آیپی ثابت و گیمینگ هم‌اکنون در حال آماده‌سازی هستند؛ به محض فعال شدن سرورهای ویژه، ۱ گیگابایت هدیه شما به‌صورت خودکار در اپلیکیشن قابل استفاده خواهد بود.';

      await tgSendMessage(env, chatId, notice);
      const view = await buildUserAccountView(env, user, sub);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    // --- Free Connection Guide (Hiddify & sing-box — open to all users) ---
    if (data === 'free_connect_guide') {
      const { sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      await sendOrEditView(
        env,
        chatId,
        editableMessageId,
        buildFreeConnectGuideView(env, sub.connect_code, telegramId)
      );
      return;
    }

    // --- Manual Paid Credential Setup Trigger ---
    if (data === 'user_setup_credentials') {
      const { sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      if (!isActivePaidSubscription(sub)) {
        await tgSendMessage(
          env,
          chatId,
          '🔒 تنظیم نام کاربری و رمز عبور اپلیکیشن مخصوص کاربران دارای اشتراک فعال است.',
          {
            inline_keyboard: [
              [{ text: `💎 خرید ${UNIFIED_PRO_LABEL_FA}`, callback_data: 'user_upgrade' }],
              [{ text: '🆓 اتصال رایگان', callback_data: 'free_connect_guide' }],
            ],
          }
        );
        return;
      }
      await setBotState(env.DB, telegramId, 'paid_cred_username');
      await tgSendMessage(
        env,
        chatId,
        `🔐 <b>تنظیم نام کاربری و رمز عبور اپلیکیشن (مرحله ۱ از ۳)</b>\n\n` +
          `لطفاً <b>نام کاربری</b> دلخواه خود را وارد کنید (۳ تا ۲۴ کاراکتر انگلیسی، عدد یا <code>_</code>):`,
        buildCancelStateInlineMarkup()
      );
      return;
    }

    // --- Paid iOS V2Ray + WireGuard + OpenVPN Guide ---
    if (data === 'ios_connect_guide' || data === 'user_ios_menu' || data === 'user_guide_ios') {
      const { sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      if (!isActivePaidSubscription(sub)) {
        await sendOrEditView(env, chatId, editableMessageId, {
          text:
            `🔒 <b>اتصال آیفون (ویژه اشتراکی)</b>\n\n` +
            `این بخش (لینک اشتراک V2Ray، فایل WireGuard گیمینگ و OpenVPN) مخصوص کاربران دارای اشتراک فعال <b>${UNIFIED_PRO_LABEL_FA}</b> است.\n\n` +
            `برای استفاده رایگان، از بخش «🆓 اتصال رایگان» (Hiddify و sing-box) استفاده کنید.`,
          replyMarkup: {
            inline_keyboard: [
              [{ text: `💎 خرید ${UNIFIED_PRO_LABEL_FA}`, callback_data: 'user_upgrade' }],
              [{ text: '🆓 اتصال رایگان (Hiddify / sing-box)', callback_data: 'free_connect_guide' }],
              [{ text: '🔙 منوی اصلی', callback_data: 'user_menu_home' }],
            ],
          },
        });
        return;
      }
      const view = await buildPaidIosConnectGuideView(env, sub);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    // --- Paid WireGuard Gaming .conf Export ---
    if (data.startsWith('paid_wg_export:')) {
      const nodeId = Number(data.slice('paid_wg_export:'.length));
      if (!Number.isSafeInteger(nodeId) || nodeId <= 0) return;
      const { sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      if (!isActivePaidSubscription(sub)) {
        await tgSendMessage(
          env,
          chatId,
          '🔒 دانلود فایل WireGuard گیمینگ مخصوص کاربران دارای اشتراک فعال است.'
        );
        return;
      }
      const nodes = await listWgGamingNodes(env.DB, true).catch(() => []);
      const node = nodes.find((n) => n.id === nodeId);
      if (!node) {
        await tgSendMessage(env, chatId, '⚠️ این پروفایل WireGuard در حال حاضر فعال نیست.');
        return;
      }
      const confText = buildWireguardGamingConf(node);
      const filename = buildSafeDownloadFilename(`SentraWG-${node.name}`, 'conf');
      await tgSendTextDocument(
        env,
        chatId,
        filename,
        confText,
        `🎮 <b>پروفایل WireGuard گیمینگ: ${escapeHtml(node.name)}</b>\n` +
          `فایل بالا را در برنامه <b>WireGuard</b> آیفون، ویندوز یا اندروید Import کنید.`
      );
      return;
    }

    // --- Paid OpenVPN .ovpn Export (only active rows in DB) ---
    if (data.startsWith('paid_ovpn_export:')) {
      const outboundId = Number(data.slice('paid_ovpn_export:'.length));
      if (!Number.isSafeInteger(outboundId) || outboundId <= 0) return;
      const { sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      if (!isActivePaidSubscription(sub)) {
        await tgSendMessage(
          env,
          chatId,
          '🔒 دانلود فایل OpenVPN مخصوص کاربران دارای اشتراک فعال است.'
        );
        return;
      }
      const ovpns = await listActiveOpenVpnConfigs(env.DB).catch(() => []);
      const target = ovpns.find((r) => r.id === outboundId);
      const ovpnContent = target ? resolveOpenVpnFileContent(target.raw_uri) : null;
      if (!target || !ovpnContent) {
        await tgSendMessage(env, chatId, '⚠️ در حال حاضر فایل OpenVPN فعالی موجود نیست.');
        return;
      }
      const filename = buildSafeDownloadFilename(`SentraOVPN-${target.name}`, 'ovpn');
      await tgSendTextDocument(
        env,
        chatId,
        filename,
        ovpnContent,
        `🛡 <b>پروفایل OpenVPN: ${escapeHtml(target.name)}</b>\n` +
          `فایل بالا را در برنامه <b>OpenVPN Connect</b> Import کنید.`
      );
      return;
    }

    // --- iOS Direct JSON File Export per Tier (Hiddify + sing-box compatible) ---
    if (data.startsWith('ios_export_file:')) {
      const requestedTier = normalizeIosExportTier(data.slice('ios_export_file:'.length));
      if (!requestedTier) {
        return;
      }

      const { user, sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      const meta = getIosExportTierMeta(requestedTier);

      if (user.status !== 'active' || sub.status !== 'active') {
        await tgSendMessage(
          env,
          chatId,
          '⛔ حساب کاربری یا اشتراک شما غیرفعال است. لطفاً برای بررسی وضعیت یا تمدید اشتراک اقدام کنید.',
          {
            inline_keyboard: [
              [{ text: '💎 ارتقای اشتراک', callback_data: 'user_upgrade' }],
              [{ text: '🔙 بازگشت', callback_data: 'ios_connect_guide' }],
            ],
          }
        );
        return;
      }

      const expiresMs = Date.parse(sub.expires_at);
      if (Number.isFinite(expiresMs) && expiresMs <= Date.now()) {
        await tgSendMessage(
          env,
          chatId,
          '⚠️ اعتبار زمانی اشتراک شما به پایان رسیده است. لطفاً اشتراک خود را تمدید کنید.',
          {
            inline_keyboard: [
              [{ text: '💎 ارتقای اشتراک', callback_data: 'user_upgrade' }],
              [{ text: '🔙 بازگشت', callback_data: 'ios_connect_guide' }],
            ],
          }
        );
        return;
      }

      const freeQuotas = await getFreeQuotaSettings(env.DB, env.SENTRA_KV);
      const usedBytes = Number(sub.used_bytes || 0);
      const effectiveQuota =
        Number(sub.quota_bytes || 0) > 0
          ? Number(sub.quota_bytes)
          : resolvePlanTier(sub) === 'free'
          ? freeQuotas.totalQuotaBytes + Math.max(0, Number(sub.special_quota_bytes || 0))
          : Number(sub.traffic_limit_bytes || 0);
      if (effectiveQuota > 0 && usedBytes >= effectiveQuota) {
        await tgSendMessage(
          env,
          chatId,
          '⚠️ حجم اشتراک شما به پایان رسیده است. لطفاً اشتراک خود را ارتقا یا تمدید کنید.',
          {
            inline_keyboard: [
              [{ text: '💎 ارتقای اشتراک', callback_data: 'user_upgrade' }],
              [{ text: '🔙 بازگشت', callback_data: 'ios_connect_guide' }],
            ],
          }
        );
        return;
      }

      const userPlanTier = resolvePlanTier(sub);
      if (!canPlanAccessIosExportTier(userPlanTier, requestedTier)) {
        const requiredPlanName = requestedTier === 'flow_plus' ? 'Sentra Flow+' : 'Sentra Pro';
        await tgSendMessage(
          env,
          chatId,
          `🔒 <b>دسترسی به ${escapeHtml(meta.displayFa)} محدود است</b>\n\n` +
            `فایل کامل سرورهای <b>${escapeHtml(meta.displayFa)}</b> تنها برای کاربران دارای اشتراک <b>${requiredPlanName}</b> فعال است.\n` +
            `برای دریافت فایل کامل این بخش و دسترسی به تمام نودهای اختصاصی، اشتراک خود را ارتقا دهید:`,
          {
            inline_keyboard: [
              [{ text: '💎 ارتقای اشتراک', callback_data: 'user_upgrade' }],
              [{ text: '🔙 بازگشت به اتصال آیفون', callback_data: 'ios_connect_guide' }],
            ],
          }
        );
        return;
      }

      const pool = await getCachedActiveNodesPool(env.DB, env.SENTRA_KV);
      const { config, nodeCount } = compileIosTierExportConfig(pool.core, pool.donated, {
        tier: requestedTier,
      });
      const jsonContent = JSON.stringify(config, null, 2);
      const caption =
        `📦 <b>فایل آماده آیفون — ${escapeHtml(meta.displayFa)}</b>\n` +
        `🌐 تعداد نودهای باکیفیت و سالم: <b>${nodeCount}</b> سرور\n\n` +
        `📲 <b>راهنمای اجرا در آیفون:</b>\n` +
        `فایل بالا را لمس کنید، گزینه <b>Share (اشتراک‌گذاری)</b> را بزنید و برنامه <b>Hiddify</b> یا <b>sing-box</b> را انتخاب کنید.\n\n` +
        `🔗 <b>نصب از App Store:</b>\n` +
        `• Hiddify: ${HIDDIFY_IOS_APP_STORE_URL}\n` +
        `• sing-box: ${IOS_APP_STORE_URL}`;

      await tgSendJsonDocument(env, chatId, meta.filename, jsonContent, caption, {
        inline_keyboard: [
          [
            { text: '📥 نصب Hiddify', url: HIDDIFY_IOS_APP_STORE_URL },
            { text: '📥 نصب sing-box', url: IOS_APP_STORE_URL },
          ],
          [{ text: '🔙 بازگشت به منوی آیفون', callback_data: 'ios_connect_guide' }],
        ],
      });
      return;
    }

    // --- Deprecated V2Ray sublink callbacks -> gently redirect to 8-digit account view ---
    if (data === 'user_get_sub' || data.startsWith('ios_mode_')) {
      const { user, sub } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      const view = await buildUserAccountView(env, user, sub);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    // --- User Upgrade & Payment Receipt ---
    if (data === 'user_upgrade' || data === 'user_quick_renew') {
      const record = await getUserAndSubByTelegramId(env.DB, telegramId);
      await sendOrEditView(env, chatId, editableMessageId, buildUserUpgradeView(record?.sub || null));
      return;
    }

    if (data === 'user_apply_promo') {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await setBotState(env.DB, telegramId, 'user_awaiting_promo_code');
      await tgSendMessage(
        env,
        chatId,
        '🏷 <b>اعمال کد تخفیف</b>\n\nلطفاً کد تخفیف خود را وارد و ارسال کنید (مثلاً <code>OFF30</code>):',
        buildCancelStateInlineMarkup()
      );
      return;
    }

    if (data === 'user_redeem_license') {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await setBotState(env.DB, telegramId, 'user_awaiting_license_key');
      await tgSendMessage(
        env,
        chatId,
        '🎁 <b>فعال‌سازی کد لایسنس</b>\n\nلطفاً کد لایسنس خود را به فرمت <code>SENTRA-XXXX-XXXX</code> وارد و ارسال کنید:',
        buildCancelStateInlineMarkup()
      );
      return;
    }

    if (
      data === 'user_submit_receipt_1m' ||
      data === 'user_submit_receipt_3m' ||
      data === 'user_submit_receipt_pro' ||
      data === 'user_submit_receipt_flow' ||
      data === 'user_submit_receipt_gaming_dns' ||
      data.startsWith('user_submit_receipt_1m:') ||
      data.startsWith('user_submit_receipt_3m:') ||
      data.startsWith('user_submit_receipt_pro:') ||
      data.startsWith('user_submit_receipt_flow:') ||
      data.startsWith('user_submit_receipt_gaming_dns:')
    ) {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      const isGamingDns = data.startsWith('user_submit_receipt_gaming_dns');
      const isThreeMonth =
        data.startsWith('user_submit_receipt_3m') || data.startsWith('user_submit_receipt_flow');
      const plan = isGamingDns
        ? 'اشتراک DNS گیمینگ'
        : isThreeMonth
          ? `${UNIFIED_PLAN_DISPLAY_FA} (۳ ماهه - ۹۰ روز)`
          : `${UNIFIED_PLAN_DISPLAY_FA} (۱ ماهه - ۳۰ روز)`;
      const baseAmount = isGamingDns
        ? GAMING_DNS_PLAN_PRICE_TOMAN
        : isThreeMonth
          ? UNIFIED_3M_PRICE_TOMAN
          : UNIFIED_1M_PRICE_TOMAN;
      let amount = baseAmount;
      let promoNote = '';
      let appliedPromoCode: string | null = null;

      const colonIdx = data.indexOf(':');
      if (colonIdx > 0) {
        const promoId = Number(data.slice(colonIdx + 1));
        if (Number.isInteger(promoId) && promoId > 0) {
          const consumed = await consumePromoCodeAtomic(env.DB, promoId);
          if (!consumed.ok) {
            await tgSendMessage(
              env,
              chatId,
              `❌ ${escapeHtml(consumed.error)}\n\nمی‌توانید بدون کد تخفیف یا با کد معتبر دیگر اقدام کنید.`
            );
            return;
          }
          amount = applyDiscountToman(baseAmount, consumed.promo.discount_percent);
          appliedPromoCode = consumed.promo.code;
          promoNote = `🏷 کد تخفیف اعمال‌شده: <code>${escapeHtml(consumed.promo.code)}</code> (<b>${consumed.promo.discount_percent}%</b>)\n`;
        }
      }

      // Store 'pro' (1m/30d) or 'flow_plus' (3m/90d) so live D1 CHECK constraints remain 100% compatible
      const planCode: 'pro' | 'flow_plus' | 'gaming_dns' = isGamingDns
        ? 'gaming_dns'
        : isThreeMonth
          ? 'flow_plus'
          : 'pro';
      await setBotState(env.DB, telegramId, 'awaiting_donation_receipt', {
        plan,
        planCode,
        amount,
        promoCode: appliedPromoCode,
      });

      const formattedCard = formatAdminCardNumber(env.ADMIN_CARD_NUMBER);
      const cardHolder = String(env.ADMIN_CARD_HOLDER || '').trim();
      const cardSection = formattedCard
        ? `🏦 شماره کارت جهت واریز کارت‌به‌کارت:\n<code>${escapeHtml(formattedCard)}</code>\n` +
          (cardHolder ? `👤 به‌نام: <b>${escapeHtml(cardHolder)}</b>\n` : '') +
          `\n`
        : `🏦 <i>شماره کارت از طریق پشتیبانی در اختیار شما قرار می‌گیرد (تنظیم ADMIN_CARD_NUMBER).</i>\n\n`;

      await tgSendMessage(
        env,
        chatId,
        `💳 <b>پرداخت کارت‌به‌کارت برای پلن ${escapeHtml(plan)}</b>\n\n` +
          `${promoNote}` +
          `💰 مبلغ قابل پرداخت: <b>${amount.toLocaleString('en-US')} تومان</b>\n` +
          `${cardSection}` +
          `📸 پس از واریز، لطفاً <b>تصویر (اسکرین‌شات) رسید واریزی</b> یا <b>شماره پیگیری تراکنش</b> را همینجا ارسال کنید تا برای بررسی آنی به مدیریت ارسال و اشتراک شما فعال شود:`,
        buildCancelStateInlineMarkup()
      );
      return;
    }

    // --- User Donate Outbound / Sublink ---
    if (data === 'user_donate_outbound') {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await sendOrEditView(env, chatId, editableMessageId, buildUserDonateMenuView());
      return;
    }

    if (data === 'user_donate_single_node') {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await setBotState(env.DB, telegramId, 'awaiting_donate_outbound');
      await tgSendMessage(
        env,
        chatId,
        '➕ <b>اهدای اوتباند / سابلینک (کانفیگ تکی)</b>\n\n' +
          'لینک اوتباند/سابلینک خود (<code>vless://</code>, <code>vmess://</code>, <code>trojan://</code>, <code>hy2://</code>, <code>ss://</code>, <code>tuic://</code>) یا کانفیگ JSON سینگ‌باکس را ارسال کنید تا پس از بررسی امنیتی و تأیید مدیریت در اکوسیستم ثبت شود:',
        buildCancelStateInlineMarkup()
      );
      return;
    }

    if (data === 'user_donate_sublink') {
      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await setBotState(env.DB, telegramId, 'awaiting_donate_sublink');
      await tgSendMessage(
        env,
        chatId,
        '🔗 <b>اهدای سابلینک (Subscription)</b>\n\n' +
          'لطفاً لینک اشتراک معتبر با پروتکل <code>https://</code> (حداکثر ۵۱۲ کاراکتر و بدون نام کاربری/رمز در آدرس) را ارسال کنید.\n' +
          'سابلینک شما پس از بررسی امنیتی و تأیید ادمین، به‌صورت خودکار توسط QualityEngine پایش و به شبکه اضافه خواهد شد:',
        buildCancelStateInlineMarkup()
      );
      return;
    }

    // --- User Connection Guide ---
    if (data === 'user_guide') {
      await sendOrEditView(env, chatId, editableMessageId, buildUserGuideView('overview'));
      return;
    }
    if (data === 'user_guide_android') {
      await sendOrEditView(env, chatId, editableMessageId, buildUserGuideView('android'));
      return;
    }
    if (data === 'user_guide_windows') {
      await sendOrEditView(env, chatId, editableMessageId, buildUserGuideView('windows'));
      return;
    }

    // --- User Download App ---
    if (data === 'user_download_app') {
      const view = await buildUserDownloadAppView(env);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    if (data === 'user_dl_android' || data === 'user_dl_windows') {
      const platform = data === 'user_dl_android' ? 'android' : 'windows';
      await sendPlatformReleaseDownload(env, chatId, platform);
      return;
    }

    // --- User Support & Tickets ---
    if (data === 'user_support' || data === 'user_tickets') {
      const { user } = await ensureTelegramUserAndSubscription(
        env.DB,
        q.from,
        isEnvAdmin(env, telegramId)
      );
      const view = await buildUserSupportView(env, user);
      await sendOrEditView(env, chatId, editableMessageId, view);
      return;
    }

    if (data.startsWith('user_ticket_new_')) {
      const rawCat = data.slice('user_ticket_new_'.length);
      const allowedCategories = ['connection', 'billing', 'device_setup', 'performance', 'other'];
      const category = allowedCategories.includes(rawCat) ? rawCat : 'other';
      const catNames: Record<string, string> = {
        connection: 'مشکل اتصال',
        billing: 'پرداخت و اشتراک',
        device_setup: 'راه‌اندازی دستگاه',
        performance: 'سرعت و کیفیت',
        other: 'سایر موارد',
      };

      await ensureTelegramUserAndSubscription(env.DB, q.from, isEnvAdmin(env, telegramId));
      await setBotState(env.DB, telegramId, 'awaiting_support_ticket', { category });
      await tgSendMessage(
        env,
        chatId,
        `🎫 <b>ثبت تیکت پشتیبانی (${escapeHtml(catNames[category])})</b>\n\n` +
          `لطفاً توضیحات مشکل یا درخواست خود را در یک پیام متنی ارسال کنید تا تیکت شما ثبت و پیگیری شود:`,
        buildCancelStateInlineMarkup()
      );
      return;
    }

    // --- Admin Panel Callbacks (Strict Per-Permission RBAC Guard) ---
    if (
      data.startsWith('adm_') ||
      data.startsWith('admin_') ||
      data.startsWith('approve_pay:') ||
      data.startsWith('reject_pay:') ||
      data === 'create_promo' ||
      data === 'create_license'
    ) {
      const requiredScope = resolveAdminCallbackScope(data);
      if (!isAdminAllowedScope(adminAccess, requiredScope)) {
        await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
        return;
      }

      // --- Card-to-Card Payment Receipt Approval / Rejection (`approve_pay:<id>` / `reject_pay:<id>`) ---
      if (data.startsWith('approve_pay:') || data.startsWith('reject_pay:')) {
        await ensureSchemaColumns(env.DB);
        const isApprove = data.startsWith('approve_pay:');
        const paymentId = Number(
          data.slice(isApprove ? 'approve_pay:'.length : 'reject_pay:'.length)
        );
        if (!Number.isSafeInteger(paymentId) || paymentId <= 0) return;

        const payRow = await env.DB.prepare(
          `SELECT p.id, p.user_id, p.plan, p.amount, p.receipt_file_id, p.file_unique_id, p.status,
                  u.telegram_id, u.first_name, u.username, u.password_hash
           FROM payments p
           JOIN users u ON u.id = p.user_id
           WHERE p.id = ?
           LIMIT 1`
        )
          .bind(paymentId)
          .first<{
            id: number;
            user_id: number;
            plan: 'pro' | 'flow_plus' | 'gaming_dns';
            amount: number;
            receipt_file_id: string;
            file_unique_id: string | null;
            status: 'pending' | 'approved' | 'rejected';
            telegram_id: number | null;
            first_name: string;
            username: string | null;
            password_hash: string | null;
          }>();

        if (!payRow) {
          await tgSendMessage(env, chatId, `❌ رسید پرداخت #PAY-${paymentId} یافت نشد.`);
          return;
        }

        if (payRow.status !== 'pending') {
          await tgSendMessage(
            env,
            chatId,
            `ℹ️ رسید <code>#PAY-${paymentId}</code> قبلاً با وضعیت <b>${escapeHtml(payRow.status)}</b> بررسی شده است.`
          );
          return;
        }

        const nextStatus = isApprove ? 'approved' : 'rejected';
        const transitionRes = await env.DB.prepare(
          `UPDATE payments
           SET status = ?, reviewed_by = ?, reviewed_at = CURRENT_TIMESTAMP
           WHERE id = ? AND status = 'pending'`
        )
          .bind(nextStatus, telegramId, paymentId)
          .run();

        if (
          typeof transitionRes.meta?.changes === 'number' &&
          transitionRes.meta.changes === 0
        ) {
          await tgSendMessage(
            env,
            chatId,
            `ℹ️ رسید <code>#PAY-${paymentId}</code> قبلاً بررسی شده است.`
          );
          return;
        }

        const isGamingDns = payRow.plan === 'gaming_dns';
        const durationDays = isGamingDns
          ? GAMING_DNS_PLAN_DURATION_DAYS
          : resolveUnifiedBillingDurationDays(payRow.plan);
        const isThreeMonth = durationDays === UNIFIED_3M_DURATION_DAYS;
        const targetTierDisplay = isGamingDns
          ? '🎮 اشتراک DNS گیمینگ'
          : `${UNIFIED_PLAN_DISPLAY_FA} (${isThreeMonth ? '۳ ماهه' : '۱ ماهه'})`;
        // Persist DB-safe tier/plan_tier ('Sentra Pro'/'pro' or 'Sentra Flow+'/'flow_plus') so existing D1 CHECK constraints never fail
        const dbTier = isThreeMonth ? 'Sentra Flow+' : 'Sentra Pro';
        const dbPlanTier: 'pro' | 'flow_plus' = isThreeMonth ? 'flow_plus' : 'pro';
        const targetSpecialQuota = STATIC_IP_QUOTA_BYTES;
        const targetLimit = STATIC_IP_QUOTA_BYTES + GAMING_WG_QUOTA_BYTES;

        if (isApprove) {
          const userSub = await env.DB.prepare(
            'SELECT id, plan_tier, expires_at, gaming_dns_expires_at FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
          )
            .bind(payRow.user_id)
            .first<{
              id: number;
              plan_tier?: string | null;
              expires_at: string;
              gaming_dns_expires_at?: number | null;
            }>();

          const approveBatch: D1PreparedStatement[] = [];
          let nextExpiresIso = new Date(Date.now() + durationDays * 24 * 60 * 60 * 1000).toISOString();

          if (userSub) {
            if (isGamingDns) {
              const nowSec = Math.floor(Date.now() / 1000);
              const existingGamingExp = Number(userSub.gaming_dns_expires_at || 0);
              const baseSec = Math.max(nowSec, Number.isFinite(existingGamingExp) ? existingGamingExp : 0);
              const nextGamingExpSec = baseSec + GAMING_DNS_PLAN_DURATION_DAYS * 86400;
              nextExpiresIso = new Date(nextGamingExpSec * 1000).toISOString();
              const nextPlanType =
                userSub.plan_tier === 'pro' || userSub.plan_tier === 'flow_plus'
                  ? userSub.plan_tier
                  : 'gaming_dns';

              approveBatch.push(
                env.DB.prepare(
                  `UPDATE subscriptions
                   SET gaming_dns_expires_at = ?,
                       plan_type = ?,
                       max_concurrent_devices = ?,
                       account_rev = COALESCE(account_rev, 1) + 1,
                       updated_at = CURRENT_TIMESTAMP
                   WHERE id = ?`
                ).bind(nextGamingExpSec, nextPlanType, STRICT_MAX_DEVICES, userSub.id)
              );
            } else {
              const baseMs = Math.max(Date.now(), Date.parse(userSub.expires_at) || Date.now());
              nextExpiresIso = new Date(baseMs + durationDays * 24 * 60 * 60 * 1000).toISOString();
              approveBatch.push(
                env.DB.prepare(
                  `UPDATE subscriptions
                   SET tier = ?, plan_tier = ?, plan_type = ?, traffic_limit_bytes = ?, quota_bytes = ?,
                       used_static_bytes = 0, quota_static_bytes = ?,
                       used_gaming_bytes = 0, quota_gaming_bytes = ?,
                       special_quota_bytes = ?, special_used_bytes = 0,
                       max_concurrent_devices = ?,
                       quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
                       status = 'active', expires_at = ?,
                       account_rev = COALESCE(account_rev, 1) + 1,
                       updated_at = CURRENT_TIMESTAMP
                   WHERE id = ?`
                ).bind(
                  dbTier,
                  dbPlanTier,
                  dbPlanTier,
                  targetLimit,
                  STATIC_IP_QUOTA_BYTES,
                  STATIC_IP_QUOTA_BYTES,
                  GAMING_WG_QUOTA_BYTES,
                  targetSpecialQuota,
                  STRICT_MAX_DEVICES,
                  nextExpiresIso,
                  userSub.id
                )
              );
            }
          }

          if (payRow.file_unique_id) {
            approveBatch.push(
              env.DB.prepare(
                `UPDATE donations
                 SET status = 'approved', subscription_granted = 1
                 WHERE file_unique_id = ? AND status = 'pending'`
              ).bind(payRow.file_unique_id)
            );
          }

          if (approveBatch.length > 0) {
            await executeD1Batch(env.DB, approveBatch);
          }

          if (!isGamingDns && userSub) {
            await tryProvisionCoreAccount(env, {
              userId: payRow.user_id,
              subscriptionId: userSub.id,
              dataLimitBytes: targetLimit,
              expiresAtIso: nextExpiresIso,
            });
          }

          if (payRow.telegram_id) {
            const quotaLine = isGamingDns
              ? '🎮 دسترسی ۳۰ روزه به DNS هوشمند گیمینگ'
              : `🛡 ۵۰ گیگ آی‌پی ثابت + 🎮 ۲۰ گیگ وایرگارد گیمینگ + 🎯 DNS هوشمند (حداکثر ${STRICT_MAX_DEVICES} دستگاه)`;
            const expiresDateShort = nextExpiresIso.slice(0, 10);
            const needsAppCreds = !payRow.username || !payRow.password_hash;
            if (needsAppCreds) {
              await setBotState(env.DB, payRow.telegram_id, 'paid_cred_username');
            }
            await tgSendMessage(
              env,
              payRow.telegram_id,
              `✅ <b>پرداخت شما (#PAY-${payRow.id}) تایید و اشتراک فعال شد!</b>\n\n` +
                `💎 پلن فعال‌شده: <b>${escapeHtml(targetTierDisplay)}</b>\n` +
                `📊 سهمیه: <b>${quotaLine}</b>\n` +
                `📅 اعتبار تا: <code>${escapeHtml(expiresDateShort)}</code> (${durationDays} روز)\n\n` +
                (needsAppCreds
                  ? `🔐 <b>مرحله ۱ از ۳ — تنظیم نام کاربری اپلیکیشن:</b>\nبرای ورود به اپلیکیشن SentraVPN، لطفاً همین حالا <b>نام کاربری</b> دلخواه خود را ارسال کنید (۳ تا ۲۴ کاراکتر انگلیسی، عدد یا <code>_</code>):`
                  : `از بخش «👤 حساب کاربری» یا اپلیکیشن SentraVPN با نام کاربری و رمز عبور خود می‌توانید متصل شوید.`),
              needsAppCreds ? buildCancelStateInlineMarkup() : undefined
            );
          }
        } else {
          if (payRow.file_unique_id) {
            await env.DB.prepare(
              `UPDATE donations SET status = 'rejected' WHERE file_unique_id = ? AND status = 'pending'`
            )
              .bind(payRow.file_unique_id)
              .run();
          }

          if (payRow.telegram_id) {
            const retryCallback = isGamingDns
              ? 'user_submit_receipt_gaming_dns'
              : isThreeMonth
                ? 'user_submit_receipt_3m'
                : 'user_submit_receipt_1m';
            await tgSendMessage(
              env,
              payRow.telegram_id,
              `❌ <b>رسید پرداخت شما (#PAY-${payRow.id}) توسط مدیریت رد شد.</b>\n\n` +
                `لطفاً از صحت مبلغ و تصویر واضح رسید اطمینان حاصل کنید و مجدداً ارسال نمایید یا با پشتیبانی در تماس باشید.`,
              {
                inline_keyboard: [
                  [{ text: '🔄 ارسال مجدد رسید واریزی', callback_data: retryCallback }],
                  [{ text: '🎫 تماس با پشتیبانی', callback_data: 'user_support' }],
                ],
              }
            );
          }
        }

        const originalBody = q.message?.caption || q.message?.text || '';
        const statusStamp = isApprove
          ? `\n\n✅ <b>تایید و فعال‌سازی شد</b> (توسط ادمین <code>${telegramId}</code>)`
          : `\n\n❌ <b>رسید رد شد</b> (توسط ادمین <code>${telegramId}</code>)`;
        const updatedBody = originalBody
          ? `${escapeHtml(originalBody)}${statusStamp}`
          : `💳 رسید <code>#PAY-${payRow.id}</code> — ${escapeHtml(targetTierDisplay)}${statusStamp}`;

        const hasMediaMessage = Boolean(q.message?.photo?.length || q.message?.document);
        if (messageId) {
          const edited = hasMediaMessage
            ? await tgEditMessageCaption(env, chatId, messageId, updatedBody, {
                inline_keyboard: [],
              })
            : await tgEditMessageText(env, chatId, messageId, updatedBody, {
                inline_keyboard: [],
              });
          if (!edited) {
            await tgSendMessage(env, chatId, updatedBody);
          }
        }
        return;
      }

      if (data === 'adm_panel_home' || data === 'admin_panel_home') {
        await clearBotState(env.DB, telegramId);
        const panel = await buildAdminPanelHomeViewWithFlags(env, adminAccess);
        await sendOrEditView(env, chatId, editableMessageId, panel);
        return;
      }

      if (data === 'admin_provision_warp') {
        if (!isEnvSuperAdmin(env, telegramId)) {
          await tgSendMessage(env, chatId, '⛔ دسترسی محدود به مدیر اصلی سیستم (ADMIN_TELEGRAM_ID) است.');
          return;
        }
        try {
          const provisioned = await provisionFreeWarpAccount(env.DB);
          const reservedStr = JSON.stringify(provisioned.reserved);
          const msg =
            `✅ <b>اکانت رایگان Cloudflare WARP با موفقیت ثبت و فعال شد</b>\n\n` +
            `🆔 شناسه اکانت: <code>${escapeHtml(provisioned.accountId)}</code>\n` +
            `🌐 آدرس IPv4: <code>${escapeHtml(provisioned.ipv4Address)}</code>\n` +
            `🧩 Reserved: <code>${escapeHtml(reservedStr)}</code>\n` +
            `📊 تعداد کل اکانت‌های فعال WARP در D1: <b>${provisioned.activeCount}</b>`;
          await sendOrEditView(env, chatId, editableMessageId, {
            text: msg,
            replyMarkup: {
              inline_keyboard: [
                [{ text: '🌀 تولید اکانت WARP جدید دیگر', callback_data: 'admin_provision_warp' }],
                [{ text: '⬅️ بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
              ],
            },
          });
        } catch (err) {
          const errMsg = err instanceof Error ? err.message : String(err);
          await sendOrEditView(env, chatId, editableMessageId, {
            text: `❌ <b>خطا در ثبت خودکار اکانت WARP رایگان</b>\n<code>${escapeHtml(errMsg.slice(0, 220))}</code>`,
            replyMarkup: {
              inline_keyboard: [
                [{ text: '🔄 تلاش مجدد', callback_data: 'admin_provision_warp' }],
                [{ text: '⬅️ بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }],
              ],
            },
          });
        }
        return;
      }

      // --- Super Admin: Multi-Panel Core Management Wizard (`admin_panels_*`, `admin_add_panel_*`) ---
      if (
        data === 'admin_panels_menu' ||
        data === 'admin_add_panel_start' ||
        data === 'admin_add_panel_cancel' ||
        data === 'admin_add_panel_inbound_default' ||
        data === 'admin_add_panel_retry_username' ||
        data === 'admin_add_panel_retry_url' ||
        data.startsWith('admin_add_panel_type:') ||
        data.startsWith('admin_panel_view:') ||
        data.startsWith('admin_panel_test:') ||
        data.startsWith('admin_panel_toggle:') ||
        data.startsWith('admin_panel_delete:')
      ) {
        if (!isEnvSuperAdmin(env, telegramId)) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⛔ دسترسی محدود به مدیر اصلی سیستم (ADMIN_TELEGRAM_ID) است.');
          return;
        }

        if (data === 'admin_panels_menu') {
          await clearBotState(env.DB, telegramId);
          const view = await buildAdminPanelsMenuView(env);
          await sendOrEditView(env, chatId, editableMessageId, view);
          return;
        }

        if (data === 'admin_add_panel_cancel') {
          await clearBotState(env.DB, telegramId);
          const view = await buildAdminPanelsMenuView(env, '❌ عملیات افزودن پنل لغو شد.');
          await sendOrEditView(env, chatId, editableMessageId, view);
          return;
        }

        if (data === 'admin_add_panel_start') {
          await clearBotState(env.DB, telegramId);
          await sendOrEditView(env, chatId, editableMessageId, buildAdminAddPanelTypeView());
          return;
        }

        if (data.startsWith('admin_add_panel_type:')) {
          const panelType = data.slice('admin_add_panel_type:'.length);
          if (!isCorePanelType(panelType)) return;
          await setBotState(env.DB, telegramId, 'awaiting_panel_name', { panelType });
          await sendOrEditView(env, chatId, editableMessageId, {
            text:
              `🏷 <b>انتخاب نوع: ${escapeHtml(CORE_PANEL_TYPE_LABELS[panelType])}</b>\n\n` +
              `📝 یک نام دلخواه برای این پنل وارد کنید (مثلاً: پاسارگارد آلمان):`,
            replyMarkup: buildCorePanelCancelMarkup(),
          });
          return;
        }

        if (data === 'admin_add_panel_retry_username') {
          const state = await getBotState(env.DB, telegramId);
          const draft = state
            ? (JSON.parse(state.payload_json || '{}') as {
                panelType?: string;
                name?: string;
                baseUrl?: string;
                inboundId?: number;
              })
            : {};
          if (!isCorePanelType(draft.panelType) || !draft.name || !draft.baseUrl || draft.panelType === 'hiddify') {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          await setBotState(env.DB, telegramId, 'awaiting_panel_username', {
            panelType: draft.panelType,
            name: draft.name,
            baseUrl: draft.baseUrl,
            ...(typeof draft.inboundId === 'number' ? { inboundId: draft.inboundId } : {}),
          });
          await sendOrEditView(env, chatId, editableMessageId, {
            text: `👤 نام کاربری (Username) ادمین پنل را وارد کنید:`,
            replyMarkup: buildCorePanelCancelMarkup(),
          });
          return;
        }

        if (data === 'admin_add_panel_retry_url') {
          const state = await getBotState(env.DB, telegramId);
          const draft = state
            ? (JSON.parse(state.payload_json || '{}') as {
                panelType?: string;
                name?: string;
              })
            : {};
          if (!isCorePanelType(draft.panelType) || !draft.name) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          await setBotState(env.DB, telegramId, 'awaiting_panel_url', {
            panelType: draft.panelType,
            name: draft.name,
          });
          await sendOrEditView(env, chatId, editableMessageId, {
            text:
              `🌐 <b>نام پنل:</b> <b>${escapeHtml(draft.name)}</b>\n\n` +
              `🔗 آدرس اصلی پنل را همراه با پورت ارسال کنید (مثلاً: <code>https://sub.domain.com:2053</code>)\n` +
              `💡 <i>بدون پسوندهایی مثل <code>/dashboard</code> یا <code>/login</code> (در صورت وجود به صورت خودکار پاک می‌شوند).</i>`,
            replyMarkup: buildCorePanelCancelMarkup(),
          });
          return;
        }

        if (data === 'admin_add_panel_inbound_default') {
          const state = await getBotState(env.DB, telegramId);
          const draft = state
            ? (JSON.parse(state.payload_json || '{}') as {
                panelType?: string;
                name?: string;
                baseUrl?: string;
                username?: string;
                password?: string;
              })
            : {};
          if (
            !state ||
            state.state_type !== 'awaiting_panel_inbound_id' ||
            draft.panelType !== '3xui' ||
            !draft.name ||
            !draft.baseUrl ||
            !draft.username ||
            !draft.password
          ) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          await verifyAndSaveWizardCorePanel(env, {
            chatId,
            telegramId,
            panelType: '3xui',
            name: draft.name,
            baseUrl: draft.baseUrl,
            username: draft.username,
            secret: draft.password,
            inboundId: 1,
          });
          return;
        }

        if (data.startsWith('admin_panel_view:')) {
          const panelId = Number(data.slice('admin_panel_view:'.length));
          const view = await buildAdminPanelDetailView(env, panelId);
          if (!view) {
            const listView = await buildAdminPanelsMenuView(env, '❌ پنل مورد نظر یافت نشد.');
            await sendOrEditView(env, chatId, editableMessageId, listView);
            return;
          }
          await sendOrEditView(env, chatId, editableMessageId, view);
          return;
        }

        if (data.startsWith('admin_panel_test:')) {
          const panelId = Number(data.slice('admin_panel_test:'.length));
          const panel = await getCorePanelById(env.DB, panelId);
          if (!panel) {
            const listView = await buildAdminPanelsMenuView(env, '❌ پنل مورد نظر یافت نشد.');
            await sendOrEditView(env, chatId, editableMessageId, listView);
            return;
          }
          const testRes = await testCorePanelConnection(env, panel);
          if (testRes.ok) {
            await updateCorePanelHealth(env.DB, panel.id, testRes.latencyMs);
          }
          const notice = testRes.ok
            ? `✅ <b>اتصال به پنل با موفقیت برقرار شد</b> (<code>${testRes.latencyMs}ms</code>)`
            : `❌ <b>تست اتصال ناموفق بود:</b> <code>${escapeHtml(sanitizeTelegramText(testRes.error || 'Error', 280))}</code>`;
          const detailView = await buildAdminPanelDetailView(env, panel.id, notice);
          if (detailView) {
            await sendOrEditView(env, chatId, editableMessageId, detailView);
          }
          return;
        }

        if (data.startsWith('admin_panel_toggle:')) {
          const panelId = Number(data.slice('admin_panel_toggle:'.length));
          const updated = await toggleCorePanelActive(env.DB, panelId);
          if (!updated) {
            const listView = await buildAdminPanelsMenuView(env, '❌ پنل مورد نظر یافت نشد.');
            await sendOrEditView(env, chatId, editableMessageId, listView);
            return;
          }
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          const notice =
            updated.is_active === 1
              ? '🟢 پنل با موفقیت <b>فعال</b> شد.'
              : '🔴 پنل با موفقیت <b>غیرفعال</b> شد.';
          const detailView = await buildAdminPanelDetailView(env, updated.id, notice);
          if (detailView) {
            await sendOrEditView(env, chatId, editableMessageId, detailView);
          }
          return;
        }

        if (data.startsWith('admin_panel_delete:')) {
          const panelId = Number(data.slice('admin_panel_delete:'.length));
          await deleteCorePanelRecord(env, panelId);
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          const listView = await buildAdminPanelsMenuView(env, '🗑 پنل با موفقیت حذف شد.');
          await sendOrEditView(env, chatId, editableMessageId, listView);
          return;
        }
      }

      // --- Super Admin: Global WireGuard Gaming Feature Toggle (`admin_toggle_wg_gaming`) ---
      if (data === 'admin_toggle_wg_gaming') {
        await clearBotState(env.DB, telegramId);
        const current = await isWgGamingEnabled(env.DB, env.SENTRA_KV);
        const nextVal = !current;
        await setWgGamingEnabled(env.DB, nextVal, env.SENTRA_KV, env);
        const ffEnabled = await getFirefoxEdgeSubEnabled(env);
        const panel = buildAdminPanelHomeView(adminAccess, nextVal, ffEnabled);
        await sendOrEditView(env, chatId, editableMessageId, panel);
        return;
      }

      // --- Super Admin: Firefox Edge Subscription Outbounds Toggle (`admin_toggle_firefox_sub`) ---
      if (data === 'admin_toggle_firefox_sub') {
        if (!adminAccess.isSuperAdmin) {
          await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز (فقط مدیر کل)');
          return;
        }
        await clearBotState(env.DB, telegramId);
        const current = await getFirefoxEdgeSubEnabled(env);
        const nextVal = !current;
        await setFirefoxEdgeSubEnabled(env, nextVal);
        await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
        await flushNodeAndSubCachesUpstash(env);
        const [wgEnabled, ffHealth] = await Promise.all([
          isWgGamingEnabled(env.DB, env.SENTRA_KV),
          getFirefoxRelayCacheHealth(env),
        ]);
        const panel = buildAdminPanelHomeView(adminAccess, wgEnabled, nextVal);
        const healthLine = ffHealth.hasCachedToken
          ? `\n📊 کش توکن ProxyPass: فعال (<code>${ffHealth.serverCount}</code> سرور، انقضا تا <code>${Math.ceil(ffHealth.expiresInSec / 60)}m</code>)`
          : `\n📊 وضعیت اکانت فایرفاکس: ${ffHealth.configuredAccounts > 0 ? 'آماده دریافت توکن' : 'تنظیم نشده (FIREFOX_RELAY_CREDENTIALS)'}`;
        await sendOrEditView(env, chatId, editableMessageId, {
          text: `${panel.text}${healthLine}`,
          replyMarkup: panel.replyMarkup,
        });
        return;
      }

      // --- Outbounds/Admin: WireGuard Gaming Nodes Management (`wg_gaming_nodes`) ---
      if (data === 'adm_wg_nodes_menu') {
        await clearBotState(env.DB, telegramId);
        const view = await buildAdminWgNodesView(env, adminAccess);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_wg_node_add') {
        await setBotState(env.DB, telegramId, 'admin_awaiting_wg_node');
        await tgSendMessage(
          env,
          chatId,
          `🛰 <b>افزودن نود وایرگارد گیمینگ جدید</b>\n\n` +
            `اطلاعات نود را در یک خط و با جداکننده <code>|</code> ارسال کنید:\n` +
            `<code>Name | Region | endpoint:port | PublicKey | PrivateKeyOrTemplate | MTU | SupportedGames | AllowedIPs</code>\n\n` +
            `مثال:\n` +
            `<code>Frankfurt Gaming #1 | DE | 185.10.20.30:51820 | BASE64_PUBKEY= | BASE64_PRIVKEY= | 1320 | valorant,cs2,warzone | 0.0.0.0/0</code>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_wg_node_toggle:')) {
        const nodeId = Number(data.slice('adm_wg_node_toggle:'.length));
        if (Number.isSafeInteger(nodeId) && nodeId > 0) {
          await toggleWgGamingNodeActive(env.DB, nodeId);
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
        }
        const view = await buildAdminWgNodesView(env, adminAccess);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_wg_node_del:')) {
        const nodeId = Number(data.slice('adm_wg_node_del:'.length));
        if (Number.isSafeInteger(nodeId) && nodeId > 0) {
          await removeWgGamingNode(env.DB, nodeId);
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
        }
        const view = await buildAdminWgNodesView(env, adminAccess);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      // --- Super Admin: Bot Admins RBAC Management (`bot_admins`) ---
      if (data === 'adm_admins') {
        await clearBotState(env.DB, telegramId);
        const view = await buildAdminAdminsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_admin_add') {
        await setBotState(env.DB, telegramId, 'admin_awaiting_new_admin');
        await tgSendMessage(
          env,
          chatId,
          `➕ <b>افزودن ادمین جدید</b>\n\n` +
            `لطفاً <b>شناسه عددی تلگرام (Telegram ID)</b> کاربر مورد نظر را ارسال کنید <b>یا یک پیام از آن کاربر به اینجا فوروارد (Forward) نمایید</b>:`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_admin_view_')) {
        const targetId = Number(data.slice('adm_admin_view_'.length));
        if (!Number.isSafeInteger(targetId) || targetId <= 0) return;
        const view = await buildAdminAdminDetailView(env, targetId);
        if (!view) {
          await tgSendMessage(env, chatId, '❌ ادمین مورد نظر یافت نشد.');
          return;
        }
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_admin_perm_')) {
        const match = /^adm_admin_perm_(\d+)_(users|outbounds|licenses|broadcast)$/.exec(data);
        if (!match) return;
        const targetId = Number(match[1]);
        const perm = match[2] as AdminPermission;
        await toggleBotAdminPermission(env.DB, targetId, perm);
        const view = await buildAdminAdminDetailView(env, targetId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_admin_del_')) {
        const targetId = Number(data.slice('adm_admin_del_'.length));
        if (!Number.isSafeInteger(targetId) || targetId <= 0) return;
        await removeBotAdmin(env.DB, targetId);
        const view = await buildAdminAdminsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      // --- Licenses & Promo Codes Management (`licenses` permission) ---
      if (data === 'adm_licenses_menu') {
        await clearBotState(env.DB, telegramId);
        const view = await buildAdminLicensesMenuView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'create_promo') {
        await setBotState(env.DB, telegramId, 'admin_awaiting_promo_input');
        await tgSendMessage(
          env,
          chatId,
          `➕ <b>ساخت کد تخفیف جدید</b>\n\n` +
            `اطلاعات کد تخفیف را دقیقاً با فرمت زیر ارسال کنید:\n` +
            `<code>کد | درصد تخفیف | سقف تعداد استفاده | روز اعتبار</code>\n\n` +
            `مثال: <code>OFF30 | 30 | 50 | 7</code>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data === 'create_license') {
        await clearBotState(env.DB, telegramId);
        await sendOrEditView(env, chatId, editableMessageId, buildAdminCreateLicensePlanView());
        return;
      }

      if (data === 'adm_lic_plan_pro' || data === 'adm_lic_plan_flow_plus') {
        const planTier: 'pro' | 'flow_plus' =
          data === 'adm_lic_plan_flow_plus' ? 'flow_plus' : 'pro';
        await setBotState(env.DB, telegramId, 'admin_awaiting_license_params', { planTier });
        await tgSendMessage(
          env,
          chatId,
          `🔑 <b>صدور لایسنس برای پلن ${planTier === 'flow_plus' ? 'Sentra Flow+' : 'Sentra Pro'}</b>\n\n` +
            `لطفاً <b>مدت اعتبار (روز)</b> و <b>تعداد لایسنس (۱ تا ۱۰)</b> را با فاصله ارسال کنید:\n` +
            `مثال برای ۳ لایسنس ۳۰ روزه: <code>30 3</code>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_lic_send_')) {
        const licenseKey = data.slice('adm_lic_send_'.length).trim().toUpperCase();
        if (!/^SENTRA-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(licenseKey)) return;
        await setBotState(env.DB, telegramId, 'admin_awaiting_license_target', { licenseKey });
        await tgSendMessage(
          env,
          chatId,
          `📤 <b>ارسال مستقیم لایسنس به کاربر</b>\n\n` +
            `🔑 کد لایسنس: <code>${escapeHtml(licenseKey)}</code>\n\n` +
            `لطفاً <b>شناسه عددی تلگرام (Telegram ID)</b> کاربر مقصد را ارسال کنید:`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      // --- Broadcast & Unpin Broadcasts Management ---
      if (data === 'admin_broadcast') {
        const initialDraft: BroadcastDraftState = {
          pinMessage: false,
          buttonText: null,
          buttonUrl: null,
        };
        await setBotState(env.DB, telegramId, 'admin_awaiting_broadcast', initialDraft as unknown as Record<string, unknown>);
        await tgSendMessage(
          env,
          chatId,
          `📢 <b>ارسال پیام همگانی جدید</b>\n\n` +
            `لطفاً پیام مورد نظر خود (متن، عکس، ویدیو، فایل، ویس، استیکر یا پیام فورواردی) را همینجا ارسال کنید:`,
          { inline_keyboard: [[{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }]] }
        );
        return;
      }

      if (data === 'admin_broadcast_cancel') {
        await clearBotState(env.DB, telegramId);
        await sendOrEditView(env, chatId, editableMessageId, buildAdminPanelHomeView(adminAccess));
        return;
      }

      if (data === 'admin_broadcast_toggle_pin') {
        const curState = await getBotState(env.DB, telegramId);
        if (!curState || curState.state_type !== 'admin_broadcast_preview') {
          await tgSendMessage(
            env,
            chatId,
            '⚠️ پیش‌نویس پیام همگانی منقضی شده است. لطفاً دوباره از «📢 پیام همگانی» شروع کنید.',
            buildAdminPanelHomeView().replyMarkup
          );
          return;
        }
        const draft = JSON.parse(curState.payload_json || '{}') as BroadcastDraftState;
        draft.pinMessage = !draft.pinMessage;
        await setBotState(env.DB, telegramId, 'admin_broadcast_preview', draft as unknown as Record<string, unknown>);
        const nextMarkup = buildBroadcastPreviewMarkup(draft);
        if (messageId) {
          await tgApi(env, 'editMessageReplyMarkup', {
            chat_id: chatId,
            message_id: messageId,
            reply_markup: nextMarkup,
          });
        } else {
          await tgSendMessage(env, chatId, buildBroadcastPreviewText(draft), nextMarkup);
        }
        return;
      }

      if (data === 'admin_broadcast_set_btn') {
        const curState = await getBotState(env.DB, telegramId);
        if (!curState || curState.state_type !== 'admin_broadcast_preview') {
          await tgSendMessage(
            env,
            chatId,
            '⚠️ پیش‌نویس پیام همگانی منقضی شده است. لطفاً دوباره از «📢 پیام همگانی» شروع کنید.',
            buildAdminPanelHomeView().replyMarkup
          );
          return;
        }
        const draft = JSON.parse(curState.payload_json || '{}') as BroadcastDraftState;
        await setBotState(
          env.DB,
          telegramId,
          'admin_awaiting_broadcast_button',
          draft as unknown as Record<string, unknown>
        );
        await tgSendMessage(
          env,
          chatId,
          `🔗 <b>تنظیم دکمه شیشه‌ای (URL Button)</b>\n\n` +
            `عنوان دکمه و لینک امن <code>https://</code> را با علامت <code>|</code> جدا کرده و ارسال کنید:\n` +
            `مثال: <code>ورود به پنل | https://sentra.pages.dev</code>\n\n` +
            `برای حذف دکمه فعلی، کلمه <code>حذف</code> را ارسال کنید:`,
          { inline_keyboard: [[{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }]] }
        );
        return;
      }

      if (data === 'admin_broadcast_confirm:all' || data === 'admin_broadcast_confirm:active') {
        const audience: 'all' | 'active' =
          data === 'admin_broadcast_confirm:active' ? 'active' : 'all';
        const curState = await getBotState(env.DB, telegramId);
        if (!curState || curState.state_type !== 'admin_broadcast_preview') {
          await tgSendMessage(
            env,
            chatId,
            '⚠️ پیش‌نویس پیام همگانی یافت نشد. لطفاً دوباره از «📢 پیام همگانی» شروع کنید.',
            buildAdminPanelHomeView().replyMarkup
          );
          return;
        }
        const draft = JSON.parse(curState.payload_json || '{}') as BroadcastDraftState;
        await clearBotState(env.DB, telegramId);
        await tgSendMessage(
          env,
          chatId,
          `🚀 <b>ارسال پیام همگانی در پس‌زمینه آغاز شد...</b>\n` +
            `پس از اتمام دسته‌بندی‌ها، گزارش کامل ارسال برایتان فرستاده خواهد شد.`
        );
        const deliveryTask = runAsyncBroadcastDelivery(env, chatId, draft, audience);
        if (ctx && typeof ctx.waitUntil === 'function') {
          ctx.waitUntil(deliveryTask);
        } else {
          await deliveryTask;
        }
        return;
      }

      if (data === 'admin_unpin_broadcasts') {
        await ensureSchemaColumns(env.DB);
        const countRow = await env.DB.prepare('SELECT COUNT(*) AS cnt FROM broadcast_pins').first<{
          cnt: number;
        }>();
        const totalPins = Number(countRow?.cnt || 0);
        if (totalPins === 0) {
          await sendOrEditView(env, chatId, editableMessageId, {
            text: '🧹 <b>برداشتن پین همگانی‌ها</b>\n\nدر حال حاضر هیچ پیام همگانی پین‌شده‌ای در دیتابیس ثبت نشده است.',
            replyMarkup: {
              inline_keyboard: [[{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]],
            },
          });
          return;
        }
        await sendOrEditView(env, chatId, editableMessageId, {
          text:
            `🧹 <b>تأیید برداشتن پین پیام‌های همگانی</b>\n\n` +
            `تعداد <b>${totalPins}</b> پیام همگانی پین‌شده در چت کاربران ثبت شده است.\n` +
            `آیا مطمئن هستید که پین همه این پیام‌ها برداشته شود؟`,
          replyMarkup: {
            inline_keyboard: [
              [
                {
                  text: '✅ بله، همه پین‌ها برداشته شوند',
                  callback_data: 'admin_unpin_broadcasts_confirm',
                },
              ],
              [{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }],
            ],
          },
        });
        return;
      }

      if (data === 'admin_unpin_broadcasts_confirm') {
        await tgSendMessage(
          env,
          chatId,
          '🧹 <b>عملیات برداشتن پین‌ها در پس‌زمینه آغاز شد...</b>\nپس از اتمام، گزارش نتیجه ارسال می‌شود.'
        );
        const unpinTask = runAsyncUnpinBroadcasts(env, chatId);
        if (ctx && typeof ctx.waitUntil === 'function') {
          ctx.waitUntil(unpinTask);
        } else {
          await unpinTask;
        }
        return;
      }

      if (data === 'adm_add_node') {
        await sendOrEditView(env, chatId, editableMessageId, buildAdminAddNodeView(false));
        return;
      }

      if (data === 'adm_add_node_bypass') {
        await sendOrEditView(env, chatId, editableMessageId, buildAdminAddNodeView(true));
        return;
      }

      if (data === 'adm_list_nodes' || data.startsWith('adm_list_nodes:')) {
        const requestedPage = data.startsWith('adm_list_nodes:')
          ? Math.max(0, Math.floor(Number(data.slice('adm_list_nodes:'.length)) || 0))
          : 0;
        const view = await buildAdminNodesView(env, requestedPage);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_mnode_view:')) {
        const parsed = parseManagedNodeCallbackPayload(data.slice('adm_mnode_view:'.length));
        if (!parsed) return;
        const node = await getManagedNodeById(env.DB, parsed.source, parsed.nodeId);
        if (!node) {
          const view = await buildAdminNodesView(
            env,
            parsed.page,
            '⚠️ نود مورد نظر یافت نشد یا قبلاً حذف شده است.'
          );
          await sendOrEditView(env, chatId, editableMessageId, view);
          return;
        }
        await sendOrEditView(env, chatId, editableMessageId, buildManagedNodeDetailView(node, parsed.page));
        return;
      }

      if (data.startsWith('adm_mnode_del:')) {
        const parsed = parseManagedNodeCallbackPayload(data.slice('adm_mnode_del:'.length));
        if (!parsed) return;
        const node = await getManagedNodeById(env.DB, parsed.source, parsed.nodeId);
        if (!node) {
          const view = await buildAdminNodesView(
            env,
            parsed.page,
            '⚠️ نود مورد نظر یافت نشد یا قبلاً حذف شده است.'
          );
          await sendOrEditView(env, chatId, editableMessageId, view);
          return;
        }
        await sendOrEditView(
          env,
          chatId,
          editableMessageId,
          buildManagedNodeDeleteConfirmView(node, parsed.page)
        );
        return;
      }

      if (data.startsWith('adm_mnode_del_ok:')) {
        const parsed = parseManagedNodeCallbackPayload(data.slice('adm_mnode_del_ok:'.length));
        if (!parsed) return;
        const result = await deleteManagedNodeAndInvalidateCache(
          env,
          parsed.source,
          parsed.nodeId
        );
        const noticeHtml = result.deleted
          ? `✅ نود <b>#${result.nodeId}</b> (<code>${escapeHtml(result.source)}</code>) با موفقیت حذف و کش‌های لبه پاک‌سازی شدند.`
          : `⚠️ نود <b>#${result.nodeId}</b> یافت نشد یا قبلاً حذف شده بود.`;
        const view = await buildAdminNodesView(env, parsed.page, noticeHtml);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_nodes_prune') {
        await sendOrEditView(env, chatId, editableMessageId, buildAdminPruneNodesConfirmView());
        return;
      }

      if (data === 'adm_nodes_prune_ok') {
        const pruned = await pruneOfflineAndDeadNodesAndInvalidateCache(env);
        const noticeHtml =
          pruned.totalDeleted > 0
            ? `🧹 پاک‌سازی کامل شد: <b>${pruned.totalDeleted}</b> نود آفلاین/خراب حذف شد ` +
              `(اوتباند: <b>${pruned.deletedDonated}</b> | وایرگارد: <b>${pruned.deletedWg}</b>) و کش‌های سیستم بروزرسانی شدند.`
            : `✅ هیچ نود آفلاین یا خرابی برای پاک‌سازی وجود نداشت (کش‌ها بروزرسانی شدند).`;
        const view = await buildAdminNodesView(env, 0, noticeHtml);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      // --- Subscription Sources Management (subscription_sources) ---
      if (data === 'adm_sub_sources') {
        await clearBotState(env.DB, telegramId);
        const view = await buildAdminSubSourcesView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_subsrc_add' || data === 'adm_subsrc_bypass_add') {
        const isBypass = data === 'adm_subsrc_bypass_add';
        await sendOrEditView(env, chatId, editableMessageId, buildAdminAddSubSourceCategoryView(isBypass));
        return;
      }

      if (data.startsWith('adm_subsrc_cat_') || data.startsWith('adm_subsrc_bypass_cat_')) {
        const isBypass = data.startsWith('adm_subsrc_bypass_cat_');
        const rawCat = data.slice(
          isBypass ? 'adm_subsrc_bypass_cat_'.length : 'adm_subsrc_cat_'.length
        );
        if (!VALID_SUB_SOURCE_CATEGORIES.includes(rawCat as SubSourceCategory)) {
          await tgSendMessage(env, chatId, '❌ دسته‌بندی انتخابی نامعتبر است.');
          return;
        }
        await setBotState(env.DB, telegramId, 'admin_awaiting_sub_source', {
          category: rawCat,
          bypassConditions: isBypass,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔗 <b>ارسال لینک سابسکریپشن برای دسته <code>${escapeHtml(rawCat)}</code>${
            isBypass ? ' (🔓 بدون شرایط)' : ''
          }</b>\n\n` +
            `لطفاً آدرس کامل سابسکریپشن (مثل لینک‌های پاسارگاد با پورت اختصاصی <code>https://panel.example:2096/sub/...</code>، مرزبان، هیدیفای یا کلش) را ارسال کنید:`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_subsrc_approve_') || data.startsWith('adm_subsrc_reject_')) {
        const isApprove = data.startsWith('adm_subsrc_approve_');
        const srcId = Number(
          data.slice(isApprove ? 'adm_subsrc_approve_'.length : 'adm_subsrc_reject_'.length)
        );
        if (!Number.isInteger(srcId) || srcId <= 0) return;

        const srcRow = await env.DB.prepare(
          `SELECT s.id, s.sub_url, s.status, u.telegram_id AS submitter_telegram_id
           FROM subscription_sources s
           LEFT JOIN users u ON u.id = s.submitted_by_user_id
           WHERE s.id = ?
           LIMIT 1`
        )
          .bind(srcId)
          .first<{
            id: number;
            sub_url: string;
            status: string | null;
            submitter_telegram_id: number | null;
          }>();

        if (!srcRow) {
          await tgSendMessage(env, chatId, '❌ منبع سابسکریپشن مورد نظر یافت نشد.');
          return;
        }

        const nextStatus = isApprove ? 'active' : 'rejected';
        await env.DB.prepare(
          'UPDATE subscription_sources SET status = ?, last_sync_at = CURRENT_TIMESTAMP WHERE id = ?'
        )
          .bind(nextStatus, srcId)
          .run();
        await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
        await flushNodeAndSubCachesUpstash(env);
        await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

        if (srcRow.submitter_telegram_id) {
          await tgSendMessage(
            env,
            srcRow.submitter_telegram_id,
            isApprove
              ? `✅ <b>سابلینک اهدایی شما (#${srcRow.id}) توسط مدیریت تأیید و فعال شد!</b>\n\n🤝 از حمایت ارزشمند شما از شبکه SentraVPN سپاسگزاریم.`
              : `❌ <b>سابلینک اهدایی شما (#${srcRow.id}) توسط مدیریت رد شد.</b>\n\nدر صورت تمایل می‌توانید سابلینک معتبر دیگری ارسال کنید.`
          );
        }

        const view = await buildAdminSubSourcesView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_subsrc_del_')) {
        const srcId = Number(data.slice('adm_subsrc_del_'.length));
        if (!Number.isInteger(srcId) || srcId <= 0) return;
        await env.DB.prepare('DELETE FROM subscription_sources WHERE id = ?').bind(srcId).run();
        await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
        await flushNodeAndSubCachesUpstash(env);
        await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);
        const view = await buildAdminSubSourcesView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      // --- Pending Donated Outbounds Review (donated_outbounds status='pending') ---
      if (data === 'adm_pending_nodes') {
        const view = await buildAdminPendingNodesView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_node_approve_') || data.startsWith('adm_node_reject_')) {
        const isApprove = data.startsWith('adm_node_approve_');
        const nodeId = Number(
          data.slice(isApprove ? 'adm_node_approve_'.length : 'adm_node_reject_'.length)
        );
        if (!Number.isInteger(nodeId) || nodeId <= 0) return;

        const nodeRow = await env.DB.prepare(
          `SELECT d.id, d.tag, d.status, u.telegram_id AS donor_telegram_id
           FROM donated_outbounds d
           LEFT JOIN users u ON u.id = d.donor_user_id
           WHERE d.id = ?
           LIMIT 1`
        )
          .bind(nodeId)
          .first<{ id: number; tag: string; status: string; donor_telegram_id: number | null }>();

        if (!nodeRow) {
          await tgSendMessage(env, chatId, '❌ نود مورد نظر یافت نشد.');
          return;
        }

        if (isApprove) {
          await env.DB.prepare(
            `UPDATE donated_outbounds
             SET status = 'active', rejection_reason = NULL,
                 last_online_at = CURRENT_TIMESTAMP, last_checked_at = CURRENT_TIMESTAMP,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(nodeId)
            .run();
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

          if (nodeRow.donor_telegram_id) {
            await tgSendMessage(
              env,
              nodeRow.donor_telegram_id,
              `✅ <b>اوتباند/سابلینک اهدایی شما تأیید و فعال شد!</b>\n\n` +
                `🏷 نام اوتباند: <b>${escapeHtml(nodeRow.tag)}</b> (#${nodeRow.id})\n` +
                `🤝 از حمایت ارزشمند شما از اکوسیستم Sentra سپاسگزاریم.`
            );
          }
        } else {
          await env.DB.prepare(
            `UPDATE donated_outbounds
             SET status = 'rejected', rejection_reason = ?, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind('رد شده توسط مدیریت', nodeId)
            .run();
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

          if (nodeRow.donor_telegram_id) {
            await tgSendMessage(
              env,
              nodeRow.donor_telegram_id,
              `❌ <b>اوتباند/سابلینک اهدایی شما (#${nodeRow.id}) توسط مدیریت رد شد.</b>\n\n` +
                `🏷 نام اوتباند: <b>${escapeHtml(nodeRow.tag)}</b>\n` +
                `در صورت تمایل می‌توانید اوتباند/سابلینک سالم دیگری ارسال کنید.`
            );
          }
        }

        const view = await buildAdminPendingNodesView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      // --- Pending Financial Receipts Review (donations status='pending') ---
      if (data === 'adm_pending_donations') {
        const view = await buildAdminPendingDonationsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_don_approve_') || data.startsWith('adm_don_reject_')) {
        const isApprove = data.startsWith('adm_don_approve_');
        const donId = Number(
          data.slice(isApprove ? 'adm_don_approve_'.length : 'adm_don_reject_'.length)
        );
        if (!Number.isInteger(donId) || donId <= 0) return;

        const donRow = await env.DB.prepare(
          `SELECT d.id, d.user_id, d.amount, d.status, u.telegram_id, u.first_name
           FROM donations d
           JOIN users u ON u.id = d.user_id
           WHERE d.id = ?
           LIMIT 1`
        )
          .bind(donId)
          .first<{
            id: number;
            user_id: number;
            amount: number;
            status: string;
            telegram_id: number | null;
            first_name: string;
          }>();

        if (!donRow) {
          await tgSendMessage(env, chatId, '❌ فیش مالی مورد نظر یافت نشد.');
          return;
        }

        if (isApprove) {
          const isFlow = donRow.amount >= 170000;
          const targetTier = isFlow ? 'Sentra Flow+' : 'Sentra Pro';
          const targetPlanTier = isFlow ? 'flow_plus' : 'pro';
          const targetSpecialQuota = isFlow
            ? FLOW_PLUS_SPECIAL_QUOTA_BYTES
            : PRO_SPECIAL_QUOTA_BYTES;
          const targetLimit = isFlow ? 500 * GIB_BYTES : 200 * GIB_BYTES;

          const userSub = await env.DB.prepare(
            'SELECT id, expires_at FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
          )
            .bind(donRow.user_id)
            .first<{ id: number; expires_at: string }>();

          const approveBatch: D1PreparedStatement[] = [
            env.DB.prepare(
              `UPDATE donations SET status = 'approved', subscription_granted = 1 WHERE id = ?`
            ).bind(donId),
          ];

          if (userSub) {
            const baseMs = Math.max(Date.now(), Date.parse(userSub.expires_at) || Date.now());
            const nextExpires = new Date(baseMs + 30 * 24 * 60 * 60 * 1000).toISOString();
            approveBatch.push(
              env.DB.prepare(
                `UPDATE subscriptions
                 SET tier = ?, plan_tier = ?, traffic_limit_bytes = ?, quota_bytes = 0,
                     special_quota_bytes = ?, special_used_bytes = 0,
                     quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
                     status = 'active', expires_at = ?,
                     account_rev = COALESCE(account_rev, 1) + 1,
                     updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?`
              ).bind(
                targetTier,
                targetPlanTier,
                targetLimit,
                targetSpecialQuota,
                nextExpires,
                userSub.id
              )
            );
          }
          await executeD1Batch(env.DB, approveBatch);

          if (donRow.telegram_id) {
            await tgSendMessage(
              env,
              donRow.telegram_id,
              `✅ <b>فیش واریزی شما (#DON-${donRow.id}) تأیید شد!</b>\n\n` +
                `💎 اشتراک شما به پلن <b>${escapeHtml(targetTier)}</b> ارتقا یافت و به‌مدت ۳۰ روز فعال شد.\n` +
                `از بخش «👤 حساب کاربری» می‌توانید وضعیت جدید خود را مشاهده کنید.`
            );
          }
        } else {
          await env.DB.prepare(`UPDATE donations SET status = 'rejected' WHERE id = ?`)
            .bind(donId)
            .run();

          if (donRow.telegram_id) {
            await tgSendMessage(
              env,
              donRow.telegram_id,
              `❌ <b>فیش واریزی شما (#DON-${donRow.id}) توسط مدیریت رد شد.</b>\n\n` +
                `در صورت نیاز به پیگیری، از بخش «🎫 پشتیبانی» تیکت ثبت کنید.`
            );
          }
        }

        const view = await buildAdminPendingDonationsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_manage_subs') {
        await clearBotState(env.DB, telegramId);
        const view = await buildAdminSubscriptionsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_sub_search') {
        await setBotState(env.DB, telegramId, 'admin_awaiting_sub_lookup');
        await tgSendMessage(
          env,
          chatId,
          '🔎 <b>جستجوی کاربر و اشتراک</b>\n\nلطفاً یکی از موارد زیر را ارسال کنید:\n• شناسه عددی تلگرام کاربر (Telegram ID)\n• نام کاربری تلگرام (مثلاً <code>@username</code>)\n• کد اتصال ۸ رقمی (<code>connect_code</code>)\n• شماره اشتراک یا توکن اشتراک',
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_sub_view_')) {
        const subId = Number(data.slice('adm_sub_view_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (!view) {
          await tgSendMessage(env, chatId, '❌ اشتراک مورد نظر یافت نشد.');
          return;
        }
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data.startsWith('adm_sub_grant_pro_') || data.startsWith('adm_sub_grant_flow_')) {
        const isFlow = data.startsWith('adm_sub_grant_flow_');
        const subId = Number(
          data.slice(isFlow ? 'adm_sub_grant_flow_'.length : 'adm_sub_grant_pro_'.length)
        );
        if (!Number.isInteger(subId) || subId <= 0) return;
        const cfg = isFlow ? ADMIN_TIER_CONFIG.flow : ADMIN_TIER_CONFIG.pro;
        const current = await env.DB.prepare('SELECT expires_at FROM subscriptions WHERE id = ? LIMIT 1')
          .bind(subId)
          .first<{ expires_at: string }>();
        if (current) {
          const baseMs = Math.max(Date.now(), Date.parse(current.expires_at) || Date.now());
          const nextExpires = new Date(baseMs + 30 * 24 * 60 * 60 * 1000).toISOString();
          await env.DB.prepare(
            `UPDATE subscriptions
             SET tier = ?, plan_tier = ?, traffic_limit_bytes = ?, quota_bytes = 0,
                 special_quota_bytes = ?, special_used_bytes = 0,
                 quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
                 status = 'active', expires_at = ?,
                 account_rev = COALESCE(account_rev, 1) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(cfg.tier, cfg.planTier, cfg.limitBytes, cfg.specialQuotaBytes, nextExpires, subId)
            .run();

          const ownerRow = await env.DB
            .prepare('SELECT user_id, connect_code FROM subscriptions WHERE id = ? LIMIT 1')
            .bind(subId)
            .first<{ user_id: number; connect_code: string | null }>();
          if (ownerRow) {
            await tryProvisionCoreAccount(env, {
              userId: ownerRow.user_id,
              subscriptionId: subId,
              connectCode: ownerRow.connect_code,
              dataLimitBytes: cfg.limitBytes,
              expiresAtIso: nextExpires,
            });
          }

          await notifyUserAboutSubChange(
            env,
            subId,
            `🎉 <b>اشتراک شما توسط مدیریت ارتقا یافت!</b>\n\n` +
              `💎 پلن جدید: <b>${isFlow ? 'Sentra Flow+' : 'Sentra Pro'}</b>\n` +
              `📅 تاریخ انقضا: <code>${escapeHtml(nextExpires.slice(0, 10))}</code> (۳۰ روز اضافه شد)\n` +
              `از بخش «👤 حساب کاربری» یا اپلیکیشن SentraVPN می‌توانید وضعیت جدید خود را مشاهده کنید.`
          );
        }
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_custom_')) {
        const subId = Number(data.slice('adm_sub_custom_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        await setBotState(env.DB, telegramId, 'admin_awaiting_sub_custom', { subId });
        await tgSendMessage(
          env,
          chatId,
          `⏳ <b>افزودن زمان / حجم دلخواه برای اشتراک #${subId}</b>\n\n` +
            `تعداد <b>روز</b> و <b>حجم اضافه (گیگابایت)</b> را با فاصله ارسال کنید:\n` +
            `مثال: <code>15 50</code> (افزودن ۱۵ روز و ۵۰ گیگابایت)\n` +
            `یا فقط زمان: <code>30 0</code>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_sub_downgrade_')) {
        const subId = Number(data.slice('adm_sub_downgrade_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        const cfg = ADMIN_TIER_CONFIG.lite;
        await env.DB.prepare(
          `UPDATE subscriptions
           SET tier = ?, plan_tier = ?, traffic_limit_bytes = ?, quota_bytes = 0,
               special_quota_bytes = 0, special_used_bytes = 0,
               quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
               status = 'active',
               account_rev = COALESCE(account_rev, 1) + 1,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(cfg.tier, cfg.planTier, cfg.limitBytes, subId)
          .run();
        await notifyUserAboutSubChange(
          env,
          subId,
          `ℹ️ <b>تغییر پلن اشتراک</b>\n\n` +
            `اشتراک شما توسط مدیریت به پلن <b>رایگان (Lite / Free)</b> تغییر یافت.`
        );
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_reset_devices_')) {
        const subId = Number(data.slice('adm_sub_reset_devices_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        const resetRes = await resetSubscriptionDevices(
          env.DB,
          { id: subId, last_devices_reset_at: null },
          { isAdmin: true }
        );
        await notifyUserAboutSubChange(
          env,
          subId,
          `🔄 <b>بازنشانی دستگاه‌های متصل</b>\n\n` +
            `لیست دستگاه‌های ثبت‌شده روی اشتراک شما (${resetRes.removedCount} دستگاه) توسط مدیریت پاک‌سازی شد. اکنون می‌توانید مجدداً متصل شوید.`
        );
        await tgSendMessage(
          env,
          chatId,
          `✅ <b>${resetRes.removedCount} دستگاه</b> از اشتراک <code>#${subId}</code> با موفقیت پاک‌سازی شد (بدون محدودیت زمانی ادمین).`
        );
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_revoke_')) {
        const subId = Number(data.slice('adm_sub_revoke_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        await env.DB.prepare(
          `UPDATE subscriptions
           SET status = 'disabled',
               account_rev = COALESCE(account_rev, 1) + 1,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(subId)
          .run();
        await notifyUserAboutSubChange(
          env,
          subId,
          `🚫 <b>لغو و غیرفعال‌سازی اشتراک</b>\n\n` +
            `اشتراک شما توسط مدیریت غیرفعال (لغو) شد. در صورت نیاز از بخش «🎫 پشتیبانی» پیگیری کنید.`
        );
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_tier_')) {
        const match = /^adm_sub_tier_(\d+)_(lite|gaming|static|pro|flow)$/.exec(data);
        if (!match) return;
        const subId = Number(match[1]);
        const cfg = ADMIN_TIER_CONFIG[match[2]];
        await env.DB.prepare(
          `UPDATE subscriptions
           SET tier = ?, plan_tier = ?, traffic_limit_bytes = ?, quota_bytes = 0,
               special_quota_bytes = ?, special_used_bytes = 0,
               quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
               status = 'active',
               account_rev = COALESCE(account_rev, 1) + 1,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(cfg.tier, cfg.planTier, cfg.limitBytes, cfg.specialQuotaBytes, subId)
          .run();
        const ownerRow = await env.DB
          .prepare('SELECT user_id, connect_code, expires_at FROM subscriptions WHERE id = ? LIMIT 1')
          .bind(subId)
          .first<{ user_id: number; connect_code: string | null; expires_at: string }>();
        if (ownerRow) {
          await tryProvisionCoreAccount(env, {
            userId: ownerRow.user_id,
            subscriptionId: subId,
            connectCode: ownerRow.connect_code,
            dataLimitBytes: cfg.limitBytes,
            expiresAtIso: ownerRow.expires_at,
          });
        }
        await notifyUserAboutSubChange(
          env,
          subId,
          `💎 <b>بروزرسانی پلن اشتراک</b>\n\nپلن اشتراک شما توسط مدیریت به <b>${escapeHtml(cfg.tier)}</b> تغییر یافت.`
        );
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_ext_')) {
        const subId = Number(data.slice('adm_sub_ext_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        const current = await env.DB.prepare('SELECT expires_at FROM subscriptions WHERE id = ? LIMIT 1')
          .bind(subId)
          .first<{ expires_at: string }>();
        if (current) {
          const baseMs = Math.max(Date.now(), Date.parse(current.expires_at) || Date.now());
          const nextExpires = new Date(baseMs + 30 * 24 * 60 * 60 * 1000).toISOString();
          await env.DB.prepare(
            `UPDATE subscriptions
             SET expires_at = ?, status = 'active',
                 account_rev = COALESCE(account_rev, 1) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(nextExpires, subId)
            .run();
          const ownerRow = await env.DB
            .prepare('SELECT user_id, connect_code, traffic_limit_bytes FROM subscriptions WHERE id = ? LIMIT 1')
            .bind(subId)
            .first<{ user_id: number; connect_code: string | null; traffic_limit_bytes: number }>();
          if (ownerRow) {
            await tryProvisionCoreAccount(env, {
              userId: ownerRow.user_id,
              subscriptionId: subId,
              connectCode: ownerRow.connect_code,
              dataLimitBytes: Number(ownerRow.traffic_limit_bytes || 200 * GIB_BYTES),
              expiresAtIso: nextExpires,
            });
          }
          await notifyUserAboutSubChange(
            env,
            subId,
            `📅 <b>تمدید اشتراک</b>\n\n۳۰ روز به اعتبار اشتراک شما اضافه شد. تاریخ انقضای جدید: <code>${escapeHtml(nextExpires.slice(0, 10))}</code>`
          );
        }
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_rst_')) {
        const subId = Number(data.slice('adm_sub_rst_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        await env.DB.prepare(
          `UPDATE subscriptions
           SET upload_bytes = 0, download_bytes = 0, used_bytes = 0,
               web_used_bytes = 0, download_used_bytes = 0, special_used_bytes = 0,
               web_browsing_used_mb = 0, download_used_mb = 0, static_ip_used_mb = 0,
               quota_warned_at = NULL, quota_exceeded_warned_at = NULL,
               status = 'active', last_quota_reset = CURRENT_TIMESTAMP,
               account_rev = COALESCE(account_rev, 1) + 1,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(subId)
          .run();
        await notifyUserAboutSubChange(
          env,
          subId,
          `♻️ <b>ریست حجم اشتراک</b>\n\nحجم مصرفی اشتراک شما توسط مدیریت صفر (ریست) شد.`
        );
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data.startsWith('adm_sub_tgl_')) {
        const subId = Number(data.slice('adm_sub_tgl_'.length));
        if (!Number.isInteger(subId) || subId <= 0) return;
        const current = await env.DB.prepare('SELECT status FROM subscriptions WHERE id = ? LIMIT 1')
          .bind(subId)
          .first<{ status: string }>();
        if (current) {
          const nextStatus = current.status === 'active' ? 'disabled' : 'active';
          await env.DB.prepare(
            'UPDATE subscriptions SET status = ?, account_rev = COALESCE(account_rev, 1) + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
          )
            .bind(nextStatus, subId)
            .run();
          await notifyUserAboutSubChange(
            env,
            subId,
            nextStatus === 'active'
              ? '✅ اشتراک شما توسط مدیریت دوباره <b>فعال</b> شد.'
              : '🚫 اشتراک شما توسط مدیریت <b>غیرفعال</b> شد.'
          );
        }
        const view = await buildAdminSubscriptionDetailView(env, subId);
        if (view) {
          await sendOrEditView(env, chatId, editableMessageId, view);
        }
        return;
      }

      if (data === 'adm_stats') {
        const view = await buildAdminStatsView(env);
        await sendOrEditView(env, chatId, editableMessageId, view);
        return;
      }

      if (data === 'adm_backup_now') {
        const backupRes = await sendDatabaseBackup(env);
        if (backupRes.ok) {
          await tgSendMessage(
            env,
            chatId,
            `✅ <b>بکاپ فوری دیتابیس D1 با موفقیت در تاپیک بکاپ منتشر شد!</b>\n\n` +
              `📄 فایل: <code>${escapeHtml(backupRes.filename || '')}</code>\n` +
              `🗂 تعداد جداول: <b>${backupRes.tablesCount ?? 0}</b>\n` +
              `📊 مجموع رکوردها: <b>${backupRes.totalRows ?? 0}</b>`,
            { inline_keyboard: [[{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]] }
          );
        } else {
          await tgSendMessage(
            env,
            chatId,
            `⚠️ <b>ارسال بکاپ انجام نشد:</b>\n${escapeHtml(backupRes.error || 'خطای نامشخص')}`,
            { inline_keyboard: [[{ text: '🔙 بازگشت به پنل مدیریت', callback_data: 'adm_panel_home' }]] }
          );
        }
        return;
      }

      if (data === 'adm_update_release_file') {
        await clearBotState(env.DB, telegramId);
        await sendOrEditView(env, chatId, editableMessageId, buildAdminUpdateReleaseFileView());
        return;
      }

      if (data === 'adm_rel_pick_android' || data === 'adm_rel_pick_windows') {
        const platform = data === 'adm_rel_pick_android' ? 'android' : 'windows';
        await setBotState(env.DB, telegramId, 'admin_awaiting_release_file', { platform });
        await tgSendMessage(
          env,
          chatId,
          `📦 <b>بروزرسانی فایل نصبی ${platform === 'android' ? 'اندروید (APK)' : 'ویندوز (EXE / ZIP)'}</b>\n\n` +
            `فایل نصبی جدید را همینجا ارسال یا فوروارد کنید (می‌توانید شماره نسخه مثل <code>v1.0.5</code> را در کپشن فایل بنویسید):`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (data.startsWith('adm_ob_alloc_') || data.startsWith('adm_ob_bypass_alloc_')) {
        const isBypass = data.startsWith('adm_ob_bypass_alloc_');
        const alloc = data.slice(
          isBypass ? 'adm_ob_bypass_alloc_'.length : 'adm_ob_alloc_'.length
        );
        if (!['free_only', 'gaming_only', 'static_only', 'all', 'auto', 'both'].includes(alloc)) {
          return;
        }
        await setBotState(env.DB, telegramId, 'admin_awaiting_outbound', {
          allocation: alloc,
          bypassConditions: isBypass,
        });
        await tgSendMessage(
          env,
          chatId,
          isBypass
            ? `🔓 <b>افزودن نود بدون شرایط (${escapeHtml(alloc)})</b>\n\n` +
                `لینک پروکسی (<code>vless://</code>, <code>vmess://</code>, <code>trojan://</code>, <code>ss://</code>, <code>hy2://</code>, <code>hysteria2://</code>, <code>tuic://</code>, <code>wg://</code>)، کانفیگ خام JSON سینگ‌باکس (حتی با ترنسپورت‌های سفارشی مثل xhttp یا بدون TLS) یا لینک سابسکریپشن (پاسارگاد، مرزبان، کلش، Xray و...) را ارسال کنید:`
            : `📥 <b>ارسال اوتباند رسمی یا ساب‌لینک (${escapeHtml(alloc)})</b>\n\n` +
                `لینک پروکسی (<code>vless://</code>, <code>vmess://</code>, <code>trojan://</code>, <code>hysteria2://</code>, <code>ss://</code>, <code>wg://</code>)، کانفیگ JSON سینگ‌باکس یا لینک سابسکریپشن (<code>https://...</code>) را ارسال کنید:`,
          buildCancelStateInlineMarkup()
        );
        return;
      }
    }

    // Fallback for any unrecognized or outdated callback_data so no click goes unanswered
    console.warn('[Sentra Unhandled Callback Data]', { data, telegramId });
    const record = await getUserAndSubByTelegramId(env.DB, telegramId);
    await tgSendMessage(
      env,
      chatId,
      'ℹ️ این دکمه منقضی شده است. لطفاً از منوی زیر گزینه مورد نظر را انتخاب کنید:',
      buildUserMenuHomeView(record?.user || null, record?.sub || null, isAdmin, env).replyMarkup
    );
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    console.error('[Sentra Callback Query Error]', {
      callback_data: data,
      telegram_id: telegramId,
      error: errMsg,
      err,
    });
    await dispatchErrorAlert(
      env,
      ctx,
      `telegramWebhook.ts (callback_query: ${data}, uid=${telegramId})`,
      err
    );
    const showDetail = isEnvAdmin(env, telegramId) || (await resolveIsAdmin(env, telegramId));
    await tgSendMessage(
      env,
      chatId,
      showDetail
        ? `⚠️ <b>خطای پنل مدیریت:</b>\n<code>${escapeHtml(safeTruncate(errMsg, 350))}</code>`
        : '⚠️ خطایی در پردازش درخواست شما رخ داد. لطفاً لحظاتی دیگر دوباره تلاش کنید یا /start را ارسال نمایید.'
    );
  }
}

// ==============================================================================
// Support Reply & Dedicated Forum Topic Helpers
// ==============================================================================

function buildSupportReplyInlineMarkup(
  userTelegramId: number,
  userMessageId: number
): Record<string, unknown> {
  return {
    inline_keyboard: [
      [
        {
          text: '💬 پاسخ به کاربر',
          callback_data: `support_reply:${userTelegramId}:${userMessageId}`,
        },
      ],
    ],
  };
}

function buildCloseSupportTopicInlineMarkup(
  userTelegramId: number,
  topicThreadId: number
): Record<string, unknown> {
  return {
    inline_keyboard: [
      [
        {
          text: '🗑 پایان گفتگو و حذف تاپیک',
          callback_data: `close_support_topic:${userTelegramId}:${topicThreadId}`,
        },
      ],
    ],
  };
}

/**
 * Escalates an ongoing support conversation (`message_count >= 3`) to a dedicated
 * Telegram Forum Topic (`🎫 پشتیبانی: <name> (<uid>)`), saves `topic_thread_id`
 * in D1 `support_sessions`, pins the control panel with the close/delete button,
 * and returns the dedicated `topic_thread_id` (or `null` on graceful fallback).
 */
async function ensureEscalatedSupportTopicIfNeeded(
  env: Env,
  session: SupportSessionRow,
  userMeta: {
    userId: number;
    fullName?: string | null;
    username?: string | null;
  }
): Promise<number | null> {
  if (session.topic_thread_id && session.topic_thread_id > 0) {
    return session.topic_thread_id;
  }
  if (session.message_count < SUPPORT_TOPIC_ESCALATION_THRESHOLD) {
    return null;
  }

  let fullName = (userMeta.fullName || '').trim();
  let username = (userMeta.username || '').trim();
  if (!fullName && !username) {
    try {
      const userRow = await env.DB.prepare(
        `SELECT first_name, last_name, username FROM users WHERE telegram_id = ? LIMIT 1`
      )
        .bind(userMeta.userId)
        .first<{ first_name?: string | null; last_name?: string | null; username?: string | null }>();
      if (userRow) {
        fullName = [userRow.first_name, userRow.last_name].filter(Boolean).join(' ').trim();
        username = (userRow.username || '').trim();
      }
    } catch {
      // Fallback to numeric ID in title
    }
  }

  const topicTitle = buildSupportTopicTitle({
    fullName,
    username,
    userId: userMeta.userId,
  });

  const created = await createSupportForumTopic(env, topicTitle);
  if (!created.ok) {
    return null;
  }

  await attachTopicToSupportSession(env.DB, session.id, created.threadId);

  const usernameDisplay = username
    ? `@${escapeHtml(username.replace(/^@+/, ''))}`
    : 'ندارد';
  const controlText =
    `🎫 <b>تاپیک اختصاصی پشتیبانی فعال شد</b>\n\n` +
    `👤 نام: <b>${escapeHtml(fullName || 'کاربر')}</b>\n` +
    `🔗 یوزرنیم: ${usernameDisplay}\n` +
    `🆔 شناسه کاربر: #UID_${userMeta.userId}\n\n` +
    `💬 <i>هر پیامی (متن، عکس یا فایل) که ادمین در این تاپیک ارسال کند، بدون نیاز به دکمه یا Reply به‌صورت خودکار برای کاربر ارسال می‌شود.</i>`;

  const ctrlRes = await sendToTopicWithResult(env, 'support', controlText, {
    threadIdOverride: created.threadId,
    replyMarkup: buildCloseSupportTopicInlineMarkup(userMeta.userId, created.threadId),
  });
  if (ctrlRes.ok && ctrlRes.messageId) {
    await pinGroupMessage(env, ctrlRes.messageId);
  }

  await sendToTopic(
    env,
    'support',
    `📌 گفتگوی ادامه‌دار با <b>${escapeHtml(fullName || 'کاربر')}</b> (#UID_${userMeta.userId}) به تاپیک اختصاصی <b>${escapeHtml(topicTitle)}</b> منتقل شد.`
  );

  return created.threadId;
}

/**
 * Forwards an incoming user support message (ticket or follow-up) to either the
 * user's dedicated Forum Topic (auto-created once `message_count >= 3`) or the
 * general Support Topic with a one-click `💬 پاسخ به کاربر` inline button.
 */
async function forwardUserSupportMessageToGroup(
  env: Env,
  params: {
    telegramId: number;
    userMessageId: number;
    fullName: string;
    username?: string | null;
    ticketNumber?: string | null;
    category?: string | null;
    effectiveBody: string;
    largestPhoto: TelegramPhotoSize | null;
    attachedDoc: TelegramDocument | null;
  }
): Promise<SupportSessionRow> {
  const session = await recordSupportSessionActivity(env.DB, {
    userId: params.telegramId,
    lastUserMessageId: params.userMessageId,
  });

  const dedicatedThreadId = await ensureEscalatedSupportTopicIfNeeded(env, session, {
    userId: params.telegramId,
    fullName: params.fullName,
    username: params.username,
  });
  const effectiveSession: SupportSessionRow = dedicatedThreadId
    ? { ...session, topic_thread_id: dedicatedThreadId }
    : session;

  const usernameLine = params.username
    ? `@${escapeHtml(params.username.replace(/^@+/, ''))}`
    : 'ندارد';
  const titleLine = params.ticketNumber
    ? `🎫 <b>پیام پشتیبانی جدید (${escapeHtml(params.ticketNumber)})</b>\n\n`
    : `🎫 <b>پیام جدید کاربر در پشتیبانی</b>\n\n`;
  const categoryLine = params.category
    ? `📂 دسته‌بندی: <code>${escapeHtml(params.category)}</code>\n`
    : '';
  const supportHeader =
    titleLine +
    `🕒 زمان: <code>${escapeHtml(formatLogTimestamp())}</code>\n` +
    `👤 نام: <b>${escapeHtml(params.fullName)}</b>\n` +
    `🔗 یوزرنیم: ${usernameLine}\n` +
    `🆔 شناسه کاربر: #UID_${params.telegramId}\n` +
    categoryLine +
    `\n`;

  const footerHint = dedicatedThreadId
    ? `💬 <i>برای پاسخ به کاربر، پیام خود را مستقیماً در همین تاپیک ارسال کنید.</i>`
    : `↩️ <i>برای پاسخ مستقیم روی دکمه «💬 پاسخ به کاربر» بزنید یا روی همین پیام Reply کنید.</i>`;

  const sendOptions = dedicatedThreadId
    ? { threadIdOverride: dedicatedThreadId }
    : { replyMarkup: buildSupportReplyInlineMarkup(params.telegramId, params.userMessageId) };

  if (params.largestPhoto) {
    const mediaCaption =
      supportHeader +
      `📝 <b>توضیحات:</b> ${escapeHtml(sanitizeTelegramText(params.effectiveBody, 500))}\n\n` +
      footerHint;
    await sendMediaToTopic(
      env,
      'support',
      {
        kind: 'photo',
        fileId: params.largestPhoto.file_id,
        caption: mediaCaption,
      },
      sendOptions
    );
  } else if (params.attachedDoc) {
    const mediaCaption =
      supportHeader +
      `📎 <b>فایل:</b> <code>${escapeHtml(params.attachedDoc.file_name || 'document')}</code>\n` +
      `📝 <b>توضیحات:</b> ${escapeHtml(sanitizeTelegramText(params.effectiveBody, 450))}\n\n` +
      footerHint;
    await sendMediaToTopic(
      env,
      'support',
      {
        kind: 'document',
        fileId: params.attachedDoc.file_id,
        caption: mediaCaption,
      },
      sendOptions
    );
  } else {
    await sendToTopic(
      env,
      'support',
      supportHeader +
        `📝 <b>متن پیام:</b>\n${escapeHtml(sanitizeTelegramText(params.effectiveBody, 2000))}\n\n` +
        footerHint,
      sendOptions
    );
  }

  return effectiveSession;
}

/**
 * Delivers an admin's support reply (text, photo, or document) directly to the
 * target user's private chat (optionally replying to `replyToUserMessageId`),
 * syncs ticket & session counters, and auto-escalates to a dedicated topic when
 * the conversation becomes ongoing (`message_count >= 3`).
 */
async function deliverAdminSupportReply(
  env: Env,
  params: {
    targetUserId: number;
    replyToUserMessageId?: number | null;
    text: string;
    largestPhoto: TelegramPhotoSize | null;
    attachedDoc: TelegramDocument | null;
    skipAutoEscalate?: boolean;
  }
): Promise<boolean> {
  const replyCaption = params.text
    ? `💬 <b>پاسخ تیم پشتیبانی SentraVPN:</b>\n\n${escapeHtml(params.text)}`
    : '💬 <b>پاسخ تیم پشتیبانی SentraVPN:</b>';

  const replyExtra: Record<string, unknown> =
    params.replyToUserMessageId && params.replyToUserMessageId > 0
      ? {
          reply_to_message_id: params.replyToUserMessageId,
          allow_sending_without_reply: true,
        }
      : {};

  let delivered = false;
  if (params.largestPhoto) {
    delivered = await tgApi(env, 'sendPhoto', {
      chat_id: params.targetUserId,
      photo: params.largestPhoto.file_id,
      caption: sanitizeTelegramText(replyCaption, 1020),
      parse_mode: 'HTML',
      ...replyExtra,
    });
  } else if (params.attachedDoc) {
    delivered = await tgApi(env, 'sendDocument', {
      chat_id: params.targetUserId,
      document: params.attachedDoc.file_id,
      caption: sanitizeTelegramText(replyCaption, 1020),
      parse_mode: 'HTML',
      ...replyExtra,
    });
  } else {
    delivered = await tgSendMessage(env, params.targetUserId, replyCaption, undefined, replyExtra);
  }

  if (delivered) {
    try {
      await env.DB.prepare(
        `UPDATE support_tickets
         SET status = 'awaiting_user', updated_at = CURRENT_TIMESTAMP
         WHERE id = (
           SELECT st.id FROM support_tickets st
           JOIN users u ON u.id = st.user_id
           WHERE u.telegram_id = ? AND st.status IN ('open', 'investigating')
           ORDER BY st.id DESC LIMIT 1
         )`
      )
        .bind(params.targetUserId)
        .run();
    } catch {
      // Non-critical status sync failure should never block support reply confirmation
    }

    try {
      const updatedSession = await recordSupportSessionActivity(env.DB, {
        userId: params.targetUserId,
      });
      if (!params.skipAutoEscalate) {
        await ensureEscalatedSupportTopicIfNeeded(env, updatedSession, {
          userId: params.targetUserId,
        });
      }
    } catch {
      // Non-critical session tracking error should never block reply confirmation
    }
  }

  return delivered;
}

// ==============================================================================
// Incoming Message Handler (Commands, Reply Keyboard Buttons & FSM States)
// ==============================================================================

async function handleGroupMessage(env: Env, msg: TelegramMessage): Promise<void> {
  const from = msg.from;
  if (!from || from.is_bot) return;

  const chatId = msg.chat.id;
  const telegramId = from.id;
  const threadId =
    typeof msg.message_thread_id === 'number'
      ? msg.message_thread_id
      : typeof msg.reply_to_message?.message_thread_id === 'number'
      ? msg.reply_to_message.message_thread_id
      : undefined;
  const text = (msg.text || msg.caption || '').trim();
  const largestPhoto =
    Array.isArray(msg.photo) && msg.photo.length > 0
      ? msg.photo[msg.photo.length - 1]
      : null;
  const attachedDoc = msg.document || null;
  const hasPayload = Boolean(text || largestPhoto || attachedDoc);
  const threadExtra: Record<string, unknown> = {
    ...(threadId ? { message_thread_id: threadId } : {}),
    reply_to_message_id: msg.message_id,
  };

  // 0. Super-admin command: /set_donated_topic -> binds «اوتباندهای اهدایی» group/topic
  if (/^\/set_donated_topic(?:@[A-Za-z0-9_]+)?(?:\s|$)/i.test(text)) {
    if (!isEnvSuperAdmin(env, telegramId)) {
      await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز (این دستور فقط مخصوص مدیر کل است)', undefined, threadExtra);
      return;
    }
    await saveDonatedTopicRoute(env.DB, chatId, threadId, env.SENTRA_KV);
    const threadLabel = threadId ? String(threadId) : 'عمومی (General / 0)';
    await tgSendMessage(
      env,
      chatId,
      `✅ <b>این گروه/تاپیک با موفقیت به عنوان مقصد «اوتباندهای اهدایی» ثبت شد.</b>\n\n` +
        `👥 آیدی گروه: <code>${chatId}</code>\n` +
        `🧵 آیدی تاپیک: <code>${escapeHtml(threadLabel)}</code>\n\n` +
        `از این پس تمامی اوتباندها و سابلینک‌های اهدایی کاربران به همراه مشخصات کامل و دکمه‌های دسته‌بندی به اینجا ارسال می‌شوند.`,
      undefined,
      threadExtra
    );
    return;
  }

  // 1. Admin topic-binding commands: /set_logs, /set_backups, /set_support (with or without @BotUsername)
  const cmdMatch = /^\/(set_logs|set_backups|set_support)(?:@[A-Za-z0-9_]+)?(?:\s|$)/i.exec(text);
  if (cmdMatch) {
    const isAdmin = await resolveIsAdmin(env, telegramId);
    if (!isAdmin) {
      await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز', undefined, threadExtra);
      return;
    }

    const cmd = cmdMatch[1].toLowerCase();
    const mapping: Record<string, { type: TopicType; label: string }> = {
      set_logs: { type: 'logs', label: 'لاگ خطاهای سیستم' },
      set_backups: { type: 'backups', label: 'بکاپ‌های دیتابیس D1' },
      set_support: { type: 'support', label: 'پشتیبانی کاربران' },
    };
    const target = mapping[cmd];
    await saveTopicRoute(env.DB, target.type, chatId, threadId, env.SENTRA_KV);

    const threadLabel = threadId ? String(threadId) : 'عمومی (General / 0)';
    await tgSendMessage(
      env,
      chatId,
      `✅ <b>این تاپیک با موفقیت به عنوان تاپیک ${target.label} ثبت شد.</b>\n\n` +
        `👥 آیدی گروه: <code>${chatId}</code>\n` +
        `🧵 آیدی تاپیک: <code>${escapeHtml(threadLabel)}</code>`,
      undefined,
      threadExtra
    );
    return;
  }

  if (!hasPayload) return;

  // Only inspect support routing inside the configured management group (RAM/KV cached)
  const topicConfig = await getTopicRoutingConfig(env.DB, env.SENTRA_KV);
  if (topicConfig.logGroupId !== String(chatId)) {
    return;
  }

  const isAdmin = await resolveIsAdmin(env, telegramId);
  if (!isAdmin) return;

  const currentThreadKey = String(threadId ?? 0);

  // 2A. Admin message inside a Dedicated User Support Topic -> auto-forward directly to user
  if (
    threadId &&
    threadId > 0 &&
    String(topicConfig.topicSupportId ?? '') !== currentThreadKey &&
    String(topicConfig.topicLogsId ?? '') !== currentThreadKey &&
    String(topicConfig.topicBackupsId ?? '') !== currentThreadKey
  ) {
    const dedicatedSession = await getOpenSupportSessionByTopic(env.DB, threadId);
    if (dedicatedSession) {
      const delivered = await deliverAdminSupportReply(env, {
        targetUserId: dedicatedSession.user_id,
        replyToUserMessageId: dedicatedSession.last_user_message_id,
        text,
        largestPhoto,
        attachedDoc,
        skipAutoEscalate: true,
      });
      await tgSendMessage(
        env,
        chatId,
        delivered
          ? '✅ پاسخ برای کاربر ارسال شد'
          : '⚠️ ارسال پاسخ به کاربر ناموفق بود (ممکن است کاربر ربات را مسدود کرده باشد).',
        undefined,
        threadExtra
      );
      return;
    }
  }

  // 2B. Admin in one-click `admin_awaiting_support_reply` state (clicked `💬 پاسخ به کاربر`)
  const adminState = await getBotState(env.DB, telegramId);
  if (adminState?.state_type === 'admin_awaiting_support_reply') {
    const statePayload = JSON.parse(adminState.payload_json || '{}') as {
      targetUserId?: number;
      userMessageId?: number | null;
      groupChatId?: number;
      groupThreadId?: number | null;
    };
    const matchesGroup =
      !statePayload.groupChatId || Number(statePayload.groupChatId) === chatId;
    const matchesThread =
      statePayload.groupThreadId === undefined ||
      statePayload.groupThreadId === null ||
      Number(statePayload.groupThreadId) === Number(threadId ?? 0);

    if (matchesGroup && matchesThread && statePayload.targetUserId) {
      await clearBotState(env.DB, telegramId);
      const delivered = await deliverAdminSupportReply(env, {
        targetUserId: Number(statePayload.targetUserId),
        replyToUserMessageId: statePayload.userMessageId ?? null,
        text,
        largestPhoto,
        attachedDoc,
      });
      await tgSendMessage(
        env,
        chatId,
        delivered
          ? '✅ پاسخ برای کاربر ارسال شد'
          : '⚠️ ارسال پاسخ به کاربر ناموفق بود (ممکن است کاربر ربات را مسدود کرده باشد).',
        undefined,
        threadExtra
      );
      return;
    }
  }

  // 2C. Classic Admin Reply to `#UID_<id>` inside configured Support Topic
  if (
    msg.reply_to_message &&
    topicConfig.topicSupportId !== null &&
    String(topicConfig.topicSupportId) === currentThreadKey
  ) {
    const repliedText = msg.reply_to_message.text || msg.reply_to_message.caption || '';
    const targetUserId = extractSupportUid(repliedText);
    if (!targetUserId) return;

    const existingSession = await getOpenSupportSessionByUser(env.DB, targetUserId);
    const delivered = await deliverAdminSupportReply(env, {
      targetUserId,
      replyToUserMessageId: existingSession?.last_user_message_id ?? null,
      text,
      largestPhoto,
      attachedDoc,
    });

    await tgSendMessage(
      env,
      chatId,
      delivered
        ? '✅ پاسخ به کاربر ارسال شد'
        : '⚠️ ارسال پاسخ به کاربر ناموفق بود (ممکن است کاربر ربات را مسدود کرده باشد).',
      undefined,
      threadExtra
    );
    return;
  }

  // 2D. Auto-capture APK / EXE / Windows ZIP files uploaded or forwarded by Admin in the management group
  if (attachedDoc) {
    const detected = detectReleaseBinary(attachedDoc, text);
    if (detected) {
      const saved = await saveTelegramReleaseFile(env, {
        platform: detected.platform,
        fileId: attachedDoc.file_id,
        fileName: detected.fileName,
        versionHint: detected.version,
        captionOrText: text,
      });
      await tgSendMessage(
        env,
        chatId,
        `✅ <b>فایل نسخه جدید در سرور تلگرام کش شد</b>\n\n` +
          `🖥 پلتفرم: <b>${saved.platform === 'android' ? 'اندروید (Android)' : 'ویندوز (Windows)'}</b>\n` +
          `🔹 نسخه: <code>${escapeHtml(saved.version)}</code>\n` +
          `📄 فایل: <code>${escapeHtml(saved.fileName)}</code>\n` +
          `🆔 Telegram file_id: <code>${escapeHtml(attachedDoc.file_id.slice(0, 32))}...</code>`,
        undefined,
        threadExtra
      );
      return;
    }
  }

  // Ignore all other normal group messages so private /start menus are never triggered in groups
}

async function handleTextMessage(
  env: Env,
  msg: TelegramMessage,
  ctx?: ExecutionContext
): Promise<void> {
  const from = msg.from;
  if (!from) return;

  if (msg.chat.type === 'group' || msg.chat.type === 'supergroup') {
    try {
      await handleGroupMessage(env, msg);
    } catch (err) {
      console.error('[Sentra Group Message Error]', err);
      await dispatchErrorAlert(
        env,
        ctx,
        `telegramWebhook.ts (group chat=${msg.chat.id})`,
        err
      );
    }
    return;
  }

  const chatId = msg.chat.id;
  const telegramId = from.id;
  const text = (msg.text || msg.caption || '').trim();
  const envAdmin = isEnvAdmin(env, telegramId);

  try {
    if (text === '/start' || text.startsWith('/start ') || /^\/start@[A-Za-z0-9_]+(\s|$)/.test(text)) {
      try {
        await clearBotState(env.DB, telegramId);
        const { user, sub, isNewUser } = await ensureTelegramUserAndSubscription(
          env.DB,
          from,
          envAdmin
        );
        const startAdminAccess = await resolveAdminAccess(env, telegramId, user);
        const isAdmin = startAdminAccess.isAdmin;
        await ensureSubscriptionConnectCode(env.DB, sub);

        // Credit referrer (+3 days) ONLY for brand-new users joining via `/start ref_<TG_ID>`
        const startPayload = text.replace(/^\/start(?:@[A-Za-z0-9_]+)?\s*/i, '').trim();
        let referralWelcomeNote = '';
        if (isNewUser && startPayload) {
          const refResult = await creditReferralIfEligible(env.DB, {
            newUserId: user.id,
            newUserTelegramId: telegramId,
            rawStartParam: startPayload,
          }).catch(() => ({ credited: false as const }));
          if (refResult.credited && refResult.referrerTelegramId) {
            referralWelcomeNote = `\n🤝 دعوت شما از طریق لینک معرف ثبت شد!\n`;
            await tgCallQuiet(env, 'sendMessage', {
              chat_id: refResult.referrerTelegramId,
              text:
                `🎉 <b>پاداش دعوت دوستان فعال شد!</b>\n\n` +
                `کاربر جدیدی با لینک دعوت اختصاصی شما عضو SentraVPN شد.\n` +
                `🎁 <b>+${refResult.bonusDays ?? REFERRAL_BONUS_DAYS} روز</b> اشتراک هدیه به حساب شما اضافه شد!\n` +
                `👥 مجموع دعوت‌های موفق شما: <b>${refResult.newReferralCount ?? 1} نفر</b>`,
              parse_mode: 'HTML',
              disable_web_page_preview: true,
            });
          }
        }

        const safeFirstName = escapeTelegramHtml(user.first_name || 'کاربر عزیز');
        const startPlanStatus = isActivePaidSubscription(sub)
          ? 'اشتراک فعال (Paid)'
          : 'رایگان (Free)';
        const welcome = isNewUser
          ? `✨ <b>سلام ${safeFirstName}، به SentraVPN خوش آمدید!</b>\n\n` +
            `🛡 اتصال سریع، پایدار و ضدفیلتر با مسیریابی هوشمند.\n` +
            `💎 وضعیت اشتراک: <b>${escapeTelegramHtml(startPlanStatus)}</b>${referralWelcomeNote}\n\n` +
            `برای مشاهده اطلاعات کامل حساب، وارد بخش «👤 حساب کاربری» شوید.`
          : `✨ <b>خوش برگشتید، ${safeFirstName}!</b>\n\n` +
            `🛡 سرویس <b>SentraVPN</b> آماده اتصال سریع و پایدار است.\n` +
            `💎 وضعیت اشتراک: <b>${escapeTelegramHtml(startPlanStatus)}</b>`;
        // Telegram forbids combining remove_keyboard and inline_keyboard in one message.
        // Send the welcome/cleanup message first to clear any legacy Reply Keyboard, then render the single Inline main menu.
        await tgSendMessage(env, chatId, welcome, REMOVE_LEGACY_KEYBOARD_MARKUP);
        const homeMenu = buildUserMenuHomeView(user, sub, isAdmin, env);
        await tgSendMessage(env, chatId, homeMenu.text, homeMenu.replyMarkup);
        if (startPayload === 'buy_gaming_dns' || startPayload === 'upgrade') {
          const upgradeView = buildUserUpgradeView(sub);
          await tgSendMessage(env, chatId, upgradeView.text, upgradeView.replyMarkup);
        }
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        console.error('[Sentra D1 Error] /start failed:', errMsg, err);
        await dispatchErrorAlert(
          env,
          ctx,
          `telegramWebhook.ts (/start D1, uid=${telegramId})`,
          err
        );
        await tgSendMessage(
          env,
          chatId,
          '⚠️ خطایی در اتصال به دیتابیس و ثبت اطلاعات شما رخ داد. لطفاً لحظاتی دیگر دوباره /start را ارسال کنید.'
        );
      }
      return;
    }

    // --- Multi-Panel Donation & Smart Subscription Commands (`/donate_panel`, `/get_sub`, `/my_panels`, `/usage_stats`) ---
    const panelFlowHandled = await tryHandleTelegramPanelCommandOrState({
      env,
      chatId,
      telegramId,
      messageId: msg.message_id,
      text,
      isAdmin: envAdmin,
      deps: {
        sendMessage: async (targetChatId, body, markup) => {
          await tgSendMessage(env, targetChatId, body, markup);
        },
        deleteMessage: async (targetChatId, targetMessageId) =>
          await tgDeleteMessage(env, targetChatId, targetMessageId),
        sendPhoto: async (targetChatId, pngBytes, caption) =>
          await tgSendPhoto(env, targetChatId, pngBytes, caption),
      },
    });
    if (panelFlowHandled) return;

    let existing: { user: UserRow; sub: SubscriptionRow | null } | null = null;
    try {
      existing = await getUserAndSubByTelegramId(env.DB, telegramId);
    } catch (err) {
      console.error(
        '[Sentra D1 Error] Failed to query user:',
        err instanceof Error ? err.message : String(err),
        err
      );
      await dispatchErrorAlert(
        env,
        ctx,
        `telegramWebhook.ts (D1 user lookup, uid=${telegramId})`,
        err
      );
      await tgSendMessage(
        env,
        chatId,
        '⚠️ در حال حاضر ارتباط با دیتابیس با خطا مواجه شد. لطفاً لحظاتی دیگر دوباره تلاش کنید.'
      );
      return;
    }

    const isRegistered = Boolean(existing);
    const adminAccess = await resolveAdminAccess(env, telegramId, existing?.user);
    const isAdmin = adminAccess.isAdmin;
    const menuAction = text ? matchMenuAction(text) : null;

    // If user clicked a menu button or typed a /command while in an active FSM state,
    // cancel the FSM state first so menu buttons always stay responsive.
    const state = await getBotState(env.DB, telegramId);
    if (state && !text.startsWith('/') && !menuAction) {
      if (state.state_type === 'paid_cred_username') {
        const usernameCheck = validateUnifiedUsername(text);
        if (!usernameCheck.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ ${escapeHtml(usernameCheck.error)}\n\nلطفاً نام کاربری معتبر دیگری وارد کنید:`,
            buildCancelStateInlineMarkup()
          );
          return;
        }
        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const dup = await env.DB.prepare(
          'SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1'
        )
          .bind(usernameCheck.username, ensured.user.id)
          .first<{ id: number }>();
        if (dup) {
          await tgSendMessage(
            env,
            chatId,
            '❌ این نام کاربری قبلاً انتخاب شده است. لطفاً نام کاربری دیگری ارسال کنید:',
            buildCancelStateInlineMarkup()
          );
          return;
        }
        await setBotState(env.DB, telegramId, 'paid_cred_password', {
          username: usernameCheck.username,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔐 <b>تنظیم اطلاعات ورود اپلیکیشن (مرحله ۲ از ۳ — رمز عبور)</b>\n\n` +
            `نام کاربری: <code>${escapeHtml(usernameCheck.username)}</code>\n` +
            `لطفاً یک <b>رمز عبور قوی</b> ارسال کنید (حداقل ۸ کاراکتر شامل حرف انگلیسی و عدد):\n\n` +
            `<i>🛡 پیام رمز عبور شما بلافاصله از چت حذف می‌شود.</i>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'paid_cred_password') {
        await tgDeleteMessage(env, chatId, msg.message_id);
        const payload = JSON.parse(state.payload_json || '{}') as { username?: string };
        const username = (payload.username || '').trim().toLowerCase();
        if (!username) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⚠️ جلسه تنظیم رمز منقضی شد. لطفاً از بخش «👤 حساب کاربری» دوباره تلاش کنید.');
          return;
        }
        const passwordCheck = validateUnifiedPassword(text);
        if (!passwordCheck.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ ${escapeHtml(passwordCheck.error)}\n\nلطفاً رمز عبور قوی‌تری ارسال کنید:`,
            buildCancelStateInlineMarkup()
          );
          return;
        }
        // Hash immediately — plaintext password is never persisted in telegram_states
        const pendingHash = await hashPassword(passwordCheck.password);
        await setBotState(env.DB, telegramId, 'paid_cred_confirm', {
          username,
          password_hash: pendingHash,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔁 <b>تنظیم اطلاعات ورود اپلیکیشن (مرحله ۳ از ۳ — تکرار رمز عبور)</b>\n\n` +
            `لطفاً رمز عبور خود را <b>مجدداً ارسال کنید</b> تا مطابقت آن تأیید شود:\n\n` +
            `<i>🛡 پیام شما بلافاصله پس از بررسی از چت حذف می‌شود.</i>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'paid_cred_confirm') {
        await tgDeleteMessage(env, chatId, msg.message_id);
        const payload = JSON.parse(state.payload_json || '{}') as {
          username?: string;
          password_hash?: string;
        };
        const username = (payload.username || '').trim().toLowerCase();
        const pendingHash = payload.password_hash || '';
        if (!username || !pendingHash) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⚠️ جلسه تنظیم رمز منقضی شد. لطفاً از بخش «👤 حساب کاربری» دوباره تلاش کنید.');
          return;
        }
        const matches = await verifyPassword(text, pendingHash);
        if (!matches) {
          await tgSendMessage(
            env,
            chatId,
            `❌ <b>تکرار رمز عبور مطابقت نداشت.</b>\n\nلطفاً تکرار رمز عبور را مجدداً ارسال کنید (یا برای شروع مجدد «❌ انصراف» را بزنید):`,
            buildCancelStateInlineMarkup()
          );
          return;
        }
        await clearBotState(env.DB, telegramId);
        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const dup = await env.DB.prepare(
          'SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1'
        )
          .bind(username, ensured.user.id)
          .first<{ id: number }>();
        if (dup) {
          await tgSendMessage(
            env,
            chatId,
            '❌ این نام کاربری هم‌اکنون توسط کاربر دیگری ثبت شده است. لطفاً از بخش «👤 حساب کاربری» نام دیگری انتخاب کنید.',
            buildBackToMainInlineMarkup()
          );
          return;
        }
        await env.DB.prepare(
          `UPDATE users
           SET username = ?, password_hash = ?, updated_at = CURRENT_TIMESTAMP
           WHERE id = ?`
        )
          .bind(username, pendingHash, ensured.user.id)
          .run();
        if (ensured.sub) {
          await bumpSubscriptionAccountRev(env.DB, ensured.sub.id);
        }
        await tgSendMessage(
          env,
          chatId,
          `✅ <b>نام کاربری و رمز عبور اپلیکیشن با موفقیت ذخیره شد!</b>\n\n` +
            `👤 نام کاربری: <code>${escapeHtml(username)}</code>\n` +
            `🔐 رمز عبور: <i>به‌صورت رمزنگاری‌شده ذخیره شد</i>\n\n` +
            `هم‌اکنون می‌توانید با این نام کاربری و رمز عبور وارد اپلیکیشن <b>SentraVPN</b> (اندروید / ویندوز) شوید.`,
          buildBackToMainInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'awaiting_register_username') {
        const usernameCheck = validateUnifiedUsername(text);
        if (!usernameCheck.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ ${escapeHtml(usernameCheck.error)}\n\nلطفاً نام کاربری معتبر دیگری وارد کنید:`,
            buildCancelStateInlineMarkup()
          );
          return;
        }

        const candidate = usernameCheck.username;
        const taken = await env.DB.prepare(
          'SELECT id, telegram_id, password_hash FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1'
        )
          .bind(candidate)
          .first<{ id: number; telegram_id: number | null; password_hash: string | null }>();

        if (taken && (taken.telegram_id !== telegramId || Boolean(taken.password_hash))) {
          await tgSendMessage(
            env,
            chatId,
            '❌ این نام کاربری قبلاً ثبت شده است. لطفاً نام کاربری دیگری ارسال کنید:',
            buildCancelStateInlineMarkup()
          );
          return;
        }

        await setBotState(env.DB, telegramId, 'awaiting_register_password', {
          username: candidate,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔐 <b>ثبت‌نام حساب جدید (مرحله ۲ از ۳ — تعیین رمز عبور)</b>\n\n` +
            `نام کاربری: <code>${escapeHtml(candidate)}</code>\n` +
            `لطفاً <b>رمز عبور</b> دلخواه خود را وارد کنید (حداقل ۸ کاراکتر):\n\n` +
            `<i>🛡 برای حفظ امنیت، پیام رمز عبور شما بلافاصله از چت حذف می‌شود.</i>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'awaiting_register_password') {
        await tgDeleteMessage(env, chatId, msg.message_id);
        const payload = JSON.parse(state.payload_json || '{}') as { username?: string };
        const username = (payload.username || '').trim().toLowerCase();
        if (!username) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⚠️ جلسه ثبت‌نام منقضی شد. لطفاً از بخش «👤 حساب کاربری» دوباره تلاش کنید.');
          return;
        }

        const passwordCheck = validateUnifiedPassword(text);
        if (!passwordCheck.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ ${escapeHtml(passwordCheck.error)}\n\nلطفاً رمز عبور معتبر وارد کنید:`,
            buildCancelStateInlineMarkup()
          );
          return;
        }

        // Hash immediately — plaintext password is NEVER persisted in telegram_states
        const pendingHash = await hashPassword(passwordCheck.password);
        await setBotState(env.DB, telegramId, 'awaiting_register_confirm_password', {
          username,
          password_hash: pendingHash,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔁 <b>ثبت‌نام حساب جدید (مرحله ۳ از ۳ — تکرار رمز عبور)</b>\n\n` +
            `لطفاً رمز عبور خود را <b>مجدداً وارد کنید</b> تا مطابقت آن تأیید شود:\n\n` +
            `<i>🛡 پیام شما پس از بررسی فوراً از چت حذف می‌شود.</i>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'awaiting_register_confirm_password') {
        await tgDeleteMessage(env, chatId, msg.message_id);
        const payload = JSON.parse(state.payload_json || '{}') as {
          username?: string;
          password_hash?: string;
        };
        const username = (payload.username || '').trim().toLowerCase();
        const pendingHash = payload.password_hash || '';

        if (!username || !pendingHash) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⚠️ جلسه ثبت‌نام منقضی شد. لطفاً از بخش «👤 حساب کاربری» دوباره تلاش کنید.');
          return;
        }

        const matches = await verifyPassword(text, pendingHash);
        if (!matches) {
          await setBotState(env.DB, telegramId, 'awaiting_register_password', { username });
          await tgSendMessage(
            env,
            chatId,
            `❌ <b>تکرار رمز عبور مطابقت نداشت.</b>\n\nلطفاً رمز عبور خود را مجدداً وارد کنید (حداقل ۸ کاراکتر):`,
            buildCancelStateInlineMarkup()
          );
          return;
        }

        await clearBotState(env.DB, telegramId);

        const taken = await env.DB.prepare(
          'SELECT id, telegram_id, password_hash FROM users WHERE LOWER(username) = LOWER(?) LIMIT 1'
        )
          .bind(username)
          .first<{ id: number; telegram_id: number | null; password_hash: string | null }>();

        if (taken && (taken.telegram_id !== telegramId || Boolean(taken.password_hash))) {
          await tgSendMessage(
            env,
            chatId,
            '❌ این نام کاربری هم‌اکنون توسط کاربر دیگری ثبت شده است. لطفاً از بخش «👤 حساب کاربری» دوباره ثبت‌نام کنید.',
            buildBackToMainInlineMarkup()
          );
          return;
        }

        let targetUser: UserRow | null = null;
        let targetSub: SubscriptionRow | null = null;

        if (existing?.user && !existing.user.password_hash) {
          await env.DB.prepare(
            `UPDATE users
             SET username = ?, password_hash = ?, role = ?, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(
              username,
              pendingHash,
              envAdmin || existing.user.role === 'admin' ? 'admin' : 'user',
              existing.user.id
            )
            .run();
          const refreshed = await getUserAndSubByTelegramId(env.DB, telegramId);
          targetUser = refreshed?.user ?? null;
          targetSub = refreshed?.sub ?? null;
          if (targetSub) {
            await bumpSubscriptionAccountRev(env.DB, targetSub.id);
          }
        } else {
          const userUuid = crypto.randomUUID();
          await env.DB.prepare(
            `INSERT INTO users (
               user_uuid, telegram_id, username, email, password_hash,
               first_name, last_name, role, status, outbound_reward_banned
             ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, 'active', 0)`
          )
            .bind(
              userUuid,
              telegramId,
              username,
              pendingHash,
              (from.first_name || username).trim() || username,
              from.last_name || null,
              envAdmin ? 'admin' : 'user'
            )
            .run();
          const created = await getUserAndSubByTelegramId(env.DB, telegramId);
          targetUser = created?.user ?? null;
          targetSub = created?.sub ?? null;
        }

        if (!targetUser) {
          await tgSendMessage(env, chatId, '⚠️ خطایی در ذخیره حساب کاربری رخ داد. لطفاً دوباره تلاش کنید.');
          return;
        }

        if (!targetSub) {
          const token = generateSubscriptionToken();
          const connectCode = await generateUniqueConnectCode(env.DB);
          const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
          const freeQuotas = await getFreeQuotaSettings(env.DB);
          const initialLimit = freeQuotas.webQuotaBytes + freeQuotas.downloadQuotaBytes;
          await env.DB.prepare(
            `INSERT INTO subscriptions (
               user_id, tier, plan_tier, connect_code, token, status,
               upload_bytes, download_bytes, traffic_limit_bytes, speed_limit_bps,
               max_concurrent_devices, web_browsing_used_mb, download_used_mb,
               static_ip_used_mb, web_used_bytes, download_used_bytes,
               special_quota_bytes, special_used_bytes, has_used_special_trial, expires_at
             ) VALUES (?, 'Sentra Lite', 'free', ?, ?, 'active', 0, 0, ?, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, ?)`
          )
            .bind(targetUser.id, connectCode, token, initialLimit, expiresAt)
            .run();
          targetSub = await env.DB.prepare(
            'SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
          )
            .bind(targetUser.id)
            .first<SubscriptionRow>();
        }

        if (!targetSub) {
          await tgSendMessage(env, chatId, '⚠️ خطایی در ایجاد اشتراک رخ داد. لطفاً دوباره تلاش کنید.');
          return;
        }

        const connectCode = await ensureSubscriptionConnectCode(env.DB, targetSub);
        targetSub = { ...targetSub, connect_code: connectCode };
        const effectiveIsAdmin = envAdmin || targetUser.role === 'admin';

        await tgSendMessage(
          env,
          chatId,
          `🎉 <b>ثبت‌نام یکپارچه با موفقیت انجام شد!</b>\n\n` +
            `👤 <b>نام کاربری:</b> <code>${escapeTelegramHtml(targetUser.username || username)}</code>\n\n` +
            `اطلاعات کامل حساب شما در بخش «👤 حساب کاربری» قابل مشاهده است.`,
          buildBackToMainInlineMarkup()
        );
        const accountView = await buildUserAccountView(env, targetUser, targetSub);
        await tgSendMessage(env, chatId, accountView.text, accountView.replyMarkup);
        return;
      }

      if (state.state_type === 'awaiting_login_username') {
        const cleanIdentifier = normalizeLoginIdentifier(text);
        if (!cleanIdentifier) {
          await tgSendMessage(
            env,
            chatId,
            '❌ لطفاً نام کاربری خود را به‌صورت متن ارسال کنید:',
            buildCancelStateInlineMarkup()
          );
          return;
        }
        await setBotState(env.DB, telegramId, 'awaiting_login_password', {
          username: cleanIdentifier,
        });
        await tgSendMessage(
          env,
          chatId,
          `🔑 اکنون <b>رمز عبور (Password)</b> حساب خود را وارد کنید:\n\n<i>🛡 برای حفظ امنیت، پیام رمز عبور شما بلافاصله از چت حذف می‌شود.</i>`,
          buildCancelStateInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'awaiting_login_password') {
        await tgDeleteMessage(env, chatId, msg.message_id);
        const payload = JSON.parse(state.payload_json || '{}') as { username?: string };
        await clearBotState(env.DB, telegramId);
        const username = normalizeLoginIdentifier(payload.username);
        const user = await env.DB.prepare(
          'SELECT * FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?) LIMIT 1'
        )
          .bind(username, username)
          .first<UserRow>();

        if (!user || !(await verifyPassword(text, user.password_hash))) {
          await tgSendMessage(
            env,
            chatId,
            '❌ نام کاربری یا رمز عبور اشتباه است. لطفاً از بخش «👤 حساب کاربری» دوباره تلاش کنید.',
            buildBackToMainInlineMarkup()
          );
          return;
        }

        if (user.status !== 'active') {
          await tgSendMessage(
            env,
            chatId,
            '⛔ حساب کاربری شما تعلیق شده است.',
            buildBackToMainInlineMarkup()
          );
          return;
        }

        if (user.telegram_id && user.telegram_id !== telegramId) {
          await tgSendMessage(
            env,
            chatId,
            '⛔ این حساب کاربری قبلاً به یک حساب تلگرام دیگر متصل شده است. در صورت نیاز با پشتیبانی تماس بگیرید.',
            buildBackToMainInlineMarkup()
          );
          return;
        }

        // If current Telegram user had an unlinked passwordless shell record, detach its telegram_id first
        if (existing?.user && existing.user.id !== user.id) {
          if (existing.user.password_hash) {
            await tgSendMessage(
              env,
              chatId,
              '⚠️ تلگرام شما هم‌اکنون به یک حساب ثبت‌نام‌شده دیگر متصل است.',
              buildBackToMainInlineMarkup()
            );
            return;
          }
          await env.DB.prepare(
            'UPDATE users SET telegram_id = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
          )
            .bind(existing.user.id)
            .run();
        }

        await env.DB.prepare(
          'UPDATE users SET telegram_id = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?'
        )
          .bind(telegramId, user.id)
          .run();

        let linkedSub = await env.DB.prepare(
          'SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
        )
          .bind(user.id)
          .first<SubscriptionRow>();

        if (linkedSub) {
          await bumpSubscriptionAccountRev(env.DB, linkedSub.id);
        }

        if (!linkedSub) {
          const token = generateSubscriptionToken();
          const connectCode = await generateUniqueConnectCode(env.DB);
          const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
          const freeQuotas = await getFreeQuotaSettings(env.DB);
          const initialLimit = freeQuotas.webQuotaBytes + freeQuotas.downloadQuotaBytes;
          await env.DB.prepare(
            `INSERT INTO subscriptions (
               user_id, tier, plan_tier, connect_code, token, status,
               upload_bytes, download_bytes, traffic_limit_bytes, speed_limit_bps,
               max_concurrent_devices, web_browsing_used_mb, download_used_mb,
               static_ip_used_mb, web_used_bytes, download_used_bytes,
               special_quota_bytes, special_used_bytes, has_used_special_trial, expires_at
             ) VALUES (?, 'Sentra Lite', 'free', ?, ?, 'active', 0, 0, ?, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, ?)`
          )
            .bind(user.id, connectCode, token, initialLimit, expiresAt)
            .run();
          linkedSub = await env.DB.prepare(
            'SELECT * FROM subscriptions WHERE user_id = ? ORDER BY id DESC LIMIT 1'
          )
            .bind(user.id)
            .first<SubscriptionRow>();
        }

        const linkedUser: UserRow = { ...user, telegram_id: telegramId };
        const loggedInIsAdmin = envAdmin || linkedUser.role === 'admin';
        const connectCode = linkedSub
          ? await ensureSubscriptionConnectCode(env.DB, linkedSub)
          : '';
        if (linkedSub) {
          linkedSub = { ...linkedSub, connect_code: connectCode };
        }

        await tgSendMessage(
          env,
          chatId,
          `✅ <b>ورود موفق و همگام‌سازی کامل!</b>\n\n` +
            `👤 <b>حساب:</b> <code>${escapeTelegramHtml(linkedUser.username || linkedUser.first_name)}</code>\n` +
            `حساب اپلیکیشن شما با موفقیت به تلگرام متصل شد.`,
          buildBackToMainInlineMarkup()
        );
        if (linkedSub) {
          const accountView = await buildUserAccountView(env, linkedUser, linkedSub);
          await tgSendMessage(env, chatId, accountView.text, accountView.replyMarkup);
        }
        return;
      }

      if (state.state_type === 'awaiting_donate_outbound') {
        await clearBotState(env.DB, telegramId);
        try {
          if (!text) {
            await tgSendMessage(env, chatId, '❌ لطفاً لینک پروکسی یا کانفیگ JSON را به‌صورت متن ارسال کنید.');
            return;
          }
          const parsed = await parseOutboundInput(text);
          const audit = auditOutboundSecurity(parsed.protocol, parsed.config_json);
          if (!audit.passed) {
            await tgSendMessage(env, chatId, `🚫 ${escapeHtml(audit.reason || 'پروتکل ناامن')}`);
            return;
          }
          const dup = await env.DB.prepare(
            'SELECT id FROM donated_outbounds WHERE fingerprint_sha256 = ? LIMIT 1'
          )
            .bind(parsed.fingerprint_sha256)
            .first<{ id: number }>();
          if (dup) {
            await tgSendMessage(env, chatId, '⚠️ این سرور قبلاً در سیستم ثبت شده است.');
            return;
          }

          const ensured = existing?.user
            ? {
                user: existing.user,
                sub:
                  existing.sub ||
                  (await ensureTelegramUserAndSubscription(env.DB, from, envAdmin)).sub,
              }
            : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);

          const donorConnectCode = await ensureSubscriptionConnectCode(env.DB, ensured.sub);

          const insertRes = await env.DB.prepare(
            `INSERT INTO donated_outbounds (
               donor_user_id, tag, protocol, server_address, server_port, config_json,
               compiled_outbound_json, validation_error,
               latency_ms, speed_mbps, assigned_tier, health_score, status, fail_count,
               raw_link, fingerprint_sha256, is_official, label, country_code, country_name,
               allow_web, allow_download, allow_gaming, allow_static_ip, allocation_mode,
               last_online_at, last_checked_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 90, 12.0, 'web_browsing', 100, 'active', 0, ?, ?, 0, ?, ?, ?, 1, 1, 0, 0, 'free_only', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`
          )
            .bind(
              ensured.user.id,
              parsed.tag,
              parsed.protocol,
              parsed.server_address,
              parsed.server_port,
              parsed.compiled_outbound_json,
              parsed.compiled_outbound_json,
              parsed.raw_link,
              parsed.fingerprint_sha256,
              parsed.tag,
              parsed.country_code,
              parsed.country_name
            )
            .run();

          let outboundId = Number(insertRes.meta?.last_row_id || 0);
          if (!outboundId) {
            const inserted = await env.DB.prepare(
              'SELECT id FROM donated_outbounds WHERE fingerprint_sha256 = ? LIMIT 1'
            )
              .bind(parsed.fingerprint_sha256)
              .first<{ id: number }>();
            outboundId = Number(inserted?.id || 0);
          }

          // Immediately invalidate node caches and rebuild NodesSnapshot so the node is live in Free tier
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          await rebuildNodesSnapshot(env, env.PUBLIC_BASE_URL || null);

          // Post full donor & node report to configured «اوتباندهای اهدایی» group/topic
          const donorName =
            [from.first_name, from.last_name].filter(Boolean).join(' ').trim() ||
            ensured.user.first_name;
          const donorUsername = from.username || ensured.user.username || null;
          const report = buildDonatedOutboundGroupReport({
            outboundId,
            donorName,
            donorUsername,
            donorTelegramId: telegramId,
            donorConnectCode,
            protocol: parsed.protocol,
            serverAddress: parsed.server_address,
            serverPort: parsed.server_port,
            countryName: parsed.country_name || 'Global 🌐',
            rawLink: parsed.raw_link,
            tierStatusLabel: '🆓 فعال در بخش رایگان (پیشفرض)',
          });
          await sendToDonatedTopicWithResult(env, report.text, report.replyMarkup);

          await tgSendMessage(
            env,
            chatId,
            `🤝 <b>سپاس از حمایت شما!</b>\n` +
              `اوتباند/سابلینک <b>${escapeHtml(parsed.tag)}</b> بررسی، با استاندارد <code>sing-box 1.14+</code> کامپایل و به‌صورت خودکار در <b>بخش رایگان (Free)</b> فعال شد و گزارش آن برای مدیریت ارسال گردید.`,
            buildBackToMainInlineMarkup()
          );
        } catch (err) {
          await tgSendMessage(
            env,
            chatId,
            `❌ <b>کانفیگ رد شد:</b>\n${escapeHtml(err instanceof Error ? err.message : 'خطا در ثبت اوتباند.')}`,
            buildBackToMainInlineMarkup()
          );
        }
        return;
      }

      if (state.state_type === 'user_awaiting_promo_code') {
        await clearBotState(env.DB, telegramId);
        const validation = await validatePromoCode(env.DB, text);
        const ensured = existing?.sub
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        if (!validation.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ <b>کد تخفیف نامعتبر:</b>\n${escapeHtml(validation.error)}`,
            buildUserUpgradeView(ensured.sub).replyMarkup
          );
          return;
        }
        const upgradeView = buildUserUpgradeView(ensured.sub, validation.promo);
        await tgSendMessage(env, chatId, upgradeView.text, upgradeView.replyMarkup);
        return;
      }

      if (state.state_type === 'user_awaiting_license_key') {
        await clearBotState(env.DB, telegramId);
        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const redeemed = await redeemLicenseKeyAtomic(env.DB, text, ensured.user.id);
        if (!redeemed.ok) {
          await tgSendMessage(
            env,
            chatId,
            `❌ <b>فعال‌سازی لایسنس ناموفق:</b>\n${escapeHtml(redeemed.error)}`,
            buildBackToMainInlineMarkup()
          );
          return;
        }
        await tryProvisionCoreAccount(env, {
          userId: ensured.user.id,
          subscriptionId: ensured.sub?.id ?? null,
          connectCode: ensured.sub?.connect_code ?? null,
          dataLimitBytes: 500 * GIB_BYTES,
          expiresAtIso: redeemed.expiresAt,
        });
        const needsAppCreds = !ensured.user.username || !ensured.user.password_hash;
        if (needsAppCreds) {
          await setBotState(env.DB, telegramId, 'paid_cred_username');
        }
        await tgSendMessage(
          env,
          chatId,
          `🎉 <b>کد لایسنس با موفقیت فعال شد!</b>\n\n` +
            `🔑 کد: <code>${escapeHtml(redeemed.license.license_key)}</code>\n` +
            `💎 پلن فعال‌شده: <b>${escapeHtml(redeemed.planLabel)}</b>\n` +
            `⏳ مدت اضافه‌شده: <b>${redeemed.license.duration_days} روز</b>\n` +
            `📅 تاریخ انقضای جدید: <code>${escapeHtml(redeemed.expiresAt.slice(0, 10))}</code>` +
            (needsAppCreds
              ? `\n\n🔐 <b>مرحله ۱ از ۳ — تنظیم نام کاربری اپلیکیشن:</b>\nبرای ورود به اپلیکیشن SentraVPN، لطفاً همین حالا <b>نام کاربری</b> دلخواه خود را ارسال کنید (۳ تا ۲۴ کاراکتر انگلیسی، عدد یا <code>_</code>):`
              : ''),
          needsAppCreds ? buildCancelStateInlineMarkup() : buildBackToMainInlineMarkup()
        );
        return;
      }

      if (state.state_type === 'awaiting_donate_sublink') {
        await clearBotState(env.DB, telegramId);
        try {
          if (!text) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً آدرس سابلینک را به‌صورت متن ارسال کنید.',
              buildBackToMainInlineMarkup()
            );
            return;
          }

          // Strict security validation: HTTPS only, max 512 chars, no credentials, anti-SSRF & internal host block.
          // Worker NEVER performs fetch() on user-submitted sublinks.
          const validUrl = validateUserSubmittedSublink(text);
          const normalizedUrl = validUrl.toString();

          const ensured = existing?.user
            ? existing
            : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);

          // Rate limit: max 3 sublink submissions per user per 24 hours
          const rateRow = await env.DB.prepare(
            `SELECT COUNT(*) AS cnt
             FROM subscription_sources
             WHERE submitted_by_user_id = ?
               AND created_at >= datetime('now', '-24 hours')`
          )
            .bind(ensured.user.id)
            .first<{ cnt: number }>();

          if (Number(rateRow?.cnt || 0) >= 3) {
            await tgSendMessage(
              env,
              chatId,
              '⏳ شما در ۲۴ ساعت گذشته حداکثر تعداد مجاز (۳ سابلینک) را ارسال کرده‌اید. لطفاً فردا مجدداً تلاش کنید.',
              buildBackToMainInlineMarkup()
            );
            return;
          }

          // Deduplication check
          const dup = await env.DB.prepare(
            'SELECT id FROM subscription_sources WHERE sub_url = ? LIMIT 1'
          )
            .bind(normalizedUrl)
            .first<{ id: number }>();

          if (dup) {
            await tgSendMessage(
              env,
              chatId,
              '⚠️ این سابلینک قبلاً در سیستم ثبت شده است.',
              buildBackToMainInlineMarkup()
            );
            return;
          }

          const insertRes = await env.DB.prepare(
            `INSERT INTO subscription_sources (
               category, sub_url, tag, submitted_by_user_id, status,
               total_nodes, healthy_nodes, last_sync_at
             ) VALUES ('web_browsing', ?, ?, ?, 'pending', 0, 0, CURRENT_TIMESTAMP)`
          )
            .bind(normalizedUrl, `user:${ensured.user.id}`, ensured.user.id)
            .run();

          const newSourceId = Number(insertRes.meta.last_row_id || 0);

          await tgSendMessage(
            env,
            chatId,
            `🤝 <b>سپاس از حمایت شما!</b>\n\n` +
              `سابلینک اهدایی شما (#${newSourceId}) با موفقیت ثبت شد و در صف بررسی امنیتی مدیریت قرار گرفت.\n` +
              `پس از تأیید ادمین، نتیجه به شما اطلاع داده خواهد شد.`,
            buildBackToMainInlineMarkup()
          );

          // Notify admins with approve/reject inline buttons
          const adminIds = getAdminTelegramIds(env);
          const submitterName = escapeHtml(
            [from.first_name, from.last_name].filter(Boolean).join(' ') || ensured.user.first_name
          );
          const submitterUser = from.username ? `@${escapeHtml(from.username)}` : `ID:${telegramId}`;
          for (const adminId of adminIds) {
            await tgSendMessage(
              env,
              adminId,
              `🔗 <b>سابلینک اهدایی جدید در انتظار تأیید (#${newSourceId})</b>\n\n` +
                `👤 ارسال‌کننده: <b>${submitterName}</b> (${submitterUser})\n` +
                `🌐 آدرس:\n<code>${escapeHtml(normalizedUrl)}</code>`,
              {
                inline_keyboard: [
                  [
                    {
                      text: `✅ تأیید سابلینک #${newSourceId}`,
                      callback_data: `adm_subsrc_approve_${newSourceId}`,
                    },
                    {
                      text: `❌ رد سابلینک #${newSourceId}`,
                      callback_data: `adm_subsrc_reject_${newSourceId}`,
                    },
                  ],
                ],
              }
            );
          }
        } catch (err) {
          await tgSendMessage(
            env,
            chatId,
            `🚫 ${escapeHtml(err instanceof Error ? err.message : 'سابلینک ارسال‌شده نامعتبر است.')}`,
            buildBackToMainInlineMarkup()
          );
        }
        return;
      }

      if (state.state_type === 'awaiting_donation_receipt') {
        await ensureSchemaColumns(env.DB);
        const payload = JSON.parse(state.payload_json || '{}') as {
          plan?: string;
          planCode?: 'pro' | 'flow_plus' | 'gaming_dns';
          amount?: number;
        };
        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);

        const largestPhoto =
          Array.isArray(msg.photo) && msg.photo.length > 0
            ? msg.photo[msg.photo.length - 1]
            : null;
        const receiptFileId =
          largestPhoto?.file_id || msg.document?.file_id || (text ? `text_ref:${safeTruncate(text, 180)}` : '');
        const fileUniqueId =
          largestPhoto?.file_unique_id ||
          msg.document?.file_unique_id ||
          (text ? `txt_${(await sha256Hex(`${ensured.user.id}:${text}`)).slice(0, 24)}` : null);

        if (!receiptFileId) {
          await tgSendMessage(
            env,
            chatId,
            '❌ لطفاً تصویر (اسکرین‌شات) رسید واریزی یا کد پیگیری متنی را ارسال کنید.',
            buildCancelStateInlineMarkup()
          );
          return;
        }

        const receiptHash = await sha256Hex(fileUniqueId || receiptFileId);
        const dupDonation = await env.DB.prepare(
          'SELECT id FROM donations WHERE file_unique_id = ? OR image_sha256 = ? LIMIT 1'
        )
          .bind(fileUniqueId, receiptHash)
          .first<{ id: number }>();
        const dupPayment = fileUniqueId
          ? await env.DB.prepare('SELECT id FROM payments WHERE file_unique_id = ? LIMIT 1')
              .bind(fileUniqueId)
              .first<{ id: number }>()
          : null;

        await clearBotState(env.DB, telegramId);

        if (dupDonation || dupPayment) {
          await tgSendMessage(
            env,
            chatId,
            '⚠️ این فیش یا کد پیگیری قبلاً در سیستم ثبت شده است.',
            buildBackToMainInlineMarkup()
          );
          return;
        }

        const amount = Math.max(
          0,
          Math.round(
            Number(payload.amount) ||
              (payload.planCode === 'gaming_dns'
                ? GAMING_DNS_PLAN_PRICE_TOMAN
                : PRO_PLAN_PRICE_TOMAN)
          )
        );
        const normalizedPlan: 'pro' | 'flow_plus' | 'gaming_dns' =
          payload.planCode === 'gaming_dns' ||
          String(payload.plan || '').toLowerCase().includes('gaming')
            ? 'gaming_dns'
            : payload.planCode === 'flow_plus' ||
                String(payload.plan || '').toLowerCase().includes('flow')
              ? 'flow_plus'
              : 'pro';
        const planDisplay =
          normalizedPlan === 'gaming_dns'
            ? '🎮 اشتراک DNS گیمینگ'
            : normalizedPlan === 'flow_plus'
              ? 'Sentra Flow+'
              : 'Sentra Pro';

        const insertDonation = await env.DB.prepare(
          `INSERT INTO donations (user_id, amount, receipt_file_id, file_unique_id, image_sha256, status, subscription_granted)
           VALUES (?, ?, ?, ?, ?, 'pending', 0)`
        )
          .bind(ensured.user.id, amount, receiptFileId, fileUniqueId, receiptHash)
          .run();

        const insertPayment = await env.DB.prepare(
          `INSERT INTO payments (user_id, plan, amount, receipt_file_id, file_unique_id, status)
           VALUES (?, ?, ?, ?, ?, 'pending')`
        )
          .bind(ensured.user.id, normalizedPlan, amount, receiptFileId, fileUniqueId)
          .run();

        const paymentId = Number(insertPayment.meta.last_row_id || insertDonation.meta.last_row_id || 0);

        // 1. Confirm immediately to the user
        await tgSendMessage(
          env,
          chatId,
          `✅ <b>فیش واریزی شما با موفقیت ثبت و برای مدیریت ارسال شد!</b>\n\n` +
            `🆔 کد پیگیری: <code>#PAY-${paymentId}</code> (<code>#DON-${insertDonation.meta.last_row_id}</code>)\n` +
            `💎 پلن درخواستی: <b>${escapeHtml(planDisplay)}</b>\n` +
            `💰 مبلغ: <b>${amount.toLocaleString('en-US')} تومان</b>\n\n` +
            `پس از تأیید مدیریت، اشتراک شما به‌صورت خودکار فعال و اطلاع‌رسانی خواهد شد.`,
          buildBackToMainInlineMarkup()
        );

        // 2. Forward receipt photo/reference directly to Super Admin chat IDs with Approve/Reject inline keyboard
        const adminIds = getAdminTelegramIds(env);
        if (adminIds.length > 0 && paymentId > 0) {
          const userLabel = ensured.user.username
            ? `${escapeHtml(ensured.user.first_name)} (@${escapeHtml(ensured.user.username)})`
            : escapeHtml(ensured.user.first_name || `User #${ensured.user.id}`);
          const adminCaption =
            `💳 <b>رسید پرداخت کارت‌به‌کارت جدید (#PAY-${paymentId})</b>\n\n` +
            `👤 کاربر: ${userLabel}\n` +
            `🆔 Telegram ID: <code>${telegramId}</code>\n` +
            `💎 پلن درخواستی: <b>${escapeHtml(planDisplay)}</b>\n` +
            `💰 مبلغ: <b>${amount.toLocaleString('en-US')} تومان</b>` +
            (receiptFileId.startsWith('text_ref:')
              ? `\n🔖 شماره پیگیری: <code>${escapeHtml(receiptFileId.slice('text_ref:'.length))}</code>`
              : '');

          const reviewMarkup = {
            inline_keyboard: [
              [
                { text: '✅ تایید و فعال‌سازی', callback_data: `approve_pay:${paymentId}` },
                { text: '❌ رد رسید', callback_data: `reject_pay:${paymentId}` },
              ],
            ],
          };

          for (const adminChatId of adminIds) {
            if (largestPhoto?.file_id) {
              await tgApi(env, 'sendPhoto', {
                chat_id: adminChatId,
                photo: largestPhoto.file_id,
                caption: adminCaption,
                parse_mode: 'HTML',
                reply_markup: reviewMarkup,
              });
            } else if (msg.document?.file_id) {
              await tgApi(env, 'sendDocument', {
                chat_id: adminChatId,
                document: msg.document.file_id,
                caption: adminCaption,
                parse_mode: 'HTML',
                reply_markup: reviewMarkup,
              });
            } else {
              await tgSendMessage(env, adminChatId, adminCaption, reviewMarkup);
            }
          }
        }
        return;
      }

      if (state.state_type === 'awaiting_support_ticket') {
        const payload = JSON.parse(state.payload_json || '{}') as { category?: string };
        const largestPhoto =
          Array.isArray(msg.photo) && msg.photo.length > 0
            ? msg.photo[msg.photo.length - 1]
            : null;
        const attachedDoc = msg.document || null;
        const hasMedia = Boolean(largestPhoto || attachedDoc);

        if (!hasMedia && text.length < 5) {
          await tgSendMessage(
            env,
            chatId,
            '❌ لطفاً توضیح مشکل خود را حداقل در ۵ کاراکتر (یا همراه با تصویر/فایل) ارسال کنید تا قابل پیگیری باشد:',
            buildCancelStateInlineMarkup()
          );
          return;
        }

        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);

        const allowedCategories = ['connection', 'billing', 'device_setup', 'performance', 'other'];
        const category =
          payload.category && allowedCategories.includes(payload.category)
            ? payload.category
            : 'other';
        const ticketNumber = `TKT-${generateNumericCode(6)}`;
        const effectiveBody =
          text ||
          (largestPhoto
            ? '[تصویر پیوست‌شده توسط کاربر]'
            : `[فایل پیوست‌شده: ${attachedDoc?.file_name || 'document'}]`);
        const subject = sanitizeTelegramText(effectiveBody.split('\n')[0], 80, 'تیکت پشتیبانی');

        await env.DB.prepare(
          `INSERT INTO support_tickets (ticket_number, user_id, subscription_id, category, subject, description, priority, status)
           VALUES (?, ?, ?, ?, ?, ?, 'medium', 'open')`
        )
          .bind(
            ticketNumber,
            ensured.user.id,
            ensured.sub?.id ?? null,
            category,
            subject,
            sanitizeTelegramText(effectiveBody, 2000)
          )
          .run();

        await clearBotState(env.DB, telegramId);
        await tgSendMessage(
          env,
          chatId,
          `✅ <b>تیکت پشتیبانی شما با موفقیت ثبت شد!</b>\n\n` +
            `🎫 شماره تیکت: <code>${escapeHtml(ticketNumber)}</code>\n` +
            `📌 موضوع: <b>${escapeHtml(subject)}</b>\n\n` +
            `تیم پشتیبانی در کوتاه‌ترین زمان درخواست شما را بررسی خواهد کرد.`,
          buildBackToMainInlineMarkup()
        );

        const fullName =
          [from.first_name, from.last_name].filter(Boolean).join(' ').trim() ||
          ensured.user.first_name;
        const username = from.username || ensured.user.username || null;

        await forwardUserSupportMessageToGroup(env, {
          telegramId,
          userMessageId: msg.message_id,
          fullName,
          username,
          ticketNumber,
          category,
          effectiveBody,
          largestPhoto,
          attachedDoc,
        });
        return;
      }

      if (state.state_type.startsWith('admin_') || state.state_type.startsWith('awaiting_panel_')) {
        if (!isAdmin) {
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
          return;
        }

        if (state.state_type === 'admin_awaiting_broadcast') {
          if (!hasAdminPermission(adminAccess, 'broadcast')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const hasMedia = Boolean(
            (Array.isArray(msg.photo) && msg.photo.length > 0) ||
              msg.video ||
              msg.document ||
              msg.audio ||
              msg.voice ||
              msg.sticker ||
              msg.animation ||
              msg.video_note
          );
          if (!text && !hasMedia) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً متن، عکس، ویدیو، فایل، ویس یا استیکر مورد نظر خود را ارسال کنید:',
              { inline_keyboard: [[{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }]] }
            );
            return;
          }
          const prevDraft = JSON.parse(state.payload_json || '{}') as Partial<BroadcastDraftState>;
          const draft: BroadcastDraftState = {
            fromChatId: chatId,
            sourceMessageId: msg.message_id,
            pinMessage: Boolean(prevDraft.pinMessage),
            buttonText: prevDraft.buttonText ?? null,
            buttonUrl: prevDraft.buttonUrl ?? null,
          };
          await setBotState(
            env.DB,
            telegramId,
            'admin_broadcast_preview',
            draft as unknown as Record<string, unknown>
          );
          await tgCallQuiet(env, 'copyMessage', {
            chat_id: chatId,
            from_chat_id: chatId,
            message_id: msg.message_id,
          });
          await tgSendMessage(
            env,
            chatId,
            buildBroadcastPreviewText(draft),
            buildBroadcastPreviewMarkup(draft)
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_broadcast_button') {
          if (!hasAdminPermission(adminAccess, 'broadcast')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as BroadcastDraftState;
          const parsedBtn = parseBroadcastButtonInput(text);
          if (!parsedBtn.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(parsedBtn.error)}`, {
              inline_keyboard: [[{ text: '❌ انصراف', callback_data: 'admin_broadcast_cancel' }]],
            });
            return;
          }
          if (parsedBtn.clear) {
            draft.buttonText = null;
            draft.buttonUrl = null;
          } else {
            draft.buttonText = parsedBtn.text ?? null;
            draft.buttonUrl = parsedBtn.url ?? null;
          }
          await setBotState(
            env.DB,
            telegramId,
            'admin_broadcast_preview',
            draft as unknown as Record<string, unknown>
          );
          await tgSendMessage(
            env,
            chatId,
            buildBroadcastPreviewText(draft),
            buildBroadcastPreviewMarkup(draft)
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_new_admin') {
          if (!adminAccess.isSuperAdmin) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }

          let targetId = 0;
          let targetName = '';
          const forwardedSender = msg.forward_from || msg.forward_origin?.sender_user || null;
          if (forwardedSender?.id && Number.isSafeInteger(forwardedSender.id) && forwardedSender.id > 0) {
            targetId = forwardedSender.id;
            targetName =
              [forwardedSender.first_name, forwardedSender.last_name].filter(Boolean).join(' ').trim() ||
              forwardedSender.username ||
              `Admin ${targetId}`;
          } else if (/^\d{4,20}$/.test(text.trim())) {
            targetId = Number(text.trim());
            const existingTarget = await env.DB.prepare(
              'SELECT first_name, last_name, username FROM users WHERE telegram_id = ? LIMIT 1'
            )
              .bind(targetId)
              .first<{ first_name: string; last_name: string | null; username: string | null }>();
            targetName = existingTarget
              ? [existingTarget.first_name, existingTarget.last_name].filter(Boolean).join(' ').trim() ||
                existingTarget.username ||
                `Admin ${targetId}`
              : `Admin ${targetId}`;
          }

          if (!targetId) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً یک شناسه عددی معتبر ارسال کنید یا پیامی از کاربر مورد نظر فوروارد نمایید:',
              buildCancelStateInlineMarkup()
            );
            return;
          }

          await clearBotState(env.DB, telegramId);
          await upsertBotAdmin(env.DB, targetId, targetName, telegramId, []);
          const detailView = await buildAdminAdminDetailView(env, targetId);
          if (detailView) {
            await tgSendMessage(env, chatId, detailView.text, detailView.replyMarkup);
          }
          return;
        }

        if (state.state_type === 'admin_awaiting_promo_input') {
          if (!hasAdminPermission(adminAccess, 'licenses')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const parsed = parsePromoCreationInput(text);
          if (!parsed.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(parsed.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          const created = await createPromoCode(env.DB, parsed.value, telegramId);
          if (!created.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(created.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          await clearBotState(env.DB, telegramId);
          await tgSendMessage(
            env,
            chatId,
            `✅ <b>کد تخفیف با موفقیت ایجاد شد!</b>\n\n` +
              `🏷 کد: <code>${escapeHtml(created.promo.code)}</code>\n` +
              `💸 تخفیف: <b>${created.promo.discount_percent}%</b>\n` +
              `👥 سقف استفاده: <b>${created.promo.max_uses}</b>\n` +
              `📅 اعتبار تا: <code>${escapeHtml(created.promo.expires_at.slice(0, 10))}</code>`,
            {
              inline_keyboard: [
                [{ text: '🎟 بازگشت به کد تخفیف و لایسنس', callback_data: 'adm_licenses_menu' }],
                [{ text: '🔙 پنل مدیریت', callback_data: 'adm_panel_home' }],
              ],
            }
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_license_params') {
          if (!hasAdminPermission(adminAccess, 'licenses')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as { planTier?: 'pro' | 'flow_plus' };
          const planTier: 'pro' | 'flow_plus' =
            payload.planTier === 'flow_plus' ? 'flow_plus' : 'pro';
          const parsed = parseLicenseParamsInput(text);
          if (!parsed.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(parsed.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          await clearBotState(env.DB, telegramId);
          const keys = await createLicenseKeys(env.DB, {
            planTier,
            durationDays: parsed.durationDays,
            quantity: parsed.quantity,
            createdBy: telegramId,
          });
          const keyLines = keys.map((k, idx) => `${idx + 1}. <code>${escapeHtml(k.license_key)}</code>`);
          const sendButtons = keys.slice(0, 5).map((k) => [
            {
              text: `📤 ارسال مستقیم لایسنس ${k.license_key} به کاربر`,
              callback_data: `adm_lic_send_${k.license_key}`,
            },
          ]);

          await tgSendMessage(
            env,
            chatId,
            `✅ <b>${keys.length} کد لایسنس جدید صادر شد!</b>\n\n` +
              `💎 پلن: <b>${planTier === 'flow_plus' ? 'Sentra Flow+' : 'Sentra Pro'}</b>\n` +
              `⏳ اعتبار: <b>${parsed.durationDays} روز</b>\n\n` +
              `${keyLines.join('\n')}\n\n` +
              `برای ارسال مستقیم هر کد به یک کاربر، روی دکمه آن کلیک کنید:`,
            {
              inline_keyboard: [
                ...sendButtons,
                [{ text: '🎟 بازگشت به کد تخفیف و لایسنس', callback_data: 'adm_licenses_menu' }],
              ],
            }
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_license_target') {
          if (!hasAdminPermission(adminAccess, 'licenses')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as { licenseKey?: string };
          const licenseKey = (payload.licenseKey || '').trim().toUpperCase();
          if (!/^\d{4,20}$/.test(text.trim())) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً شناسه عددی تلگرام کاربر مقصد را به صورت عدد وارد کنید:',
              buildCancelStateInlineMarkup()
            );
            return;
          }
          const targetTgId = Number(text.trim());
          await clearBotState(env.DB, telegramId);

          const sent = await tgSendMessage(
            env,
            targetTgId,
            `🎁 <b>کد لایسنس اشتراک SentraVPN برای شما ارسال شد!</b>\n\n` +
              `🔑 کد لایسنس شما:\n<code>${escapeHtml(licenseKey)}</code>\n\n` +
              `برای فعال‌سازی، وارد بخش «💎 ارتقای اشتراک» شده و روی «🔑 فعال‌سازی کد لایسنس» بزنید یا دستور زیر را ارسال کنید:\n` +
              `<code>/redeem ${escapeHtml(licenseKey)}</code>`
          );

          await tgSendMessage(
            env,
            chatId,
            sent
              ? `✅ کد لایسنس <code>${escapeHtml(licenseKey)}</code> با موفقیت برای کاربر <code>${targetTgId}</code> ارسال شد.`
              : `⚠️ ارسال پیام به کاربر <code>${targetTgId}</code> ناموفق بود (ممکن است کاربر ربات را استارت نکرده باشد).`,
            {
              inline_keyboard: [
                [{ text: '🎟 بازگشت به کد تخفیف و لایسنس', callback_data: 'adm_licenses_menu' }],
                [{ text: '🔙 پنل مدیریت', callback_data: 'adm_panel_home' }],
              ],
            }
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_sub_custom') {
          if (!hasAdminPermission(adminAccess, 'users')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as { subId?: number };
          const subId = Number(payload.subId || 0);
          const parsed = parseCustomSubGrantInput(text);
          if (!parsed.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(parsed.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          await clearBotState(env.DB, telegramId);
          const current = await env.DB.prepare(
            'SELECT expires_at, traffic_limit_bytes, special_quota_bytes FROM subscriptions WHERE id = ? LIMIT 1'
          )
            .bind(subId)
            .first<{
              expires_at: string;
              traffic_limit_bytes: number;
              special_quota_bytes?: number;
            }>();
          if (!current) {
            await tgSendMessage(env, chatId, '❌ اشتراک مورد نظر یافت نشد.');
            return;
          }
          const baseMs = Math.max(Date.now(), Date.parse(current.expires_at) || Date.now());
          const nextExpires =
            parsed.addDays > 0
              ? new Date(baseMs + parsed.addDays * 24 * 60 * 60 * 1000).toISOString()
              : current.expires_at;
          const addBytes = Math.round(parsed.addGb * GIB_BYTES);
          const nextLimit = Number(current.traffic_limit_bytes || 0) + addBytes;
          const nextSpecial = Number(current.special_quota_bytes || 0) + addBytes;

          await env.DB.prepare(
            `UPDATE subscriptions
             SET expires_at = ?,
                 traffic_limit_bytes = ?,
                 quota_bytes = CASE WHEN COALESCE(quota_bytes, 0) > 0 THEN quota_bytes + ? ELSE 0 END,
                 special_quota_bytes = ?,
                 quota_warned_at = NULL,
                 quota_exceeded_warned_at = NULL,
                 status = 'active',
                 account_rev = COALESCE(account_rev, 1) + 1,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = ?`
          )
            .bind(nextExpires, nextLimit, addBytes, nextSpecial, subId)
            .run();

          const ownerRow = await env.DB
            .prepare('SELECT user_id, connect_code FROM subscriptions WHERE id = ? LIMIT 1')
            .bind(subId)
            .first<{ user_id: number; connect_code: string | null }>();
          if (ownerRow) {
            await tryProvisionCoreAccount(env, {
              userId: ownerRow.user_id,
              subscriptionId: subId,
              connectCode: ownerRow.connect_code,
              dataLimitBytes: nextLimit,
              expiresAtIso: nextExpires,
            });
          }

          await notifyUserAboutSubChange(
            env,
            subId,
            `🎁 <b>تمدید / افزایش حجم اشتراک</b>\n\n` +
              (parsed.addDays > 0 ? `⏳ زمان اضافه‌شده: <b>+${parsed.addDays} روز</b>\n` : '') +
              (parsed.addGb > 0 ? `📦 حجم اضافه‌شده: <b>+${parsed.addGb} گیگابایت</b>\n` : '') +
              `📅 تاریخ انقضای جدید: <code>${escapeHtml(nextExpires.slice(0, 10))}</code>`
          );

          const view = await buildAdminSubscriptionDetailView(env, subId);
          if (view) {
            await tgSendMessage(env, chatId, view.text, view.replyMarkup);
          }
          return;
        }

        if (state.state_type === 'admin_awaiting_outbound') {
          if (!hasAdminPermission(adminAccess, 'outbounds')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as {
            allocation?: string;
            bypassConditions?: boolean;
          };
          await clearBotState(env.DB, telegramId);
          await handleAdminOutboundSubmission(
            env,
            chatId,
            text,
            payload.allocation || 'auto',
            Boolean(payload.bypassConditions)
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_support_reply') {
          const payload = JSON.parse(state.payload_json || '{}') as {
            targetUserId?: number;
            userMessageId?: number | null;
          };
          const largestPhoto =
            Array.isArray(msg.photo) && msg.photo.length > 0
              ? msg.photo[msg.photo.length - 1]
              : null;
          const attachedDoc = msg.document || null;
          if (!text && !largestPhoto && !attachedDoc) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً متن، تصویر یا فایل پاسخ خود را ارسال کنید:',
              buildCancelStateInlineMarkup()
            );
            return;
          }
          await clearBotState(env.DB, telegramId);
          if (payload.targetUserId) {
            const delivered = await deliverAdminSupportReply(env, {
              targetUserId: Number(payload.targetUserId),
              replyToUserMessageId: payload.userMessageId ?? null,
              text,
              largestPhoto,
              attachedDoc,
            });
            await tgSendMessage(
              env,
              chatId,
              delivered
                ? '✅ پاسخ برای کاربر ارسال شد'
                : '⚠️ ارسال پاسخ به کاربر ناموفق بود (ممکن است کاربر ربات را مسدود کرده باشد).'
            );
          }
          return;
        }

        if (state.state_type === 'admin_awaiting_sub_source') {
          if (!hasAdminPermission(adminAccess, 'outbounds')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as {
            category?: string;
            bypassConditions?: boolean;
          };
          await clearBotState(env.DB, telegramId);
          const category = VALID_SUB_SOURCE_CATEGORIES.includes(
            payload.category as SubSourceCategory
          )
            ? (payload.category as SubSourceCategory)
            : 'web_browsing';
          await handleAdminSubSourceSubmission(
            env,
            chatId,
            text,
            category,
            Boolean(payload.bypassConditions)
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_sub_lookup') {
          if (!hasAdminPermission(adminAccess, 'users')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          await clearBotState(env.DB, telegramId);
          const foundSubId = await findSubscriptionForAdmin(env.DB, text);
          if (!foundSubId) {
            await tgSendMessage(
              env,
              chatId,
              '❌ هیچ سابسکریپشنی با این مشخصات یافت نشد.',
              buildAdminPanelHomeView(adminAccess).replyMarkup
            );
            return;
          }
          const view = await buildAdminSubscriptionDetailView(env, foundSubId);
          if (view) {
            await tgSendMessage(env, chatId, view.text, view.replyMarkup);
          }
          return;
        }

        if (state.state_type === 'admin_awaiting_release_file') {
          if (!adminAccess.isSuperAdmin) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const payload = JSON.parse(state.payload_json || '{}') as { platform?: string };
          const platform: 'android' | 'windows' =
            payload.platform === 'windows' ? 'windows' : 'android';
          const doc = msg.document;
          if (!doc?.file_id) {
            await tgSendMessage(
              env,
              chatId,
              '❌ لطفاً فایل نصبی (به‌صورت Document مثل APK، EXE یا ZIP) را ارسال یا فوروارد کنید:',
              buildCancelStateInlineMarkup()
            );
            return;
          }
          await clearBotState(env.DB, telegramId);

          const saved = await saveTelegramReleaseFile(env, {
            platform,
            fileId: doc.file_id,
            fileName: doc.file_name,
            captionOrText: text,
          });

          await tgSendMessage(
            env,
            chatId,
            `✅ <b>فایل نسخه جدید در سرور تلگرام کش شد</b>\n\n` +
              `🖥 پلتفرم: <b>${saved.platform === 'android' ? 'اندروید (Android)' : 'ویندوز (Windows)'}</b>\n` +
              `🔹 نسخه: <code>${escapeHtml(saved.version)}</code>\n` +
              `📄 فایل: <code>${escapeHtml(saved.fileName)}</code>\n` +
              `🆔 Telegram file_id: <code>${escapeHtml(doc.file_id.slice(0, 32))}...</code>`,
            (await buildAdminPanelHomeViewWithFlags(env, adminAccess)).replyMarkup
          );
          return;
        }

        if (state.state_type === 'admin_awaiting_wg_node') {
          if (!hasAdminPermission(adminAccess, 'outbounds')) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const parsed = parseWgNodeAdminInput(text);
          if (!parsed.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(parsed.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          const savedNode = await addWgGamingNode(env.DB, parsed.value);
          if (!savedNode.ok) {
            await tgSendMessage(env, chatId, `❌ ${escapeHtml(savedNode.error)}`, buildCancelStateInlineMarkup());
            return;
          }
          await invalidateNodesCache(env.DB, env.SENTRA_KV, env.PUBLIC_BASE_URL || null, env);
          await flushNodeAndSubCachesUpstash(env);
          await clearBotState(env.DB, telegramId);
          const view = await buildAdminWgNodesView(env, adminAccess);
          await tgSendMessage(
            env,
            chatId,
            `✅ <b>نود وایرگارد گیمینگ جدید ثبت شد!</b>\n` +
              `🛰 <b>#${savedNode.node.id} ${escapeHtml(savedNode.node.name)}</b> [${escapeHtml(savedNode.node.region)}]\n` +
              `🌐 <code>${escapeHtml(savedNode.node.endpoint)}</code> | MTU: <code>${savedNode.node.mtu}</code>\n\n` +
              view.text,
            view.replyMarkup
          );
          return;
        }

        if (state.state_type === 'awaiting_panel_name') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as { panelType?: string };
          if (!isCorePanelType(draft.panelType)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ نوع پنل نامعتبر است.');
            return;
          }
          const cleanName = sanitizeTelegramText(text, 64).trim();
          if (Array.from(cleanName).length < 2) {
            await tgSendMessage(
              env,
              chatId,
              '❌ نام پنل باید حداقل ۲ کاراکتر باشد. لطفاً نام نمایشی کوتاه ارسال کنید:',
              buildCorePanelCancelMarkup()
            );
            return;
          }
          await setBotState(env.DB, telegramId, 'awaiting_panel_url', {
            panelType: draft.panelType,
            name: cleanName,
          });
          await tgSendMessage(
            env,
            chatId,
            `🌐 <b>نام پنل:</b> <b>${escapeHtml(cleanName)}</b>\n\n` +
              `🔗 آدرس اصلی پنل را همراه با پورت ارسال کنید (مثلاً: <code>https://sub.domain.com:2053</code>)\n` +
              `💡 <i>بدون پسوندهایی مثل <code>/dashboard</code> یا <code>/login</code> (در صورت وجود به صورت خودکار پاک می‌شوند).</i>`,
            buildCorePanelCancelMarkup()
          );
          return;
        }

        if (state.state_type === 'awaiting_panel_url') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as {
            panelType?: string;
            name?: string;
          };
          if (!isCorePanelType(draft.panelType) || !draft.name) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          const normalized = normalizeCorePanelBaseUrl(text);
          if (!normalized.ok) {
            await tgSendMessage(
              env,
              chatId,
              `❌ ${escapeHtml(normalized.error)}\nلطفاً آدرس اصلی پنل را با <code>http://</code> یا <code>https://</code> همراه با پورت ارسال کنید (مثلاً <code>https://sub.domain.com:2053</code>):`,
              buildCorePanelCancelMarkup()
            );
            return;
          }

          const rawCleaned = text.trim().replace(/^`+|`+$/g, '').trim().replace(/\/+$/, '');
          const normalizedNote =
            rawCleaned !== normalized.baseUrl
              ? `✅ آدرس پنل نرمال‌سازی شد: <code>${escapeHtml(normalized.baseUrl)}</code>\n\n`
              : '';

          if (draft.panelType === 'hiddify') {
            await setBotState(env.DB, telegramId, 'awaiting_panel_api_key', {
              panelType: draft.panelType,
              name: draft.name,
              baseUrl: normalized.baseUrl,
            });
            await tgSendMessage(
              env,
              chatId,
              `${normalizedNote}🔑 کلید API پنل هیدیفای (Hiddify-API-Key) را وارد کنید:`,
              buildCorePanelCancelMarkup()
            );
            return;
          }

          await setBotState(env.DB, telegramId, 'awaiting_panel_username', {
            panelType: draft.panelType,
            name: draft.name,
            baseUrl: normalized.baseUrl,
          });
          await tgSendMessage(
            env,
            chatId,
            `${normalizedNote}👤 نام کاربری (Username) ادمین پنل را وارد کنید:`,
            buildCorePanelCancelMarkup()
          );
          return;
        }

        if (state.state_type === 'awaiting_panel_api_key') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as {
            panelType?: string;
            name?: string;
            baseUrl?: string;
          };
          if (draft.panelType !== 'hiddify' || !draft.name || !draft.baseUrl) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          await tgDeleteMessage(env, chatId, msg.message_id);
          const apiKey = text.replace(/^`+|`+$/g, '').trim();
          if (!apiKey || apiKey.length < 4 || /[\r\n]/.test(apiKey)) {
            await tgSendMessage(
              env,
              chatId,
              '❌ کلید Hiddify-API-Key نامعتبر است. لطفاً مقدار کامل کلید API را ارسال کنید:',
              buildCorePanelCancelMarkup()
            );
            return;
          }
          await verifyAndSaveWizardCorePanel(env, {
            chatId,
            telegramId,
            panelType: 'hiddify',
            name: draft.name,
            baseUrl: draft.baseUrl,
            username: null,
            secret: apiKey,
            inboundId: 1,
          });
          return;
        }

        if (state.state_type === 'awaiting_panel_username') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as {
            panelType?: string;
            name?: string;
            baseUrl?: string;
            inboundId?: number;
          };
          if (!isCorePanelType(draft.panelType) || draft.panelType === 'hiddify' || !draft.name || !draft.baseUrl) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }
          const username = text.trim();
          if (!username || /[\r\n]/.test(username)) {
            await tgSendMessage(
              env,
              chatId,
              '❌ نام کاربری نمی‌تواند خالی یا چندخطی باشد. لطفاً نام کاربری ادمین پنل را وارد کنید:',
              buildCorePanelCancelMarkup()
            );
            return;
          }
          await setBotState(env.DB, telegramId, 'awaiting_panel_password', {
            panelType: draft.panelType,
            name: draft.name,
            baseUrl: draft.baseUrl,
            username,
            ...(typeof draft.inboundId === 'number' ? { inboundId: draft.inboundId } : {}),
          });
          await tgSendMessage(
            env,
            chatId,
            '🔑 رمز عبور (Password) ادمین پنل را وارد کنید:',
            buildCorePanelCancelMarkup()
          );
          return;
        }

        if (state.state_type === 'awaiting_panel_password') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as {
            panelType?: string;
            name?: string;
            baseUrl?: string;
            username?: string;
            inboundId?: number;
          };
          if (
            !isCorePanelType(draft.panelType) ||
            draft.panelType === 'hiddify' ||
            !draft.name ||
            !draft.baseUrl ||
            !draft.username
          ) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }

          await tgDeleteMessage(env, chatId, msg.message_id);

          // Preserve exact password string (including colons, symbols, or edge spaces) without trimming
          const password = typeof msg.text === 'string' ? msg.text : '';
          if (!password || /[\r\n]/.test(password)) {
            await tgSendMessage(
              env,
              chatId,
              '❌ رمز عبور نمی‌تواند خالی یا چندخطی باشد. لطفاً رمز عبور صحیح را وارد کنید:',
              buildCorePanelCancelMarkup()
            );
            return;
          }

          if (draft.panelType === '3xui' && typeof draft.inboundId !== 'number') {
            await setBotState(env.DB, telegramId, 'awaiting_panel_inbound_id', {
              panelType: '3xui',
              name: draft.name,
              baseUrl: draft.baseUrl,
              username: draft.username,
              password,
            });
            await tgSendMessage(
              env,
              chatId,
              '🔢 شماره Inbound ID را وارد کنید (یا روی دکمه پیش‌فرض بزنید):',
              buildCorePanelInboundMarkup()
            );
            return;
          }

          await verifyAndSaveWizardCorePanel(env, {
            chatId,
            telegramId,
            panelType: draft.panelType,
            name: draft.name,
            baseUrl: draft.baseUrl,
            username: draft.username,
            secret: password,
            inboundId: typeof draft.inboundId === 'number' ? draft.inboundId : 1,
          });
          return;
        }

        if (state.state_type === 'awaiting_panel_inbound_id') {
          if (!isEnvSuperAdmin(env, telegramId)) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
            return;
          }
          const draft = JSON.parse(state.payload_json || '{}') as {
            panelType?: string;
            name?: string;
            baseUrl?: string;
            username?: string;
            password?: string;
          };
          if (
            draft.panelType !== '3xui' ||
            !draft.name ||
            !draft.baseUrl ||
            !draft.username ||
            !draft.password
          ) {
            await clearBotState(env.DB, telegramId);
            await tgSendMessage(env, chatId, '❌ وضعیت گفتگو منقضی شد. لطفاً دوباره شروع کنید.');
            return;
          }

          const rawId = text.trim();
          if (!/^\d+$/.test(rawId)) {
            await tgSendMessage(
              env,
              chatId,
              '❌ شناسه Inbound باید یک عدد صحیح بزرگ‌تر از صفر باشد. لطفاً شماره Inbound ID را وارد کنید یا از پیش‌فرض استفاده کنید:',
              buildCorePanelInboundMarkup()
            );
            return;
          }
          const inboundId = Number(rawId);
          if (!Number.isSafeInteger(inboundId) || inboundId < 1 || inboundId > 999999) {
            await tgSendMessage(
              env,
              chatId,
              '❌ شناسه Inbound باید عددی بین ۱ تا ۹۹۹۹۹۹ باشد:',
              buildCorePanelInboundMarkup()
            );
            return;
          }

          await verifyAndSaveWizardCorePanel(env, {
            chatId,
            telegramId,
            panelType: '3xui',
            name: draft.name,
            baseUrl: draft.baseUrl,
            username: draft.username,
            secret: draft.password,
            inboundId,
          });
          return;
        }
      }
    }

    // Auto-capture APK / EXE / Windows ZIP files forwarded or uploaded directly by Super Admin in private chat
    if (adminAccess.isSuperAdmin && msg.document && !menuAction && !text.startsWith('/')) {
      const detected = detectReleaseBinary(msg.document, text);
      if (detected) {
        if (state) {
          await clearBotState(env.DB, telegramId);
        }
        const saved = await saveTelegramReleaseFile(env, {
          platform: detected.platform,
          fileId: msg.document.file_id,
          fileName: detected.fileName,
          versionHint: detected.version,
          captionOrText: text,
        });
        await tgSendMessage(
          env,
          chatId,
          `✅ <b>فایل نسخه جدید در سرور تلگرام کش شد</b>\n\n` +
            `🖥 پلتفرم: <b>${saved.platform === 'android' ? 'اندروید (Android)' : 'ویندوز (Windows)'}</b>\n` +
            `🔹 نسخه: <code>${escapeHtml(saved.version)}</code>\n` +
            `📄 فایل: <code>${escapeHtml(saved.fileName)}</code>\n` +
            `🆔 Telegram file_id: <code>${escapeHtml(msg.document.file_id.slice(0, 32))}...</code>\n\n` +
            `⚡️ از این لحظه کاربران در بخش «📥 دانلود اپلیکیشن» این نسخه را مستقیماً از سرور تلگرام دریافت می‌کنند.`,
          buildAdminPanelHomeView(adminAccess).replyMarkup
        );
        return;
      }
    }

    // Clear stale state when navigating via a recognized menu button
    if (state && (menuAction || text.startsWith('/'))) {
      await clearBotState(env.DB, telegramId);
    }

    // --- Route Recognized Menu Actions ---
    switch (menuAction) {
      case 'back': {
        const cleanupText = isRegistered
          ? `👋 خوش آمدید <b>${escapeHtml(existing!.user.first_name)}</b>!`
          : `👋 به <b>SentraVPN</b> خوش آمدید!`;
        await tgSendMessage(env, chatId, cleanupText, REMOVE_LEGACY_KEYBOARD_MARKUP);
        const homeMenu = buildUserMenuHomeView(
          existing?.user || null,
          existing?.sub || null,
          isAdmin,
          env
        );
        await tgSendMessage(env, chatId, homeMenu.text, homeMenu.replyMarkup);
        return;
      }

      case 'auth': {
        const authView = buildUnlinkedAccountAuthView();
        await tgSendMessage(env, chatId, authView.text, authView.replyMarkup);
        return;
      }

      case 'account':
      case 'get_sub': {
        if (!existing || !existing.sub || !isUnifiedRegisteredAccount(existing.user)) {
          const authView = buildUnlinkedAccountAuthView();
          await tgSendMessage(env, chatId, authView.text, authView.replyMarkup);
          return;
        }
        const view = await buildUserAccountView(env, existing.user, existing.sub);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'invite_friends': {
        const ensured = await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const view = await buildUserReferralView(env, ensured.user);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'ios_menu': {
        const { sub } = await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        if (!isActivePaidSubscription(sub)) {
          const freeView = buildFreeConnectGuideView(env, sub.connect_code, from.id);
          await tgSendMessage(
            env,
            chatId,
            `🔒 بخش اتصال اختصاصی آیفون ویژه کاربران دارای اشتراک فعال <b>${UNIFIED_PRO_LABEL_FA}</b> است.\n\n` +
              freeView.text,
            freeView.replyMarkup
          );
          return;
        }
        const view = await buildPaidIosConnectGuideView(env, sub);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'upgrade': {
        const { sub } = await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const view = buildUserUpgradeView(sub);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'redeem_license': {
        const ensured = existing?.user
          ? existing
          : await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const inlineKey = text.replace(/^\/redeem(?:@[A-Za-z0-9_]+)?\s*/i, '').trim();
        if (text.startsWith('/redeem') && inlineKey) {
          const redeemed = await redeemLicenseKeyAtomic(env.DB, inlineKey, ensured.user.id);
          if (!redeemed.ok) {
            await tgSendMessage(
              env,
              chatId,
              `❌ <b>فعال‌سازی لایسنس ناموفق:</b>\n${escapeHtml(redeemed.error)}`,
              buildBackToMainInlineMarkup()
            );
            return;
          }
          await tryProvisionCoreAccount(env, {
            userId: ensured.user.id,
            subscriptionId: ensured.sub?.id ?? null,
            connectCode: ensured.sub?.connect_code ?? null,
            dataLimitBytes: 500 * GIB_BYTES,
            expiresAtIso: redeemed.expiresAt,
          });
          const needsAppCreds = !ensured.user.username || !ensured.user.password_hash;
          if (needsAppCreds) {
            await setBotState(env.DB, telegramId, 'paid_cred_username');
          }
          await tgSendMessage(
            env,
            chatId,
            `🎉 <b>کد لایسنس با موفقیت فعال شد!</b>\n\n` +
              `🔑 کد: <code>${escapeHtml(redeemed.license.license_key)}</code>\n` +
              `💎 پلن فعال‌شده: <b>${escapeHtml(redeemed.planLabel)}</b>\n` +
              `⏳ مدت اضافه‌شده: <b>${redeemed.license.duration_days} روز</b>\n` +
              `📅 تاریخ انقضای جدید: <code>${escapeHtml(redeemed.expiresAt.slice(0, 10))}</code>` +
              (needsAppCreds
                ? `\n\n🔐 <b>مرحله ۱ از ۳ — تنظیم نام کاربری اپلیکیشن:</b>\nبرای ورود به اپلیکیشن SentraVPN، لطفاً همین حالا <b>نام کاربری</b> دلخواه خود را ارسال کنید (۳ تا ۲۴ کاراکتر انگلیسی، عدد یا <code>_</code>):`
                : ''),
            needsAppCreds ? buildCancelStateInlineMarkup() : buildBackToMainInlineMarkup()
          );
          return;
        }

        await setBotState(env.DB, telegramId, 'user_awaiting_license_key');
        await tgSendMessage(
          env,
          chatId,
          '🎁 <b>فعال‌سازی کد لایسنس</b>\n\nلطفاً کد لایسنس خود را به فرمت <code>SENTRA-XXXX-XXXX</code> وارد و ارسال کنید:',
          buildCancelStateInlineMarkup()
        );
        return;
      }

      case 'donate_outbound': {
        await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const view = buildUserDonateMenuView();
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'guide': {
        const view = buildUserGuideView('overview');
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'download_app': {
        const view = await buildUserDownloadAppView(env);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'support': {
        const { user } = await ensureTelegramUserAndSubscription(env.DB, from, envAdmin);
        const view = await buildUserSupportView(env, user);
        await tgSendMessage(env, chatId, view.text, view.replyMarkup);
        return;
      }

      case 'admin': {
        if (!isAdmin) {
          await tgSendMessage(env, chatId, '⛔ دسترسی غیرمجاز');
          return;
        }
        const panel = await buildAdminPanelHomeViewWithFlags(env, adminAccess);
        await tgSendMessage(env, chatId, panel.text, panel.replyMarkup);
        return;
      }

      default: {
        const largestPhoto =
          Array.isArray(msg.photo) && msg.photo.length > 0
            ? msg.photo[msg.photo.length - 1]
            : null;
        const attachedDoc = msg.document || null;
        const hasPayload = Boolean(text || largestPhoto || attachedDoc);

        // Route follow-up private messages into an active dedicated support topic
        // (or when the user directly replies to a support reply in private chat)
        if (hasPayload && !text.startsWith('/')) {
          const repliedToSupport = Boolean(
            msg.reply_to_message &&
              ((msg.reply_to_message.text || msg.reply_to_message.caption || '').includes(
                'پاسخ تیم پشتیبانی SentraVPN'
              ))
          );
          const openSession = await getOpenSupportSessionByUser(env.DB, telegramId);
          if (openSession && (openSession.topic_thread_id || repliedToSupport)) {
            const fullName =
              [from.first_name, from.last_name].filter(Boolean).join(' ').trim() ||
              existing?.user.first_name ||
              'کاربر';
            const username = from.username || existing?.user.username || null;
            const effectiveBody =
              text ||
              (largestPhoto
                ? '[تصویر پیوست‌شده توسط کاربر]'
                : `[فایل پیوست‌شده: ${attachedDoc?.file_name || 'document'}]`);

            await forwardUserSupportMessageToGroup(env, {
              telegramId,
              userMessageId: msg.message_id,
              fullName,
              username,
              effectiveBody,
              largestPhoto,
              attachedDoc,
            });
            await tgSendMessage(
              env,
              chatId,
              '✅ پیام شما به تیم پشتیبانی ارسال شد. پاسخ به محض بررسی همینجا ارسال می‌شود.'
            );
            return;
          }
        }

        const quickMenu = buildUserMenuHomeView(
          existing?.user || null,
          existing?.sub || null,
          isAdmin,
          env
        );
        await tgSendMessage(
          env,
          chatId,
          'از دکمه‌های منوی زیر برای ادامه استفاده کنید:',
          quickMenu.replyMarkup
        );
      }
    }
  } catch (err) {
    const errMsg = err instanceof Error ? err.message : String(err);
    console.error('[Sentra Message Handler Error]', {
      telegram_id: telegramId,
      text_length: text.length,
      error: errMsg,
      err,
    });
    await dispatchErrorAlert(
      env,
      ctx,
      `telegramWebhook.ts (message handler, uid=${telegramId})`,
      err
    );
    const showDetail = envAdmin || (await resolveIsAdmin(env, telegramId));
    await tgSendMessage(
      env,
      chatId,
      showDetail
        ? `⚠️ <b>خطای پنل مدیریت:</b>\n<code>${escapeHtml(safeTruncate(errMsg, 350))}</code>`
        : '⚠️ خطایی در پردازش پیام شما رخ داد. لطفاً لحظاتی دیگر دوباره تلاش کنید یا /start را ارسال نمایید.'
    );
  }
}

async function handleChannelReleasePost(env: Env, post: TelegramMessage): Promise<void> {
  const configuredChannelId = (env.RELEASES_CHANNEL_ID || '').trim();
  if (!configuredChannelId) return;
  if (String(post.chat.id) !== configuredChannelId) return;
  if (!post.document?.file_id) return;

  const caption = (post.caption || post.text || '').trim();
  const detected = detectReleaseBinary(post.document, caption);
  if (!detected) return;

  await saveTelegramReleaseFile(env, {
    platform: detected.platform,
    fileId: post.document.file_id,
    fileName: detected.fileName,
    versionHint: detected.version,
    captionOrText: caption,
  });
}

/**
 * Cloudflare Worker Webhook Handler for POST /api/v1/telegram/webhook.
 * Enforces X-Telegram-Bot-Api-Secret-Token verification when TELEGRAM_WEBHOOK_SECRET is configured.
 */
export async function handleTelegramWebhook(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  if (env.TELEGRAM_WEBHOOK_SECRET) {
    const incomingSecret = request.headers.get('X-Telegram-Bot-Api-Secret-Token') || '';
    const valid = await constantTimeEquals(incomingSecret, env.TELEGRAM_WEBHOOK_SECRET);
    if (!valid) {
      return new Response(JSON.stringify({ ok: false, error: 'Unauthorized webhook secret' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      });
    }
  }

  let update: TelegramUpdate;
  try {
    update = (await request.json()) as TelegramUpdate;
  } catch {
    return new Response(JSON.stringify({ ok: false, error: 'Invalid JSON update' }), {
      status: 400,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  activeWebhookEnv = env;
  try {
    if (update.callback_query) {
      await handleCallbackQuery(env, update.callback_query, ctx);
    } else if (update.message) {
      await handleTextMessage(env, update.message, ctx);
    } else if (update.channel_post) {
      await handleChannelReleasePost(env, update.channel_post);
    } else if (update.edited_channel_post) {
      await handleChannelReleasePost(env, update.edited_channel_post);
    }
  } catch (err) {
    console.error('[Sentra Webhook Error]', err);
    await dispatchErrorAlert(env, ctx, 'telegramWebhook.ts (webhook root)', err);
    const fallbackChatId =
      update.message?.chat.id ||
      update.callback_query?.message?.chat.id ||
      update.callback_query?.from.id;
    const isGroup =
      update.message?.chat.type === 'group' || update.message?.chat.type === 'supergroup';
    if (fallbackChatId && !isGroup) {
      await tgSendMessage(
        env,
        fallbackChatId,
        '⚠️ خطایی در پردازش درخواست شما رخ داد. لطفاً لحظاتی دیگر دوباره تلاش کنید.'
      );
    }
  }

  // Always return 200 OK to Telegram only AFTER all awaited replies complete
  return new Response(JSON.stringify({ ok: true }), {
    status: 200,
    headers: { 'Content-Type': 'application/json' },
  });
}
