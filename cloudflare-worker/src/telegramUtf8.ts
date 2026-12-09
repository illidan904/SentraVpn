const UNPAIRED_SURROGATE_RE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
// Strip Unicode replacement chars (U+FFFD) and invalid ASCII control bytes while preserving \t, \n, \r
// eslint-disable-next-line no-control-regex
const UNSAFE_CONTROL_OR_REPLACEMENT_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFD]/g;

/**
 * Strips unpaired UTF-16 surrogates, U+FFFD replacement chars, and unsafe control
 * bytes, then optionally truncates safely by Unicode code points (never splitting
 * surrogate pairs across UTF-16 code unit boundaries).
 */
export function sanitizeTelegramText(
  raw: unknown,
  maxCodePoints?: number,
  fallback = ''
): string {
  const input = raw === null || raw === undefined ? '' : String(raw);
  let clean = input
    .replace(UNPAIRED_SURROGATE_RE, '')
    .replace(UNSAFE_CONTROL_OR_REPLACEMENT_RE, '');

  if (typeof maxCodePoints === 'number' && Number.isFinite(maxCodePoints) && maxCodePoints >= 0) {
    const codePoints = Array.from(clean);
    if (codePoints.length > maxCodePoints) {
      clean = codePoints.slice(0, maxCodePoints).join('');
    }
  }

  // Defense in depth: ensure zero unpaired surrogates remain after any slicing.
  clean = clean.replace(UNPAIRED_SURROGATE_RE, '');

  if (!clean.trim() && fallback) {
    return fallback;
  }

  return clean;
}

/**
 * Truncates text by Unicode code points and appends `…` when clipped,
 * guaranteeing valid UTF-8 and optional fallback text when empty.
 */
export function truncateTelegramText(
  raw: unknown,
  maxCodePoints: number,
  fallback = ''
): string {
  const clean = sanitizeTelegramText(raw);
  if (!clean.trim()) {
    return fallback;
  }
  const limit = Math.max(1, Math.floor(maxCodePoints));
  const codePoints = Array.from(clean);
  if (codePoints.length <= limit) {
    return clean;
  }
  if (limit === 1) {
    return `${codePoints.slice(0, 1).join('')}`.replace(UNPAIRED_SURROGATE_RE, '');
  }
  const truncated = `${codePoints.slice(0, limit - 1).join('')}…`.replace(
    UNPAIRED_SURROGATE_RE,
    ''
  );
  return truncated.trim() ? truncated : fallback;
}

/**
 * Sanitizes every button label inside Telegram `reply_markup.inline_keyboard`
 * and `reply_markup.keyboard` so invalid UTF-8 never reaches Telegram Bot API.
 */
export function sanitizeTelegramReplyMarkup<T extends Record<string, unknown>>(
  replyMarkup: T
): T {
  const copy: Record<string, unknown> = { ...replyMarkup };

  if (Array.isArray(copy.inline_keyboard)) {
    copy.inline_keyboard = copy.inline_keyboard.map((row) => {
      if (!Array.isArray(row)) return row;
      return row.map((btn) => {
        if (!btn || typeof btn !== 'object') return btn;
        const btnObj = btn as Record<string, unknown>;
        return {
          ...btnObj,
          text: sanitizeTelegramText(btnObj.text, undefined, 'Node'),
        };
      });
    });
  }

  if (Array.isArray(copy.keyboard)) {
    copy.keyboard = copy.keyboard.map((row) => {
      if (!Array.isArray(row)) return row;
      return row.map((btn) => {
        if (typeof btn === 'string') {
          return sanitizeTelegramText(btn, undefined, 'Node');
        }
        if (!btn || typeof btn !== 'object') return btn;
        const btnObj = btn as Record<string, unknown>;
        return {
          ...btnObj,
          text: sanitizeTelegramText(btnObj.text, undefined, 'Node'),
        };
      });
    });
  }

  return copy as T;
}

/**
 * Sanitizes outgoing Telegram Bot API JSON payloads (`text`, `caption`, `name`,
 * and `reply_markup` button labels) prior to `JSON.stringify`.
 */
export function sanitizeTelegramPayload<T extends Record<string, unknown>>(
  payload: T,
  method?: string
): T {
  const sanitized: Record<string, unknown> = { ...payload };

  if (typeof sanitized.text === 'string') {
    const maxLen = method === 'answerCallbackQuery' ? 200 : undefined;
    sanitized.text = sanitizeTelegramText(sanitized.text, maxLen);
  }

  if (typeof sanitized.caption === 'string') {
    sanitized.caption = sanitizeTelegramText(sanitized.caption);
  }

  if (typeof sanitized.name === 'string') {
    sanitized.name = sanitizeTelegramText(sanitized.name, 128);
  }

  if (sanitized.reply_markup && typeof sanitized.reply_markup === 'object') {
    sanitized.reply_markup = sanitizeTelegramReplyMarkup(
      sanitized.reply_markup as Record<string, unknown>
    );
  }

  return sanitized as T;
}
