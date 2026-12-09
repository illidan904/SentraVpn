const UNPAIRED_SURROGATE_RE =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
// Strip Unicode replacement chars (U+FFFD), null bytes (\u0000), and invalid ASCII control bytes
// while preserving \t, \n, and \r.
// eslint-disable-next-line no-control-regex
const UNSAFE_CONTROL_OR_REPLACEMENT_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\uFFFD]/g;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: false, ignoreBOM: false });

export const TELEGRAM_BUTTON_MAX_CHARS = 64;
export const TELEGRAM_BUTTON_FALLBACK = 'Button';

/**
 * Strictly normalizes any input into a 100% valid UTF-8 string:
 * 1. Converts input to string, strips unpaired UTF-16 high/low surrogates,
 *    null bytes, unsafe C0 controls, and U+FFFD replacement characters.
 * 2. Re-encodes through TextEncoder/TextDecoder('utf-8', { fatal: false })
 *    and strips any residual replacement chars or unpaired surrogates.
 */
export function sanitizeUtf8(input: unknown): string {
  const raw = input === null || input === undefined ? '' : String(input);
  if (!raw) return '';

  const preCleaned = raw
    .replace(UNPAIRED_SURROGATE_RE, '')
    .replace(UNSAFE_CONTROL_OR_REPLACEMENT_RE, '');

  const roundTripped = utf8Decoder.decode(utf8Encoder.encode(preCleaned));

  return roundTripped
    .replace(UNPAIRED_SURROGATE_RE, '')
    .replace(UNSAFE_CONTROL_OR_REPLACEMENT_RE, '');
}

/**
 * Safely truncates any value by Unicode code points (`Array.from`) after deep
 * UTF-8 sanitization, never splitting UTF-16 surrogate pairs or multi-byte
 * emojis/Persian characters mid-character.
 */
export function safeTruncate(text: unknown, maxChars: number): string {
  const clean = sanitizeUtf8(text);
  if (!Number.isFinite(maxChars)) {
    return clean;
  }
  const limit = Math.max(0, Math.floor(maxChars));
  if (limit === 0) return '';
  const codePoints = Array.from(clean);
  if (codePoints.length <= limit) {
    return clean;
  }
  return codePoints.slice(0, limit).join('').replace(UNPAIRED_SURROGATE_RE, '');
}

/**
 * Sanitizes text into guaranteed valid UTF-8 and optionally truncates safely
 * by Unicode code points, returning `fallback` if the resulting string is empty.
 */
export function sanitizeTelegramText(
  raw: unknown,
  maxCodePoints?: number,
  fallback = ''
): string {
  const clean =
    typeof maxCodePoints === 'number' && Number.isFinite(maxCodePoints) && maxCodePoints >= 0
      ? safeTruncate(raw, maxCodePoints)
      : sanitizeUtf8(raw);

  if (!clean.trim() && fallback) {
    return sanitizeUtf8(fallback);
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
  const clean = sanitizeUtf8(raw);
  if (!clean.trim()) {
    return sanitizeUtf8(fallback);
  }
  const limit = Math.max(1, Math.floor(maxCodePoints));
  const codePoints = Array.from(clean);
  if (codePoints.length <= limit) {
    return clean;
  }
  if (limit === 1) {
    return safeTruncate(clean, 1) || sanitizeUtf8(fallback);
  }
  const truncated = `${codePoints.slice(0, limit - 1).join('')}…`.replace(
    UNPAIRED_SURROGATE_RE,
    ''
  );
  return truncated.trim() ? sanitizeUtf8(truncated) : sanitizeUtf8(fallback);
}

function sanitizeTelegramButtonLabel(rawText: unknown): string {
  const truncated = safeTruncate(rawText, TELEGRAM_BUTTON_MAX_CHARS);
  return truncated.trim() ? truncated : TELEGRAM_BUTTON_FALLBACK;
}

/**
 * Sanitizes every button label inside Telegram `reply_markup.inline_keyboard`
 * and `reply_markup.keyboard`, enforcing valid UTF-8, non-empty fallback ('Button'),
 * and Telegram's 64-character button label limit.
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
          text: sanitizeTelegramButtonLabel(btnObj.text),
        };
      });
    });
  }

  if (Array.isArray(copy.keyboard)) {
    copy.keyboard = copy.keyboard.map((row) => {
      if (!Array.isArray(row)) return row;
      return row.map((btn) => {
        if (typeof btn === 'string') {
          return sanitizeTelegramButtonLabel(btn);
        }
        if (!btn || typeof btn !== 'object') return btn;
        const btnObj = btn as Record<string, unknown>;
        return {
          ...btnObj,
          text: sanitizeTelegramButtonLabel(btnObj.text),
        };
      });
    });
  }

  return copy as T;
}

/**
 * Sanitizes outgoing Telegram Bot API JSON payloads (`text`, `caption`, `name`,
 * `title`, and `reply_markup` button labels) prior to `JSON.stringify`.
 */
export function sanitizeTelegramPayload<T extends Record<string, unknown>>(
  payload: T,
  method?: string
): T {
  const sanitized: Record<string, unknown> = { ...payload };

  if (typeof sanitized.text === 'string') {
    sanitized.text =
      method === 'answerCallbackQuery'
        ? safeTruncate(sanitized.text, 200)
        : sanitizeUtf8(sanitized.text);
  }

  if (typeof sanitized.caption === 'string') {
    sanitized.caption = sanitizeUtf8(sanitized.caption);
  }

  if (typeof sanitized.name === 'string') {
    sanitized.name = safeTruncate(sanitized.name, 128);
  }

  if (typeof sanitized.title === 'string') {
    sanitized.title = safeTruncate(sanitized.title, 128);
  }

  if (sanitized.reply_markup && typeof sanitized.reply_markup === 'object') {
    sanitized.reply_markup = sanitizeTelegramReplyMarkup(
      sanitized.reply_markup as Record<string, unknown>
    );
  } else if (typeof sanitized.reply_markup === 'string') {
    try {
      const parsedMarkup = JSON.parse(sanitized.reply_markup) as unknown;
      if (parsedMarkup && typeof parsedMarkup === 'object' && !Array.isArray(parsedMarkup)) {
        sanitized.reply_markup = JSON.stringify(
          sanitizeTelegramReplyMarkup(parsedMarkup as Record<string, unknown>)
        );
      }
    } catch {
      // Leave unparseable string untouched
    }
  }

  return sanitized as T;
}
