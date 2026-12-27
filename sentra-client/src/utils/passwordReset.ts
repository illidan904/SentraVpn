import type { Language } from '../i18n/translations';

const COMMON_WEAK_PASSWORDS = new Set([
  '12345678',
  '123456789',
  '1234567890',
  '00000000',
  '11111111',
  '87654321',
  'password',
  'password1',
  'password123',
  'pass1234',
  'qwerty123',
  'qwertyuiop',
  'abc12345',
  'abcd1234',
  'a1234567',
  'admin123',
  'sentravpn',
  'sentra123',
  'test1234',
  'user1234',
  'letmein1',
  'iloveyou',
  'welcome1',
  'monkey123',
  'dragon12',
  'master12',
  'sunshine',
  'princess',
  'football',
  'baseball',
]);

/**
 * Converts Persian (`۰-۹`) and Arabic (`٠-٩`) numerals to ASCII `0-9`.
 */
export function normalizeAsciiDigits(raw: string): string {
  return String(raw || '')
    .replace(/[\u06F0-\u06F9]/g, (ch) => String(ch.charCodeAt(0) - 0x06f0))
    .replace(/[\u0660-\u0669]/g, (ch) => String(ch.charCodeAt(0) - 0x0660));
}

export function normalizeConnectCodeInput(raw: string): string {
  return normalizeAsciiDigits(raw).replace(/\D+/g, '').slice(0, 8);
}

export function normalizeOtpCodeInput(raw: string): string {
  return normalizeAsciiDigits(raw).replace(/\D+/g, '').slice(0, 4);
}

export function validateConnectCodeForReset(raw: string, lang: Language): string | null {
  const digits = normalizeConnectCodeInput(raw);
  if (!/^\d{8}$/.test(digits)) {
    return lang === 'fa'
      ? 'کد حساب کاربری باید دقیقاً ۸ رقم عددی باشد.'
      : 'Account connect code must be exactly 8 digits.';
  }
  return null;
}

export function validateResetPasswordStrength(password: string, lang: Language): string | null {
  if (!password || password.trim().length === 0) {
    return lang === 'fa'
      ? 'رمز عبور جدید نمی‌تواند خالی باشد.'
      : 'New password cannot be empty.';
  }
  if (password.length < 8) {
    return lang === 'fa'
      ? 'رمز عبور باید حداقل ۸ کاراکتر باشد.'
      : 'Password must be at least 8 characters long.';
  }
  if (password.length > 128) {
    return lang === 'fa'
      ? 'طول رمز عبور نباید بیشتر از ۱۲۸ کاراکتر باشد.'
      : 'Password must be 128 characters or fewer.';
  }
  if (COMMON_WEAK_PASSWORDS.has(password.trim().toLowerCase())) {
    return lang === 'fa'
      ? 'این رمز عبور بسیار ساده و رایج است. لطفاً رمز قوی‌تری انتخاب کنید.'
      : 'This password is too common. Please choose a stronger password.';
  }
  const hasLetter = /[a-zA-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  const nonWhitespaceLen = password.replace(/\s+/g, '').length;
  if (!(hasLetter && hasDigit) && nonWhitespaceLen < 16) {
    return lang === 'fa'
      ? 'رمز عبور باید شامل حداقل یک حرف انگلیسی و یک عدد باشد (یا حداقل ۱۶ کاراکتر).'
      : 'Password must contain at least one letter and one digit (or 16+ characters).';
  }
  return null;
}

export function validateResetConfirmForm(
  params: {
    otpCode: string;
    newPassword: string;
    confirmPassword: string;
  },
  lang: Language
): string | null {
  const otp = normalizeOtpCodeInput(params.otpCode);
  if (!/^\d{4}$/.test(otp)) {
    return lang === 'fa'
      ? 'کد تأیید تلگرام باید دقیقاً ۴ رقم عددی باشد.'
      : 'Telegram verification code must be exactly 4 digits.';
  }

  const strengthError = validateResetPasswordStrength(params.newPassword, lang);
  if (strengthError) {
    return strengthError;
  }

  if (params.newPassword !== params.confirmPassword) {
    return lang === 'fa'
      ? 'رمز عبور جدید و تکرار آن مطابقت ندارند.'
      : 'New password and confirmation do not match.';
  }

  return null;
}

export function formatPasswordResetCountdown(seconds: number, lang: Language): string {
  const safeSec = Math.max(0, Math.ceil(seconds));
  if (safeSec <= 0) {
    return lang === 'fa' ? 'ارسال مجدد کد' : 'Resend code';
  }
  return lang === 'fa'
    ? `ارسال مجدد کد (${safeSec} ثانیه)`
    : `Resend code (${safeSec}s)`;
}
