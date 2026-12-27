import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  Hash,
  KeyRound,
  Loader2,
  Lock,
  RefreshCw,
  Send,
} from 'lucide-react';
import { type Language, localizeAuthError, t } from '../i18n/translations';
import {
  ApiRequestError,
  confirmPasswordReset,
  requestPasswordReset,
} from '../services/api';
import {
  formatPasswordResetCountdown,
  normalizeConnectCodeInput,
  normalizeOtpCodeInput,
  validateConnectCodeForReset,
  validateResetConfirmForm,
} from '../utils/passwordReset';

interface ForgotPasswordFlowProps {
  lang: Language;
  onBackToLogin: () => void;
  onPasswordResetSuccess: (username: string | null) => void;
}

type ResetStep = 'request' | 'confirm';

export const ForgotPasswordFlow: React.FC<ForgotPasswordFlowProps> = ({
  lang,
  onBackToLogin,
  onPasswordResetSuccess,
}) => {
  const isRtl = lang === 'fa';
  const BackIcon = isRtl ? ArrowRight : ArrowLeft;
  const ForwardIcon = isRtl ? ArrowLeft : ArrowRight;

  const [step, setStep] = useState<ResetStep>('request');
  const [connectCode, setConnectCode] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [loading, setLoading] = useState(false);
  const [resending, setResending] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [infoMessage, setInfoMessage] = useState<string | null>(null);

  useEffect(() => {
    if (cooldownSec <= 0) return undefined;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownSec]);

  const hasInstantMismatch =
    confirmPassword.length > 0 && newPassword !== confirmPassword;

  const resolveErrorText = (err: unknown): string => {
    if (err instanceof ApiRequestError && err.message && err.message.trim()) {
      if (isRtl) return err.message.trim();
      return localizeAuthError(err, lang, 'authFailed');
    }
    if (err instanceof Error && err.message) {
      return localizeAuthError(err, lang, 'authFailed');
    }
    return localizeAuthError(err, lang, 'authFailed');
  };

  const handleRequestOtp = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);
    setInfoMessage(null);

    const validationError = validateConnectCodeForReset(connectCode, lang);
    if (validationError) {
      setErrorMessage(validationError);
      return;
    }

    const cleanCode = normalizeConnectCodeInput(connectCode);
    setLoading(true);
    try {
      const res = await requestPasswordReset(cleanCode);
      setConnectCode(cleanCode);
      setCooldownSec(res.cooldown_sec || 60);
      setStep('confirm');
      setInfoMessage(
        isRtl
          ? 'کد تأیید ۴ رقمی به حساب تلگرام متصل به این اشتراک ارسال شد.'
          : 'A 4-digit verification code has been sent to your linked Telegram account.'
      );
    } catch (err) {
      if (err instanceof ApiRequestError && err.code === 'COOLDOWN_ACTIVE' && err.retryAfterSec) {
        setCooldownSec(err.retryAfterSec);
      }
      setErrorMessage(resolveErrorText(err));
    } finally {
      setLoading(false);
    }
  };

  const handleResendOtp = async () => {
    if (cooldownSec > 0 || resending || loading) return;
    setErrorMessage(null);
    setInfoMessage(null);
    setResending(true);
    try {
      const res = await requestPasswordReset(connectCode);
      setCooldownSec(res.cooldown_sec || 60);
      setOtpCode('');
      setInfoMessage(
        isRtl
          ? 'کد تأیید جدید به تلگرام شما ارسال شد.'
          : 'A new 4-digit code has been sent to your Telegram account.'
      );
    } catch (err) {
      if (err instanceof ApiRequestError && err.code === 'COOLDOWN_ACTIVE' && err.retryAfterSec) {
        setCooldownSec(err.retryAfterSec);
      }
      setErrorMessage(resolveErrorText(err));
    } finally {
      setResending(false);
    }
  };

  const handleConfirmReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMessage(null);

    const validationError = validateResetConfirmForm(
      { otpCode, newPassword, confirmPassword },
      lang
    );
    if (validationError) {
      setErrorMessage(validationError);
      return;
    }

    setLoading(true);
    try {
      const res = await confirmPasswordReset({
        connectCode,
        otpCode: normalizeOtpCodeInput(otpCode),
        newPassword,
        confirmPassword,
      });
      onPasswordResetSuccess(res.username ?? null);
    } catch (err) {
      setErrorMessage(resolveErrorText(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mt-5 space-y-4" data-testid="forgot-password-flow">
      {errorMessage && (
        <div
          role="alert"
          data-testid="reset-error-banner"
          className="flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-5 text-rose-700 dark:text-rose-300"
        >
          <AlertCircle size={16} className="mt-0.5 shrink-0" />
          <span>{errorMessage}</span>
        </div>
      )}

      {infoMessage && !errorMessage && (
        <div
          role="status"
          data-testid="reset-info-banner"
          className="flex items-start gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs leading-5 text-emerald-800 dark:text-emerald-300"
        >
          <CheckCircle2 size={16} className="mt-0.5 shrink-0" />
          <span>{infoMessage}</span>
        </div>
      )}

      {step === 'request' ? (
        <form onSubmit={handleRequestOtp} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="reset-connect-code"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              {isRtl ? 'کد ۸ رقمی حساب کاربری در ربات' : '8-Digit Telegram Bot Account Code'}
            </label>
            <div className="relative">
              <Hash
                size={16}
                className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
              />
              <input
                id="reset-connect-code"
                data-testid="reset-connect-code-input"
                type="text"
                inputMode="numeric"
                dir="ltr"
                autoComplete="off"
                maxLength={11}
                value={connectCode}
                onChange={(e) => {
                  setErrorMessage(null);
                  setConnectCode(normalizeConnectCodeInput(e.target.value));
                }}
                placeholder="12345678"
                className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-3.5 py-2.5 text-left font-mono text-sm tracking-[0.22em] text-slate-900 dark:text-white placeholder:text-slate-400 placeholder:tracking-normal focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>
            <p className="mt-1.5 text-[11px] leading-4 text-slate-500 dark:text-slate-400">
              {isRtl
                ? 'این کد در بخش «👤 حساب کاربری» ربات تلگرام قرار دارد'
                : 'You can find this 8-digit code in the "👤 Account" section of the Telegram bot.'}
            </p>
          </div>

          <button
            type="submit"
            data-testid="reset-request-otp-btn"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] disabled:opacity-60 px-4 py-3 text-sm font-semibold text-white transition duration-150"
          >
            {loading ? (
              <Loader2 size={16} className="animate-spin shrink-0" aria-hidden="true" />
            ) : (
              <Send size={15} className="shrink-0" aria-hidden="true" />
            )}
            <span>
              {loading
                ? isRtl
                  ? 'در حال ارسال کد...'
                  : 'Sending code...'
                : isRtl
                ? 'دریافت کد تأیید در تلگرام'
                : 'Send Verification Code via Telegram'}
            </span>
          </button>

          <button
            type="button"
            data-testid="reset-back-to-login-btn"
            onClick={onBackToLogin}
            className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] hover:border-slate-300 dark:hover:border-slate-600 px-3 py-2.5 text-xs font-semibold text-slate-600 dark:text-slate-300 transition-colors"
          >
            <BackIcon size={14} className="shrink-0" aria-hidden="true" />
            <span>{isRtl ? 'بازگشت به صفحه ورود' : 'Back to Sign In'}</span>
          </button>
        </form>
      ) : (
        <form onSubmit={handleConfirmReset} className="space-y-3.5" noValidate>
          <div className="flex items-center justify-between rounded-xl border border-slate-200/80 dark:border-[#262A34] bg-slate-50/70 dark:bg-[#0B0C0F] px-3 py-2 text-xs">
            <span className="text-slate-500 dark:text-slate-400">
              {isRtl ? 'کد حساب:' : 'Account code:'}{' '}
              <span dir="ltr" className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                {connectCode}
              </span>
            </span>
            <button
              type="button"
              data-testid="reset-change-code-btn"
              onClick={() => {
                setStep('request');
                setOtpCode('');
                setErrorMessage(null);
                setInfoMessage(null);
              }}
              className="text-xs font-medium text-emerald-600 dark:text-emerald-400 hover:underline"
            >
              {isRtl ? 'تغییر کد' : 'Change'}
            </button>
          </div>

          <div>
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <label
                htmlFor="reset-otp-code"
                className="text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                {isRtl ? 'کد ۴ رقمی ارسال‌شده به تلگرام' : '4-Digit Telegram Code'}
              </label>
              <button
                type="button"
                data-testid="reset-resend-otp-btn"
                disabled={cooldownSec > 0 || resending || loading}
                onClick={handleResendOtp}
                className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 hover:text-emerald-500 disabled:text-slate-400 dark:disabled:text-slate-500 disabled:cursor-not-allowed transition-colors"
              >
                <RefreshCw size={11} className={resending ? 'animate-spin' : ''} aria-hidden="true" />
                <span>{formatPasswordResetCountdown(cooldownSec, lang)}</span>
              </button>
            </div>
            <div className="relative">
              <KeyRound
                size={16}
                className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
              />
              <input
                id="reset-otp-code"
                data-testid="reset-otp-input"
                type="text"
                inputMode="numeric"
                dir="ltr"
                autoComplete="one-time-code"
                maxLength={4}
                value={otpCode}
                onChange={(e) => {
                  setErrorMessage(null);
                  setOtpCode(normalizeOtpCodeInput(e.target.value));
                }}
                placeholder="1234"
                className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-3.5 py-2.5 text-left font-mono text-base font-semibold tracking-[0.4em] text-slate-900 dark:text-white placeholder:text-slate-400 placeholder:tracking-normal placeholder:font-normal focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="reset-new-password"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              {isRtl ? 'رمز عبور جدید' : 'New Password'}
            </label>
            <div className="relative">
              <Lock
                size={16}
                className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
              />
              <input
                id="reset-new-password"
                data-testid="reset-new-password-input"
                type={showNewPassword ? 'text' : 'password'}
                dir="ltr"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => {
                  setErrorMessage(null);
                  setNewPassword(e.target.value);
                }}
                placeholder="••••••••"
                className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-10 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
              />
              <button
                type="button"
                data-testid="toggle-new-password-visibility"
                aria-label={showNewPassword ? t(lang, 'hidePassword') : t(lang, 'showPassword')}
                aria-pressed={showNewPassword}
                onClick={() => setShowNewPassword((prev) => !prev)}
                className="absolute top-1/2 end-2.5 -translate-y-1/2 rounded-lg p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                {showNewPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
              {isRtl
                ? 'حداقل ۸ کاراکتر شامل حروف انگلیسی و عدد'
                : 'At least 8 characters with English letters and digits'}
            </p>
          </div>

          <div>
            <label
              htmlFor="reset-confirm-password"
              className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              {isRtl ? 'تکرار رمز عبور جدید' : 'Confirm New Password'}
            </label>
            <div className="relative">
              <Lock
                size={16}
                className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
              />
              <input
                id="reset-confirm-password"
                data-testid="reset-confirm-password-input"
                type={showConfirmPassword ? 'text' : 'password'}
                dir="ltr"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => {
                  setErrorMessage(null);
                  setConfirmPassword(e.target.value);
                }}
                placeholder="••••••••"
                aria-invalid={hasInstantMismatch}
                className={`w-full rounded-xl border bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-10 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:outline-none focus:ring-2 ${
                  hasInstantMismatch
                    ? 'border-rose-500 focus:border-rose-500 focus:ring-rose-500/20'
                    : 'border-slate-200 dark:border-slate-700 focus:border-emerald-500 focus:ring-emerald-500/20'
                }`}
              />
              <button
                type="button"
                data-testid="toggle-confirm-password-visibility"
                aria-label={
                  showConfirmPassword ? t(lang, 'hidePassword') : t(lang, 'showPassword')
                }
                aria-pressed={showConfirmPassword}
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                className="absolute top-1/2 end-2.5 -translate-y-1/2 rounded-lg p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
              >
                {showConfirmPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
            {hasInstantMismatch && (
              <p
                role="alert"
                data-testid="reset-password-mismatch"
                className="mt-1.5 text-[11px] font-medium text-rose-600 dark:text-rose-400"
              >
                {isRtl
                  ? 'رمز عبور جدید و تکرار آن مطابقت ندارند.'
                  : 'New password and confirmation do not match.'}
              </p>
            )}
          </div>

          <button
            type="submit"
            data-testid="reset-confirm-btn"
            disabled={loading || hasInstantMismatch}
            className="flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] disabled:opacity-60 px-4 py-3 text-sm font-semibold text-white transition duration-150"
          >
            {loading && <Loader2 size={16} className="animate-spin shrink-0" aria-hidden="true" />}
            <span>
              {loading
                ? isRtl
                  ? 'در حال ثبت رمز جدید...'
                  : 'Updating password...'
                : isRtl
                ? 'تأیید و تغییر رمز عبور'
                : 'Reset Password'}
            </span>
            {!loading && <ForwardIcon size={16} className="shrink-0" aria-hidden="true" />}
          </button>

          <button
            type="button"
            data-testid="reset-back-to-login-btn"
            onClick={onBackToLogin}
            className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] hover:border-slate-300 dark:hover:border-slate-600 px-3 py-2.5 text-xs font-semibold text-slate-600 dark:text-slate-300 transition-colors"
          >
            <BackIcon size={14} className="shrink-0" aria-hidden="true" />
            <span>{isRtl ? 'بازگشت به صفحه ورود' : 'Back to Sign In'}</span>
          </button>
        </form>
      )}
    </div>
  );
};
