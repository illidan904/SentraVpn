import React, { useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  Loader2,
  Lock,
  Moon,
  Send,
  ShieldCheck,
  Sun,
  User,
  Wifi,
} from 'lucide-react';
import type { PersistedSession, ThemeMode } from '../types/sentra';
import { type Language, type TranslationKey, localizeAuthError, t } from '../i18n/translations';
import { loginWithCredentials, openExternalUrl } from '../services/api';
import { validateCredentialsForm } from '../utils/proxyParser';
import { ForgotPasswordFlow } from './ForgotPasswordFlow';
import { SentraLogo } from './SentraLogo';
import { WorldMapBackdrop } from './WorldMapBackdrop';
import { normalizeTelegramBotUsername } from '../constants';

interface AuthViewProps {
  lang: Language;
  onChangeLanguage: (lang: Language) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onAuthenticated: (session: PersistedSession) => void;
  initialNotice?: string | null;
  botUsername?: string;
  onOpenOfflineBridge?: (initialTab?: 'offline' | 'lan' | 'dns') => void;
}

export const AuthView: React.FC<AuthViewProps> = ({
  lang,
  onChangeLanguage,
  theme,
  onToggleTheme,
  onAuthenticated,
  initialNotice,
  botUsername,
  onOpenOfflineBridge,
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [mode, setMode] = useState<'login' | 'forgot'>('login');
  const [successNotice, setSuccessNotice] = useState<string | null>(null);
  const [errorState, setErrorState] = useState<{
    source: unknown;
    fallbackKey: TranslationKey;
  } | null>(() =>
    initialNotice ? { source: initialNotice, fallbackKey: 'sessionExpiredNotice' } : null
  );

  const error = errorState
    ? localizeAuthError(errorState.source, lang, errorState.fallbackKey)
    : null;

  const isRtl = lang === 'fa';
  const cleanBot = normalizeTelegramBotUsername(botUsername) || 'sentraconnect_bot';
  const telegramBotUrl = `https://t.me/${encodeURIComponent(cleanBot)}`;
  const ArrowIcon = isRtl ? ArrowLeft : ArrowRight;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorState(null);
    setSuccessNotice(null);

    const validationError = validateCredentialsForm(username, password, false, lang);
    if (validationError) {
      setErrorState({ source: new Error(validationError), fallbackKey: 'authFailed' });
      return;
    }

    setLoading(true);
    try {
      const session = await loginWithCredentials(username.trim(), password);
      onAuthenticated(session);
    } catch (err) {
      setErrorState({ source: err, fallbackKey: 'authFailed' });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen w-full items-center justify-center overflow-hidden bg-slate-50 dark:bg-[#0B0C0F] px-4 pt-16 pb-10 text-slate-900 dark:text-slate-100">
      {/* Living dot-matrix world map with flowing encrypted bridge routes */}
      <WorldMapBackdrop ambientRoutes />

      {/* Top corner language & theme controls */}
      <div className="fixed top-4 end-4 z-20 flex items-center gap-2">
        <div
          role="radiogroup"
          aria-label={t(lang, 'languageTitle')}
          className="inline-flex h-10 items-center gap-0.5 rounded-xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-1"
        >
          <Globe size={14} strokeWidth={1.5} className="mx-1.5 text-slate-400 shrink-0" aria-hidden="true" />
          <button
            type="button"
            role="radio"
            aria-checked={lang === 'en'}
            data-testid="auth-lang-en"
            onClick={() => {
              setErrorState(null);
              onChangeLanguage('en');
            }}
            className={`rounded-lg px-2.5 py-1 text-xs font-semibold transition duration-150 active:scale-95 ${
              lang === 'en'
                ? 'bg-emerald-600 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            EN
          </button>
          <button
            type="button"
            role="radio"
            aria-checked={lang === 'fa'}
            data-testid="auth-lang-fa"
            onClick={() => {
              setErrorState(null);
              onChangeLanguage('fa');
            }}
            className={`rounded-lg px-2.5 py-1 text-xs font-semibold transition duration-150 active:scale-95 ${
              lang === 'fa'
                ? 'bg-emerald-600 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            فارسی
          </button>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label={theme === 'dark' ? t(lang, 'lightMode') : t(lang, 'darkMode')}
          className="inline-flex h-10 w-10 items-center justify-center rounded-xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] text-slate-600 dark:text-slate-300 transition-colors duration-150 hover:border-emerald-500/50 hover:text-emerald-600 dark:hover:text-emerald-400 active:scale-95"
        >
          {theme === 'dark' ? <Sun size={18} strokeWidth={1.5} /> : <Moon size={18} strokeWidth={1.5} />}
        </button>
      </div>

      <main className="relative z-10 w-full max-w-[436px] animate-sentra-auth-card">
        <div className="relative overflow-hidden rounded-2xl border border-slate-200/90 dark:border-[#262A34] bg-white dark:bg-[#14161B] p-6 sm:p-7">
          {/* Official Brand Lockup */}
          <div className="relative flex flex-col items-center text-center pt-2 pb-1">
            <div className="relative flex items-center justify-center">
              <svg
                aria-hidden="true"
                viewBox="0 0 196 196"
                className="pointer-events-none absolute h-[188px] w-[188px] animate-sentra-orbit-gentle"
              >
                <circle
                  cx="98"
                  cy="98"
                  r="90"
                  fill="none"
                  stroke="#10B981"
                  strokeOpacity="0.22"
                  strokeWidth="1.2"
                  strokeDasharray="68 180 28 288"
                  strokeLinecap="round"
                />
              </svg>
              <svg
                aria-hidden="true"
                viewBox="0 0 196 196"
                className="pointer-events-none absolute h-[164px] w-[164px] animate-sentra-orbit-gentle-reverse"
              >
                <circle
                  cx="98"
                  cy="98"
                  r="76"
                  fill="none"
                  stroke="#0EA5E9"
                  strokeOpacity="0.18"
                  strokeWidth="1"
                  strokeDasharray="40 220 18 200"
                  strokeLinecap="round"
                />
              </svg>

              <div className="relative z-10">
                <SentraLogo variant="full" size={148} animated />
              </div>
            </div>

            <svg
              width="148"
              height="18"
              viewBox="0 0 148 18"
              fill="none"
              aria-hidden="true"
              className="mt-2"
            >
              <path
                d="M6 14 Q74 1 142 14"
                className="stroke-slate-200 dark:stroke-slate-800"
                strokeWidth="1.75"
                strokeLinecap="round"
              />
              <path
                d="M6 14 Q74 1 142 14"
                stroke="#10B981"
                strokeWidth="2"
                strokeLinecap="round"
                className="animate-sentra-cable-signal"
              />
            </svg>

            <h1 className="mt-2 text-base font-bold text-slate-900 dark:text-white">
              {mode === 'forgot'
                ? isRtl
                  ? 'بازیابی رمز عبور'
                  : 'Reset Password'
                : t(lang, 'signIn')}
            </h1>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {mode === 'forgot'
                ? isRtl
                  ? 'تغییر رمز عبور از طریق کد ۸ رقمی حساب و کد تأیید تلگرام'
                  : 'Verify via your 8-digit account code and Telegram OTP'
                : isRtl
                ? 'ورود با نام کاربری و رمز عبور اشتراک جامع SentraVPN'
                : 'Sign in with your SentraVPN subscriber username and password'}
            </p>
          </div>

          {mode === 'forgot' ? (
            <ForgotPasswordFlow
              lang={lang}
              onBackToLogin={() => {
                setMode('login');
                setErrorState(null);
              }}
              onPasswordResetSuccess={(returnedUsername) => {
                if (returnedUsername) {
                  setUsername(returnedUsername);
                }
                setPassword('');
                setErrorState(null);
                setSuccessNotice(
                  isRtl
                    ? 'رمز عبور شما با موفقیت تغییر یافت. اکنون می‌توانید با رمز جدید وارد شوید.'
                    : 'Your password has been updated. You can now sign in with your new password.'
                );
                setMode('login');
              }}
            />
          ) : (
            <>
              {successNotice && (
                <div
                  role="status"
                  data-testid="auth-success-banner"
                  className="mt-4 flex items-start gap-2.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs leading-5 text-emerald-800 dark:text-emerald-300"
                >
                  <CheckCircle2 size={16} className="mt-0.5 shrink-0" />
                  <span>{successNotice}</span>
                </div>
              )}

              {error && (
                <div
                  role="alert"
                  data-testid="auth-error-banner"
                  className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-5 text-rose-700 dark:text-rose-300"
                >
                  <AlertCircle size={16} className="mt-0.5 shrink-0" />
                  <span data-testid="auth-error-message">{error}</span>
                </div>
              )}

              <form
                onSubmit={handleSubmit}
                className="mt-5 space-y-4"
                noValidate
              >
                <div>
                  <label
                    htmlFor="auth-username"
                    className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    {t(lang, 'username')}
                  </label>
                  <div className="relative">
                    <User
                      size={16}
                      className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
                    />
                    <input
                      id="auth-username"
                      name="username"
                      data-testid="auth-username-input"
                      type="text"
                      dir="ltr"
                      autoComplete="username"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="username"
                      className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-3.5 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="auth-password"
                    className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                  >
                    {t(lang, 'password')}
                  </label>
                  <div className="relative">
                    <Lock
                      size={16}
                      className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
                    />
                    <input
                      id="auth-password"
                      name="password"
                      data-testid="auth-password-input"
                      type={showPassword ? 'text' : 'password'}
                      dir="ltr"
                      autoComplete="current-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="••••••••"
                      className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-10 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                    />
                    <button
                      type="button"
                      data-testid="toggle-password-visibility"
                      aria-label={showPassword ? t(lang, 'hidePassword') : t(lang, 'showPassword')}
                      aria-pressed={showPassword}
                      onClick={() => setShowPassword((prev) => !prev)}
                      className="absolute top-1/2 end-2.5 -translate-y-1/2 rounded-lg p-1.5 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                  </div>
                </div>

                <button
                  type="submit"
                  data-testid="auth-submit-btn"
                  disabled={loading}
                  className="group flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] disabled:opacity-60 px-4 py-3 text-sm font-semibold text-white transition duration-150"
                >
                  {loading && (
                    <Loader2 size={16} className="animate-spin shrink-0" aria-hidden="true" />
                  )}
                  <span>{loading ? t(lang, 'connectingServer') : t(lang, 'signIn')}</span>
                  {!loading && (
                    <ArrowIcon
                      size={17}
                      className={`transition-transform duration-150 ${
                        isRtl ? 'group-hover:-translate-x-0.5' : 'group-hover:translate-x-0.5'
                      }`}
                    />
                  )}
                </button>
              </form>

              <div className="mt-3 flex justify-center">
                <button
                  type="button"
                  data-testid="auth-forgot-password-btn"
                  onClick={() => {
                    setErrorState(null);
                    setSuccessNotice(null);
                    setMode('forgot');
                  }}
                  className="rounded-lg px-2.5 py-1 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors"
                >
                  {isRtl ? 'فراموشی رمز عبور؟' : 'Forgot password?'}
                </button>
              </div>
            </>
          )}

          {mode === 'login' && (
            <>
              {/* Paid Subscription Notice + Direct Telegram Bot Link */}
              <div
                data-testid="paid-only-notice"
                className="mt-5 rounded-xl border border-emerald-500/25 bg-emerald-500/5 p-3.5 space-y-2.5"
              >
                <p className="text-xs leading-5 text-slate-700 dark:text-slate-300">
                  {isRtl
                    ? `استفاده از اپلیکیشن SentraVPN مخصوص کاربران دارای اشتراک است. برای تهیه اشتراک و ساخت نام کاربری و رمز عبور (یا استفاده از نسخه رایگان در Hiddify و sing-box) به ربات تلگرام @${cleanBot} مراجعه کنید.`
                    : `The SentraVPN app is reserved for active paid subscribers. Visit @${cleanBot} on Telegram to purchase a subscription and set up your login credentials (or use the free tier via Hiddify / sing-box).`}
                </p>
                <button
                  type="button"
                  data-testid="auth-open-telegram-bot"
                  onClick={() => void openExternalUrl(telegramBotUrl)}
                  className="flex w-full items-center justify-center gap-2 rounded-lg border border-emerald-500/35 bg-white dark:bg-[#0B0C0F] hover:border-emerald-500 px-3 py-2 text-xs font-semibold text-emerald-700 dark:text-emerald-300 transition-colors"
                >
                  <Send size={13} className="shrink-0" />
                  <span dir="ltr">@{cleanBot}</span>
                  <ExternalLink size={12} className="opacity-75 shrink-0" />
                </button>
              </div>

              {onOpenOfflineBridge && (
                <div className="mt-4 pt-3.5 border-t border-slate-200/80 dark:border-[#262A34] space-y-2">
                  <button
                    type="button"
                    data-testid="auth-open-offline-bridge-btn"
                    onClick={() => onOpenOfflineBridge('offline')}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] hover:border-emerald-500/50 px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 transition-colors duration-75"
                  >
                    <ShieldCheck size={14} className="text-emerald-500 shrink-0" />
                    <span>{t(lang, 'emergencyBridgeBtn')}</span>
                  </button>
                  <button
                    type="button"
                    data-testid="auth-open-lan-bridge-btn"
                    onClick={() => onOpenOfflineBridge('lan')}
                    className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-200 dark:border-[#262A34] bg-slate-50 dark:bg-[#0B0C0F] hover:border-emerald-500/50 px-3 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 transition-colors duration-75"
                  >
                    <Wifi size={14} className="text-emerald-500 shrink-0" />
                    <span>{t(lang, 'lanNeighborBtn')}</span>
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
};
