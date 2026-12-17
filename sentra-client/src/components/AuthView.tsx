import React, { useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Mail,
  Moon,
  Send,
  ShieldCheck,
  Sun,
  User,
  UserPlus,
  Wifi,
} from 'lucide-react';
import type { PersistedSession, ThemeMode } from '../types/sentra';
import { type Language, type TranslationKey, localizeAuthError, t } from '../i18n/translations';
import {
  loginWithCredentials,
  loginWithOtpCode,
  normalizeSubscriptionCode,
  registerWithCredentials,
} from '../services/api';
import { validateCredentialsForm, validateOtpCode } from '../utils/proxyParser';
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

type AuthTab = 'login' | 'register' | 'otp';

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
  const [tab, setTab] = useState<AuthTab>('otp');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [pending2fa, setPending2fa] = useState<{
    pendingLoginId: string;
    message?: string;
  } | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);
  const [errorState, setErrorState] = useState<{
    source: unknown;
    fallbackKey: TranslationKey;
  } | null>(() =>
    initialNotice ? { source: initialNotice, fallbackKey: 'sessionExpiredNotice' } : null
  );

  useEffect(() => {
    return () => {
      pollAbortRef.current?.abort();
    };
  }, []);

  const error = errorState
    ? localizeAuthError(errorState.source, lang, errorState.fallbackKey)
    : null;

  const isRtl = lang === 'fa';

  const switchTab = (next: AuthTab) => {
    pollAbortRef.current?.abort();
    pollAbortRef.current = null;
    setPending2fa(null);
    setLoading(false);
    setTab(next);
    setErrorState(null);
    setShowPassword(false);
    setShowConfirmPassword(false);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorState(null);

    if (tab === 'otp') {
      const validationError = validateOtpCode(otpCode, lang);
      if (validationError) {
        setErrorState({
          source: new Error(validationError),
          fallbackKey: 'errInvalidConnectCode',
        });
        return;
      }
      pollAbortRef.current?.abort();
      const abortCtrl = new AbortController();
      pollAbortRef.current = abortCtrl;
      setPending2fa(null);
      setLoading(true);
      try {
        const session = await loginWithOtpCode(normalizeSubscriptionCode(otpCode), {
          signal: abortCtrl.signal,
          onPending2fa: (info) => {
            setPending2fa({
              pendingLoginId: info.pendingLoginId,
              message: info.message,
            });
          },
        });
        setPending2fa(null);
        onAuthenticated(session);
      } catch (err) {
        setPending2fa(null);
        if (!abortCtrl.signal.aborted) {
          setErrorState({ source: err, fallbackKey: 'otpFailed' });
        }
      } finally {
        if (pollAbortRef.current === abortCtrl) {
          pollAbortRef.current = null;
        }
        setLoading(false);
      }
      return;
    }

    const validationError = validateCredentialsForm(
      username,
      password,
      tab === 'register',
      lang,
      tab === 'register' ? { confirmPassword, email } : undefined
    );
    if (validationError) {
      setErrorState({ source: new Error(validationError), fallbackKey: 'authFailed' });
      return;
    }

    setLoading(true);
    try {
      const session =
        tab === 'register'
          ? await registerWithCredentials(
              username.trim().toLowerCase(),
              password,
              confirmPassword,
              email.trim() || undefined
            )
          : await loginWithCredentials(username.trim(), password);
      onAuthenticated(session);
    } catch (err) {
      setErrorState({ source: err, fallbackKey: 'authFailed' });
    } finally {
      setLoading(false);
    }
  };

  const cleanBot = normalizeTelegramBotUsername(botUsername);
  const ArrowIcon = isRtl ? ArrowLeft : ArrowRight;

  return (
    <div className="relative flex min-h-screen w-full items-center justify-center overflow-hidden bg-slate-50 dark:bg-[#0B0C0F] px-4 py-10 text-slate-900 dark:text-slate-100">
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

          {/* Official Brand Lockup with organic orbital halo + suspension-bridge signal arch */}
          <div className="relative flex flex-col items-center text-center pt-2 pb-1">
            <div className="relative flex items-center justify-center">

              {/* Dual ultra-fine counter-rotating orbital arcs */}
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

            {/* Suspension-bridge signal arch mirroring the Sentra emblem */}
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

            <h1 className="sr-only">{t(lang, 'brand')}</h1>
          </div>

          {/* Auth Mode Tabs — 8-Digit Connect Code Primary + Unified Sign In & Sign Up */}
          <div
            role="tablist"
            aria-label={t(lang, 'authMethodAria')}
            className="mt-5 grid grid-cols-3 gap-1 rounded-xl border border-slate-200/80 dark:border-[#262A34] bg-slate-100 dark:bg-[#0B0C0F] p-1 animate-sentra-stagger-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'otp'}
              data-testid="auth-tab-connect-code"
              onClick={() => switchTab('otp')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 px-2 text-xs font-semibold whitespace-nowrap transition duration-150 active:scale-[0.98] ${
                tab === 'otp'
                  ? 'bg-white dark:bg-[#1C1F26] text-slate-900 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <KeyRound size={13} strokeWidth={1.5} className="shrink-0" />
              <span>{t(lang, 'telegramCode')}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'login'}
              data-testid="auth-tab-login"
              onClick={() => switchTab('login')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 px-2 text-xs font-semibold whitespace-nowrap transition duration-150 active:scale-[0.98] ${
                tab === 'login'
                  ? 'bg-white dark:bg-[#1C1F26] text-slate-900 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <Lock size={13} strokeWidth={1.5} className="shrink-0" />
              <span>{t(lang, 'signIn')}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'register'}
              data-testid="auth-tab-register"
              onClick={() => switchTab('register')}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 px-2 text-xs font-semibold whitespace-nowrap transition duration-150 active:scale-[0.98] ${
                tab === 'register'
                  ? 'bg-white dark:bg-[#1C1F26] text-slate-900 dark:text-white'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              <UserPlus size={13} strokeWidth={1.5} className="shrink-0" />
              <span>{t(lang, 'signUp')}</span>
            </button>
          </div>

          {pending2fa && (
            <div
              role="status"
              data-testid="telegram-2fa-pending"
              className="mt-4 flex items-start justify-between gap-3 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-3 text-xs leading-5 text-emerald-800 dark:text-emerald-200"
            >
              <div className="flex items-start gap-2.5">
                <Loader2 size={16} className="mt-0.5 shrink-0 animate-spin text-emerald-600 dark:text-emerald-400" />
                <div className="space-y-0.5">
                  <div className="font-semibold">{t(lang, 'awaitingTelegram2faTitle')}</div>
                  <p className="text-emerald-700/90 dark:text-emerald-300/90">
                    {t(lang, 'awaitingTelegram2faDesc')}
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  pollAbortRef.current?.abort();
                  pollAbortRef.current = null;
                  setPending2fa(null);
                  setLoading(false);
                }}
                className="shrink-0 rounded-lg border border-emerald-500/30 px-2 py-1 text-[11px] font-medium hover:bg-emerald-500/15 transition-colors"
              >
                {t(lang, 'cancelLoginBtn')}
              </button>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs leading-5 text-rose-700 dark:text-rose-300"
            >
              <AlertCircle size={16} className="mt-0.5 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <form
            key={tab}
            onSubmit={handleSubmit}
            className="mt-5 space-y-4 animate-sentra-tab-panel"
            noValidate
          >
            {tab === 'otp' ? (
              <div>
                <label
                  htmlFor="auth-otp"
                  className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                >
                  {t(lang, 'telegramCodeLabel')}
                </label>
                <input
                  id="auth-otp"
                  type="text"
                  inputMode="numeric"
                  maxLength={8}
                  dir="ltr"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, '').slice(0, 8))}
                  placeholder="12345678"
                  className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 px-4 py-2.5 text-center font-mono text-base tracking-[0.28em] text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                />
                {cleanBot && (
                  <p className="mt-2 flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <span>{t(lang, 'getCodeFromBot')}</span>
                    <a
                      href={`https://t.me/${cleanBot}`}
                      target="_blank"
                      rel="noopener noreferrer"
                      dir="ltr"
                      className="inline-flex items-center gap-1 font-mono text-emerald-600 dark:text-emerald-400 hover:underline"
                    >
                      <Send size={12} />@{cleanBot}
                    </a>
                  </p>
                )}
              </div>
            ) : (
              <>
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

                {tab === 'register' && (
                  <div>
                    <div className="mb-1.5 flex items-center justify-between">
                      <label
                        htmlFor="auth-email"
                        className="text-xs font-medium text-slate-700 dark:text-slate-300"
                      >
                        {t(lang, 'emailOptional')}
                      </label>
                      <span className="text-[11px] text-slate-400 dark:text-slate-500">
                        {t(lang, 'optionalTag')}
                      </span>
                    </div>
                    <div className="relative">
                      <Mail
                        size={16}
                        className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
                      />
                      <input
                        id="auth-email"
                        type="email"
                        dir="ltr"
                        autoComplete="email"
                        value={email}
                        onChange={(e) => setEmail(e.target.value)}
                        placeholder={t(lang, 'emailPlaceholder')}
                        className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-3.5 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
                      />
                    </div>
                  </div>
                )}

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
                      type={showPassword ? 'text' : 'password'}
                      dir="ltr"
                      autoComplete={tab === 'register' ? 'new-password' : 'current-password'}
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

                {tab === 'register' && (
                  <div>
                    <label
                      htmlFor="auth-confirm-password"
                      className="mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300"
                    >
                      {t(lang, 'confirmPassword')}
                    </label>
                    <div className="relative">
                      <Lock
                        size={16}
                        className="pointer-events-none absolute top-1/2 start-3.5 -translate-y-1/2 text-slate-400"
                      />
                      <input
                        id="auth-confirm-password"
                        type={showConfirmPassword ? 'text' : 'password'}
                        dir="ltr"
                        autoComplete="new-password"
                        value={confirmPassword}
                        onChange={(e) => setConfirmPassword(e.target.value)}
                        placeholder="••••••••"
                        className="w-full rounded-xl border border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-950/60 ps-10 pe-10 py-2.5 text-left text-sm text-slate-900 dark:text-white placeholder:text-slate-400 focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/20"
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
                  </div>
                )}
              </>
            )}

            <button
              type="submit"
              disabled={loading}
              className="group flex w-full items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 active:scale-[0.98] disabled:opacity-60 px-4 py-3 text-sm font-semibold text-white transition duration-150"
            >
              {loading && <Loader2 size={16} className="animate-spin shrink-0" aria-hidden="true" />}
              <span>{loading ? t(lang, 'connectingServer') : t(lang, 'continueBtn')}</span>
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
        </div>
      </main>
    </div>
  );
};
