import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Loader2,
  Monitor,
  RefreshCw,
  ShieldCheck,
  Wrench,
  X,
} from 'lucide-react';
import type { Language } from '../i18n/translations';
import type { ConnectionDiagnosticsReport, DiagnosticStepItem } from '../utils/smartConnect';

interface DiagnosticsModalProps {
  lang: Language;
  open: boolean;
  running: boolean;
  report: ConnectionDiagnosticsReport | null;
  onClose: () => void;
  onRun: () => void;
}

function renderStepIcon(step: DiagnosticStepItem) {
  if (step.status === 'ok' || step.status === 'fixed') {
    return <CheckCircle2 size={16} strokeWidth={1.5} className="shrink-0 text-emerald-400" />;
  }
  if (step.status === 'warn' || step.status === 'error') {
    return <AlertTriangle size={16} strokeWidth={1.5} className="shrink-0 text-amber-400" />;
  }
  return <Monitor size={16} strokeWidth={1.5} className="shrink-0 text-slate-400" />;
}

export const DiagnosticsModal: React.FC<DiagnosticsModalProps> = ({
  lang,
  open,
  running,
  report,
  onClose,
  onRun,
}) => {
  if (!open) return null;
  const isFa = lang === 'fa';

  return (
    <div
      role="dialog"
      aria-modal="true"
      data-testid="diagnostics-modal"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-[#262A34] bg-[#14161B] text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between gap-3 border-b border-[#262A34] px-5 py-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] text-emerald-400">
              <Wrench size={16} strokeWidth={1.5} />
            </span>
            <div className="min-w-0">
              <h2 className="text-sm font-bold tracking-tight text-slate-100">
                {isFa ? 'عیب‌یابی هوشمند اتصال' : 'Smart Connection Troubleshooter'}
              </h2>
              <p className="text-[11px] text-slate-400">
                {isFa
                  ? 'بررسی ساعت سیستم، پاکسازی پروکسی‌های باقی‌مانده و ریست رابط شبکه'
                  : 'Checks system clock drift, clears stale OS proxies, and resets virtual TUN state'}
              </p>
            </div>
          </div>
          <button
            type="button"
            data-testid="diagnostics-close-btn"
            onClick={onClose}
            aria-label={isFa ? 'بستن' : 'Close'}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#262A34] bg-[#0B0C0F] text-slate-400 hover:text-slate-100 transition-colors"
          >
            <X size={15} strokeWidth={1.5} />
          </button>
        </div>

        <div className="space-y-3 p-5">
          {!report && !running && (
            <div className="rounded-lg border border-[#262A34] bg-[#0B0C0F] p-4 text-xs leading-relaxed text-slate-300 space-y-2">
              <div className="flex items-center gap-2 text-slate-100 font-semibold">
                <ShieldCheck size={15} strokeWidth={1.5} className="text-emerald-400" />
                <span>
                  {isFa
                    ? 'رفع خودکار ۳ علت اصلی خطای اتصال در اینترنت ایران'
                    : 'Auto-fix the top 3 causes of VPN failures'}
                </span>
              </div>
              <ul className="space-y-1.5 text-[11px] text-slate-400">
                <li className="flex items-center gap-2">
                  <Clock size={13} strokeWidth={1.5} className="shrink-0 text-slate-500" />
                  <span>
                    {isFa
                      ? 'بررسی اختلاف ساعت سیستم (اختلاف بالای ۶۰ ثانیه اتصال را قطع می‌کند)'
                      : 'Compare system UTC time against Cloudflare edge (>60s drift warning)'}
                  </span>
                </li>
                <li className="flex items-center gap-2">
                  <Wrench size={13} strokeWidth={1.5} className="shrink-0 text-slate-500" />
                  <span>
                    {isFa
                      ? 'پاکسازی تنظیمات پروکسی باقی‌مانده از فیلترشکن‌های قبلی'
                      : 'Clear leftover Windows/macOS HTTP & SOCKS system proxy entries'}
                  </span>
                </li>
                <li className="flex items-center gap-2">
                  <RefreshCw size={13} strokeWidth={1.5} className="shrink-0 text-slate-500" />
                  <span>
                    {isFa
                      ? 'بستن پردازش‌های معلق هسته و ریست رابط شبکه مجازی'
                      : 'Terminate orphaned core processes and reset virtual TUN state'}
                  </span>
                </li>
              </ul>
            </div>
          )}

          {running && (
            <div className="flex items-center justify-center gap-2.5 rounded-lg border border-[#262A34] bg-[#0B0C0F] py-8 text-xs text-slate-300">
              <Loader2 size={16} strokeWidth={1.5} className="animate-spin text-emerald-400" />
              <span>
                {isFa ? 'در حال بررسی و ترمیم تنظیمات شبکه...' : 'Running connection diagnostics...'}
              </span>
            </div>
          )}

          {report && !running && (
            <div data-testid="diagnostics-results" className="space-y-2.5">
              {report.steps.map((step) => (
                <div
                  key={step.id}
                  data-testid={`diagnostics-step-${step.id}`}
                  className="rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3.5 py-3"
                >
                  <div className="flex items-start justify-between gap-2.5">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <div className="mt-0.5">{renderStepIcon(step)}</div>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-100">
                          {isFa ? step.title_fa : step.title_en}
                        </div>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-slate-400">
                          {isFa ? step.detail_fa : step.detail_en}
                        </p>
                      </div>
                    </div>
                    {typeof step.drift_seconds === 'number' && (
                      <span
                        dir="ltr"
                        className={`shrink-0 font-mono text-[11px] font-semibold tabular-nums ${
                          step.status === 'warn' ? 'text-amber-400' : 'text-emerald-400'
                        }`}
                      >
                        {step.drift_seconds}s
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="flex items-center justify-end gap-2.5 border-t border-[#262A34] px-5 py-3.5">
          <button
            type="button"
            data-testid="close-diagnostics-btn"
            onClick={onClose}
            className="rounded-lg border border-[#262A34] bg-[#0B0C0F] px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-white transition-colors"
          >
            {isFa ? 'بستن' : 'Close'}
          </button>
          <button
            type="button"
            disabled={running}
            data-testid="run-diagnostics-btn"
            onClick={onRun}
            className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 px-4 py-2 text-xs font-semibold text-white transition-colors"
          >
            {running ? (
              <Loader2 size={14} strokeWidth={1.5} className="animate-spin" />
            ) : (
              <Wrench size={14} strokeWidth={1.5} />
            )}
            <span>
              {report
                ? isFa
                  ? 'بررسی مجدد'
                  : 'Run Again'
                : isFa
                ? 'اجرای عیب‌یابی هوشمند'
                : 'Run Troubleshooter'}
            </span>
          </button>
        </div>
      </div>
    </div>
  );
};
