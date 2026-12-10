import React from 'react';
import {
  FileTerminal,
  Gamepad2,
  Gift,
  Home,
  Layers,
  LogOut,
  Moon,
  Settings,
  Sun,
} from 'lucide-react';
import type { NavTab, ThemeMode } from '../types/sentra';
import { type Language, type TranslationKey, t } from '../i18n/translations';
import { SentraLogo } from './SentraLogo';
import { PWAInstallButton } from './PWAInstallButton';

interface SidebarProps {
  lang: Language;
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  theme: ThemeMode;
  onToggleTheme: () => void;
  onLogout: () => void;
  username: string;
  outboundsCount: number;
}

const NAV_ITEMS: Array<{
  id: NavTab;
  labelKey: TranslationKey;
  shortKey: TranslationKey;
  icon: React.ComponentType<{ size?: number; strokeWidth?: number; className?: string }>;
}> = [
  { id: 'home', labelKey: 'navHome', shortKey: 'navHomeShort', icon: Home },
  { id: 'profiles', labelKey: 'navProfiles', shortKey: 'navProfilesShort', icon: Layers },
  { id: 'gaming', labelKey: 'navGaming', shortKey: 'navGamingShort', icon: Gamepad2 },
  { id: 'donate', labelKey: 'navDonate', shortKey: 'navDonateShort', icon: Gift },
  { id: 'settings', labelKey: 'navSettings', shortKey: 'navSettingsShort', icon: Settings },
  { id: 'logs', labelKey: 'navLogs', shortKey: 'navLogsShort', icon: FileTerminal },
];

export const Sidebar: React.FC<SidebarProps> = ({
  lang,
  activeTab,
  onSelectTab,
  theme,
  onToggleTheme,
  onLogout,
  username,
  outboundsCount,
}) => {
  return (
    <>
      {/* Desktop Sidebar */}
      <aside
        aria-label={t(lang, 'mainMenuAria')}
        className="sentra-sidebar hidden md:flex md:w-60 lg:w-[252px] shrink-0 flex-col justify-between border-e border-slate-200 dark:border-[#262A34] bg-white dark:bg-[#14161B]"
      >
        <div>
          {/* Brand Header */}
          <div className="flex items-center gap-3 px-5 py-4 border-b border-slate-200 dark:border-[#262A34]">
            <SentraLogo size={36} withSquircle animated />
            <div className="min-w-0">
              <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-slate-100">
                {t(lang, 'brand')}
              </div>
              {username && (
                <div className="truncate text-[11px] text-slate-500 dark:text-slate-400" dir="ltr">
                  {username}
                </div>
              )}
            </div>
          </div>

          {/* Primary Navigation */}
          <nav className="p-2.5 space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-testid={`nav-tab-${item.id}`}
                  onClick={() => onSelectTab(item.id)}
                  aria-current={active ? 'page' : undefined}
                  className={`flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-start text-[13px] font-medium transition-colors duration-100 ${
                    active
                      ? item.id === 'gaming'
                        ? 'sentra-nav-active-gaming bg-slate-100 dark:bg-[#1C1F26] text-emerald-700 dark:text-emerald-400 font-semibold'
                        : 'bg-slate-100 dark:bg-[#1C1F26] text-slate-900 dark:text-slate-100 font-semibold'
                      : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-[#1C1F26]/70 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon
                      size={17}
                      strokeWidth={1.5}
                      className={
                        active
                          ? 'shrink-0 text-emerald-600 dark:text-emerald-400'
                          : 'shrink-0 text-slate-400 dark:text-slate-500'
                      }
                    />
                    <span className="truncate">{t(lang, item.labelKey)}</span>
                  </span>
                  {item.id === 'profiles' && outboundsCount > 0 && (
                    <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                      {outboundsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        {/* Bottom Utility Actions */}
        <div className="border-t border-slate-200 dark:border-[#262A34] p-2.5 space-y-0.5">
          <PWAInstallButton lang={lang} variant="sidebar" />
          <button
            type="button"
            onClick={onToggleTheme}
            className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-[#1C1F26] hover:text-slate-900 dark:hover:text-slate-100 transition-colors duration-100"
          >
            {theme === 'dark' ? (
              <>
                <Sun size={17} strokeWidth={1.5} className="shrink-0 text-amber-400" />
                <span>{t(lang, 'lightMode')}</span>
              </>
            ) : (
              <>
                <Moon size={17} strokeWidth={1.5} className="shrink-0 text-slate-500" />
                <span>{t(lang, 'darkMode')}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={onLogout}
            className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 transition-colors duration-100"
          >
            <LogOut size={17} strokeWidth={1.5} className="shrink-0" />
            <span>{t(lang, 'signOut')}</span>
          </button>
        </div>
      </aside>

      {/* Mobile Bottom Tab Bar */}
      <nav
        aria-label={t(lang, 'mobileNavAria')}
        className="sentra-mobile-nav fixed inset-x-0 bottom-0 z-30 flex md:hidden items-center justify-around border-t border-slate-200 dark:border-[#262A34] bg-white dark:bg-[#14161B] px-1 py-1.5"
      >
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              aria-current={active ? 'page' : undefined}
              className={`flex flex-1 flex-col items-center justify-center gap-1 rounded-lg py-1.5 text-[10px] font-medium transition-colors duration-100 ${
                active
                  ? 'text-emerald-600 dark:text-emerald-400 font-semibold'
                  : 'text-slate-500 dark:text-slate-400'
              }`}
            >
              <Icon size={18} strokeWidth={1.5} />
              <span className="truncate max-w-[68px]">{t(lang, item.shortKey)}</span>
            </button>
          );
        })}
      </nav>
    </>
  );
};
