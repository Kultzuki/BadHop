import { AlertCircle, Loader2, Moon, Sun } from 'lucide-react';
import type { GlobalBlastRadiusStats } from '../types/pki';

export type ActiveView = 'check' | 'impact' | 'how-it-works';

interface HeaderBarProps {
  activeView: ActiveView;
  onChangeView: (view: ActiveView) => void;
  stats: GlobalBlastRadiusStats | null;
  progress: { percent: number; message: string };
  error: string | null;
  darkMode: boolean;
  onToggleDarkMode: () => void;
}

const NAV_ITEMS: Array<{ id: ActiveView; label: string }> = [
  { id: 'check', label: 'Check a Website' },
  { id: 'impact', label: 'Worldwide Impact' },
  { id: 'how-it-works', label: 'How It Works' },
];

export function HeaderBar({
  activeView,
  onChangeView,
  stats,
  progress,
  error,
  darkMode,
  onToggleDarkMode,
}: HeaderBarProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-[var(--border-hairline)] bg-[var(--bg-card)]/92 backdrop-blur-md lg:h-[62px]">
      <div className="mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)_auto] items-center gap-x-2.5 gap-y-2 px-3 py-2.5 sm:px-6 lg:flex lg:h-full lg:justify-between lg:gap-4 lg:py-0">
        {/* Left: Custom geometric BadHop SVG mark + wordmark */}
        <button
          type="button"
          onClick={() => onChangeView('check')}
          className="group flex items-center gap-2.5 rounded-xl text-left transition-transform active:scale-[0.98]"
        >
          <div className="relative flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] shadow-[0_2px_8px_rgba(17,17,17,0.14)] ring-1 ring-black/10 transition-transform duration-200 group-hover:-translate-y-[0.5px] dark:shadow-[0_2px_10px_rgba(0,0,0,0.45)] dark:ring-white/15">
            <svg
              width="36"
              height="36"
              viewBox="0 0 36 36"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-label="BadHop Logo"
              className="h-9 w-9 rounded-[10px]"
            >
              <defs>
                <linearGradient id="bh-hdr-bg" x1="2" y1="2" x2="34" y2="34" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#1C1C21" />
                  <stop offset="100%" stopColor="#09090B" />
                </linearGradient>
                <linearGradient id="bh-hdr-arc" x1="7" y1="18" x2="29" y2="18" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stopColor="#34D399" />
                  <stop offset="100%" stopColor="#10B981" />
                </linearGradient>
              </defs>
              <rect x="0.5" y="0.5" width="35" height="35" rx="9.5" fill="url(#bh-hdr-bg)" />
              <path
                d="M8.5 21.5C10.5 24.5 13 25.5 15 25.5"
                stroke="#EF4444"
                strokeWidth="2"
                strokeLinecap="round"
                strokeDasharray="2 2.5"
                opacity="0.88"
              />
              <path
                d="M21 25.5C23 25.5 25.5 24.5 27.5 21.5"
                stroke="#EF4444"
                strokeWidth="2"
                strokeLinecap="round"
                opacity="0.45"
              />
              <circle cx="18" cy="25.5" r="3" fill="#EF4444" />
              <path
                d="M16.8 24.3L19.2 26.7M19.2 24.3L16.8 26.7"
                stroke="#FFFFFF"
                strokeWidth="1.25"
                strokeLinecap="round"
              />
              <path
                d="M8.5 18.5C10.5 9.5 25.5 9.5 27.5 18.5"
                stroke="url(#bh-hdr-arc)"
                strokeWidth="2.6"
                strokeLinecap="round"
              />
              <path
                d="M16.8 9.2L19.6 11.4L16.8 13.6"
                stroke="#34D399"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
              <circle cx="8.5" cy="19.5" r="2.8" fill="#FAFAFA" />
              <circle cx="27.5" cy="19.5" r="2.8" fill="#10B981" stroke="#09090B" strokeWidth="0.75" />
            </svg>
          </div>
          <div className="flex flex-col">
            <span className="font-display text-[17px] font-extrabold leading-none tracking-tight text-[var(--text-primary)]">
              BadHop
            </span>
            <span className="mt-0.5 hidden text-[10px] font-medium tracking-wide text-[var(--text-muted)] sm:block">
              TLS Trust Auditor
            </span>
          </div>
        </button>

        {/* Center: Clean 3-item editorial navigation */}
        <nav
          aria-label="Primary Navigation"
          className="col-span-2 row-start-2 grid w-full grid-cols-3 items-center gap-1 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-1 lg:flex lg:w-auto"
        >
          {NAV_ITEMS.map((item) => {
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => onChangeView(item.id)}
                className={`min-h-10 rounded-full px-1.5 py-1.5 text-[11.5px] font-medium transition-all duration-200 active:scale-[0.98] sm:px-4 sm:text-[13px] lg:min-h-0 ${
                  active
                    ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-[0_1px_3px_rgba(0,0,0,0.09)]'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* Right: Subtle Engine Status Pill + Compact Light/Dark Switch */}
        <div className="col-start-2 row-start-1 flex items-center justify-end gap-2">
          {error ? (
            <div className="flex items-center gap-1.5 rounded-full border border-red-200 bg-red-50 px-2.5 py-1 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              <span className="max-w-[140px] truncate">{error}</span>
            </div>
          ) : stats ? (
            <div
              title={`Relate WASM hydrated in ${stats.hydrate_ms}ms · ${stats.total_edges.toLocaleString()} verified edges · 100% browser-local`}
              className="flex items-center gap-1.5 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-[11px] text-[var(--text-secondary)] md:gap-2 md:px-3 md:text-xs"
            >
              <span className="relative flex h-2 w-2 shrink-0">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-50" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-600 dark:bg-emerald-400" />
              </span>
              <span className="hidden font-medium text-[var(--text-primary)] md:inline">
                Offline Engine Ready
              </span>
              <span className="hidden text-[var(--text-muted)] md:inline">·</span>
              <span className="tabular-nums font-medium text-[var(--text-primary)] md:font-normal md:text-[var(--text-secondary)]">
                {stats.total_certs.toLocaleString()} CAs
              </span>
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-1 text-xs text-[var(--text-secondary)]">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--text-primary)]" />
              <span className="hidden sm:inline">{progress.message}</span>
              <span className="font-mono text-[11px] tabular-nums">{progress.percent}%</span>
            </div>
          )}

          <button
            type="button"
            onClick={onToggleDarkMode}
            aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            title={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            className="flex h-9 w-9 items-center justify-center rounded-full border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-secondary)] transition-all hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)] active:scale-95"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>
      </div>
    </header>
  );
}
