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
    <header className="sticky top-0 z-30 lg:h-[60px] border-b border-[var(--border-hairline)] bg-[var(--bg-card)]/90 backdrop-blur-md">
      <div className="mx-auto grid max-w-6xl grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-3 py-2 sm:px-6 lg:flex lg:h-full lg:justify-between lg:gap-4 lg:py-0">
        {/* Left: Minimal geometric mark + BadHop wordmark */}
        <button
          type="button"
          onClick={() => onChangeView('check')}
          className="flex items-center gap-2.5 text-left transition-opacity hover:opacity-80"
        >
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)]">
            <svg
              width="19"
              height="19"
              viewBox="0 0 24 24"
              fill="none"
              xmlns="http://www.w3.org/2000/svg"
              aria-label="BadHop Logo"
            >
              <path
                d="M4 16.5C7 19.5 10.5 19.5 12 17"
                stroke="#DC2626"
                strokeWidth="2.1"
                strokeLinecap="round"
                strokeDasharray="2.5 2.5"
              />
              <path
                d="M14.5 18.5C16.8 18.8 18.8 17.8 20 16.5"
                stroke="#DC2626"
                strokeWidth="2.1"
                strokeLinecap="round"
              />
              <path
                d="M4 13.5C6.5 6.2 17.5 6.2 20 13.5"
                stroke="#059669"
                strokeWidth="2.2"
                strokeLinecap="round"
              />
              <circle cx="4" cy="14.5" r="2.2" className="fill-[#111111] dark:fill-[#FAFAFA]" />
              <circle cx="20" cy="14.5" r="2.2" fill="#059669" />
              <circle cx="12" cy="18.2" r="1.9" fill="#DC2626" />
            </svg>
          </div>
          <span className="font-display text-[17px] font-bold tracking-tight text-[var(--text-primary)]">
            BadHop
          </span>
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
                className={`min-h-10 rounded-full px-1 py-1.5 text-xs sm:px-3.5 sm:text-[13px] lg:min-h-0 font-medium transition-all duration-200 ${
                  active
                    ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-[0_1px_2px_rgba(0,0,0,0.08)]'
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
            <div className="flex items-center gap-1.5 rounded-full border border-red-200 bg-red-50 px-3 py-1 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300">
              <AlertCircle className="h-3.5 w-3.5" />
              <span className="max-w-[160px] truncate">{error}</span>
            </div>
          ) : stats ? (
            <div
              title={`Relate WASM hydrated in ${stats.hydrate_ms}ms · ${stats.total_edges.toLocaleString()} verified edges · 100% browser-local`}
              className="hidden items-center gap-2 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1 text-xs text-[var(--text-secondary)] md:flex"
            >
              <span className="h-2 w-2 rounded-full bg-emerald-600 dark:bg-emerald-400" />
              <span className="font-medium text-[var(--text-primary)]">Offline Engine Ready</span>
              <span className="text-[var(--text-muted)]">·</span>
              <span>{stats.total_certs.toLocaleString()} CAs</span>
            </div>
          ) : (
            <div className="flex items-center gap-2 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1 text-xs text-[var(--text-secondary)]">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--text-primary)]" />
              <span className="hidden sm:inline">{progress.message}</span>
              <span className="font-mono text-[11px]">{progress.percent}%</span>
            </div>
          )}

          <button
            type="button"
            onClick={onToggleDarkMode}
            aria-label={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            title={darkMode ? 'Switch to light mode' : 'Switch to dark mode'}
            className="flex h-8 w-8 items-center justify-center rounded-full border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-secondary)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
          >
            {darkMode ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>
      </div>
    </header>
  );
}
