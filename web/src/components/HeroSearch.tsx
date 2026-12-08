import { useState } from 'react';
import { ArrowRight, Check, Copy, Globe, Loader2, Lock, AlertCircle, X } from 'lucide-react';
import { CASE_STUDIES, type CaseStudyPreset } from '../data/caseStudies';
import { copyToClipboard } from '../utils/clipboard';

interface HeroSearchProps {
  activeCaseId: string | null;
  liveHostLabel: string | null;
  isFetchingLive: boolean;
  isAuditing: boolean;
  isReady: boolean;
  liveError: string | null;
  onCheckWebsite: (rawInput: string) => void;
  onSelectCaseStudy: (preset: CaseStudyPreset) => void;
  onOpenOfflineModal: () => void;
}

export function HeroSearch({
  activeCaseId,
  liveHostLabel,
  isFetchingLive,
  isAuditing,
  isReady,
  liveError,
  onCheckWebsite,
  onSelectCaseStudy,
  onOpenOfflineModal,
}: HeroSearchProps) {
  const [urlInput, setUrlInput] = useState('');
  const [copiedCmd, setCopiedCmd] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || isFetchingLive || isAuditing || !isReady) return;
    onCheckWebsite(urlInput.trim());
  };

  const opensslFallbackCmd = `openssl s_client -showcerts -servername ${
    urlInput.trim().replace(/^https?:\/\//i, '').split(/[/?#:]/)[0] || 'example.com'
  } -connect ${
    urlInput.trim().replace(/^https?:\/\//i, '').split(/[/?#:]/)[0] || 'example.com'
  }:443 </dev/null 2>/dev/null`;

  const copyFallback = async () => {
    const ok = await copyToClipboard(opensslFallbackCmd);
    if (ok) {
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1800);
    }
  };

  return (
    <section className="animate-fade-up pt-6 pb-5 text-center sm:pt-9 sm:pb-7">
      <div className="mx-auto max-w-3xl">
        <h1 className="font-display text-[26px] font-extrabold leading-[1.15] tracking-tight text-[var(--text-primary)] sm:text-[38px] sm:leading-[1.12]">
          Check if your website’s HTTPS certificates are ready for 2027
        </h1>
        <p className="mx-auto mt-2.5 text-[15px] font-semibold text-[var(--text-primary)] sm:text-base">
          One bad hop breaks HTTPS. Find it before your users do.
        </p>
        <p className="mx-auto mt-1.5 max-w-2xl text-sm leading-relaxed text-[var(--text-secondary)] sm:text-[15px]">
          Chrome, Edge, and Windows are changing which certificate authorities they trust in early
          2027. Check how a website’s observed certificate chain fares under those policies.
        </p>

        {/* Primary Website Input Bar */}
        <form
          onSubmit={handleSubmit}
          className="mx-auto mt-6 flex max-w-2xl flex-col gap-2.5 sm:flex-row sm:items-center sm:rounded-2xl sm:border sm:border-[var(--border-hairline)] sm:bg-[var(--bg-card)] sm:p-1.5 sm:shadow-[var(--shadow-card)] sm:transition-all sm:focus-within:border-[var(--border-strong)] sm:focus-within:ring-4 sm:focus-within:ring-black/[0.04] dark:sm:focus-within:ring-white/[0.06]"
        >
          <div className="flex flex-1 items-center gap-2.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3.5 py-3 shadow-[var(--shadow-card)] transition-all focus-within:border-[var(--border-strong)] sm:border-0 sm:bg-transparent sm:px-3.5 sm:py-2 sm:shadow-none">
            <Globe className="h-4 w-4 shrink-0 text-[var(--text-muted)]" />
            <input
              type="text"
              inputMode="url"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste or type any website (e.g. github.com, openai.com)..."
              aria-label="Website domain to check"
              className="min-w-0 w-full bg-transparent text-[15px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
            />
            {urlInput && (
              <button
                type="button"
                onClick={() => setUrlInput('')}
                aria-label="Clear website input"
                className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[var(--text-muted)] transition-colors hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
          <button
            type="submit"
            disabled={!urlInput.trim() || isFetchingLive || isAuditing || !isReady}
            className="inline-flex min-h-[44px] shrink-0 items-center justify-center gap-2 rounded-xl bg-[#111111] px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition-all hover:bg-[#27272A] active:scale-[0.99] disabled:cursor-not-allowed disabled:opacity-45 dark:bg-[#FAFAFA] dark:text-[#111111] dark:hover:bg-[#E4E4E7] sm:min-h-[40px]"
          >
            {isFetchingLive ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Checking...
              </>
            ) : (
              <>
                Check Website
                <ArrowRight className="h-4 w-4" />
              </>
            )}
          </button>
        </form>

        {/* Live Error / Static Fallback Banner */}
        {liveError && (
          <div className="mx-auto mt-4 max-w-2xl rounded-xl border border-amber-200 bg-amber-50/90 p-4 text-left text-sm text-amber-950 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200">
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
              <div className="flex-1">
                <p className="font-medium">{liveError}</p>
                <p className="mt-1 text-xs text-amber-800 dark:text-amber-300/90">
                  You can still audit any website or internal server 100% offline by pasting its
                  certificate chain directly into the browser.
                </p>
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={onOpenOfflineModal}
                    className="rounded-lg bg-[#111111] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#27272A] dark:bg-[#FAFAFA] dark:text-[#111111]"
                  >
                    Paste Certificate Offline
                  </button>
                  <button
                    type="button"
                    onClick={copyFallback}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-300 bg-white/80 px-3 py-1.5 font-mono text-[11px] text-amber-950 hover:bg-white dark:border-amber-500/30 dark:bg-transparent dark:text-amber-200"
                  >
                    {copiedCmd ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                    {copiedCmd ? 'Copied openssl command' : 'Copy openssl command'}
                  </button>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Quiet Examples & Offline Private File Row */}
        <div className="mx-auto mt-5 flex max-w-4xl flex-col items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4 text-xs lg:flex-row">
          <div className="flex flex-wrap items-center justify-center gap-1.5 lg:justify-start">
            <span className="mr-0.5 text-[var(--text-muted)]">Try real examples:</span>
            {CASE_STUDIES.map((cs) => {
              const active = activeCaseId === cs.id && !liveHostLabel;
              return (
                <button
                  key={cs.id}
                  type="button"
                  onClick={() => onSelectCaseStudy(cs)}
                  disabled={isAuditing || isFetchingLive}
                  className={`min-h-[32px] rounded-full px-3 py-1 font-medium transition-all active:scale-[0.97] ${
                    active
                      ? 'bg-[#111111] text-white shadow-xs dark:bg-[#FAFAFA] dark:text-[#111111]'
                      : 'border border-[var(--border-hairline)] bg-[var(--bg-card)] text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {cs.shortTitle}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={onOpenOfflineModal}
            className="inline-flex min-h-[34px] shrink-0 items-center gap-1.5 rounded-full border border-emerald-200/80 bg-emerald-50/70 px-3.5 py-1.5 font-medium text-emerald-800 transition-all hover:border-emerald-300 hover:bg-emerald-50 active:scale-[0.98] dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:bg-emerald-500/15"
          >
            <Lock className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <span>Audit a Private Server / Docker File (100% Offline)</span>
            <ArrowRight className="h-3.5 w-3.5 shrink-0" />
          </button>
        </div>
      </div>
    </section>
  );
}
