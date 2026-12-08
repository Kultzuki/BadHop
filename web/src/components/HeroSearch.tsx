import { useState } from 'react';
import { ArrowRight, Check, Copy, Globe, Loader2, Lock, AlertCircle } from 'lucide-react';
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
    <section className="animate-fade-up pt-7 pb-6 text-center sm:pt-12 sm:pb-9">
      <div className="mx-auto max-w-3xl">
        <h1 className="font-display text-3xl font-bold tracking-tight text-[var(--text-primary)] sm:text-[40px] sm:leading-[1.12]">
          Check if your website’s HTTPS certificates are ready for 2027
        </h1>
        <p className="mx-auto mt-3 text-base font-semibold text-[var(--text-primary)]">
          One bad hop breaks HTTPS. Find it before your users do.
        </p>
        <p className="mx-auto mt-2 max-w-2xl text-[15px] leading-relaxed text-[var(--text-secondary)]">
          Chrome, Edge, and Windows are changing which certificate authorities they trust in early
          2027. Check how a website’s observed certificate chain fares under those policies.
        </p>

        {/* Primary Website Input Bar */}
        <form
          onSubmit={handleSubmit}
          className="mx-auto mt-7 flex max-w-2xl flex-col gap-2.5 sm:flex-row sm:items-center sm:rounded-2xl sm:border sm:border-[var(--border-hairline)] sm:bg-[var(--bg-card)] sm:p-1.5 sm:shadow-[var(--shadow-card)] sm:focus-within:border-[var(--border-strong)] sm:transition-all"
        >
          <div className="flex flex-1 items-center gap-3 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] px-4 py-3 sm:border-0 sm:bg-transparent sm:py-2.5">
            <Globe className="h-4.5 w-4.5 shrink-0 text-[var(--text-muted)]" />
            <input
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Paste or type any website (e.g. github.com, openai.com)..."
              aria-label="Website domain to check"
              className="w-full bg-transparent text-[15px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={!urlInput.trim() || isFetchingLive || isAuditing || !isReady}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-[#111111] px-5 py-3 text-sm font-semibold text-white transition-all hover:bg-[#27272A] disabled:cursor-not-allowed disabled:opacity-45 dark:bg-[#FAFAFA] dark:text-[#111111] dark:hover:bg-[#E4E4E7] sm:py-2.5"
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
        <div className="mx-auto mt-5 flex max-w-4xl flex-col items-center justify-between gap-3 border-t border-[var(--border-hairline)] pt-4 text-xs sm:flex-row">
          <div className="flex flex-wrap items-center justify-center gap-1.5 sm:justify-start">
            <span className="mr-1 text-[var(--text-muted)]">Try real examples:</span>
            {CASE_STUDIES.map((cs) => {
              const active = activeCaseId === cs.id && !liveHostLabel;
              return (
                <button
                  key={cs.id}
                  type="button"
                  onClick={() => onSelectCaseStudy(cs)}
                  disabled={isAuditing || isFetchingLive}
                  className={`rounded-full px-3 py-1 font-medium transition-all ${
                    active
                      ? 'bg-[#111111] text-white dark:bg-[#FAFAFA] dark:text-[#111111]'
                      : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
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
            className="inline-flex shrink-0 items-center gap-1.5 font-medium text-[var(--text-secondary)] transition-colors hover:text-[var(--text-primary)]"
          >
            <Lock className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            <span>Audit a Private Server / Docker File (100% Offline)</span>
            <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
}
