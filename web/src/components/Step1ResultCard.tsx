import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Container,
  Globe,
  Monitor,
  ShieldAlert,
  Wrench,
  XCircle,
} from 'lucide-react';
import type { AuditResult, ClientProfile, StoreResult } from '../types/pki';

interface Step1ResultCardProps {
  audit: AuditResult;
  simDate: string;
  onSimDateChange: (date: string) => void;
  liveHostLabel: string | null;
  disabled?: boolean;
}

const TIMELINE_OPTIONS = [
  { date: '2026-12-08', label: 'Today' },
  { date: '2027-02-23', label: 'Feb 23, 2027' },
  { date: '2027-03-15', label: 'Mar 15, 2027' },
];

const BROWSER_META: Record<
  ClientProfile,
  { label: string; sub: string }
> = {
  windows_schannel: { label: 'Windows', sub: 'PCs & Servers' },
  chrome_edge: { label: 'Chrome & Edge', sub: 'Desktop & Android' },
  firefox: { label: 'Firefox', sub: 'Own Root Store' },
  apple: { label: 'Safari / Apple', sub: 'macOS & iPhone' },
  custom_bundle: { label: 'Docker / Server', sub: 'Container Bundle' },
};

function formatUtcDate(iso: string | undefined | null): string | null {
  if (!iso) return null;
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return iso.slice(0, 10);
  return new Date(ms).toLocaleDateString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  });
}

function doesLeafExpireBeforeDate(audit: AuditResult, date = audit.sim_date): boolean {
  const leafNaMs = Date.parse(audit.leaf.not_after);
  const simMs = Date.parse(`${date}T00:00:00Z`);
  if (Number.isNaN(leafNaMs) || Number.isNaN(simMs)) return false;
  return leafNaMs < simMs;
}

function getFriendlyVerdict(audit: AuditResult): {
  tone: 'emerald' | 'red' | 'amber';
  headline: string;
  summary: string;
  windowsNote?: string;
} {
  const host = audit.hostname || audit.leaf.display_name || 'This website';
  const leafExpiry = formatUtcDate(audit.leaf.not_after) || audit.leaf.not_after.slice(0, 10);
  const containerExposed = Boolean(audit.compromised_spki_alert?.custom_bundle_exposed);
  const chrome = audit.stores.chrome_edge;
  const windows = audit.stores.windows_schannel;
  const missingInter =
    audit.overall_verdict === 'WARN_MISSING_INTERMEDIATE_FRAGILE' ||
    Object.values(audit.stores).some((s) => s.reason_code === 'MISSING_INTERMEDIATE');
  const hostnameMismatch = Object.values(audit.stores).find(
    (s) => s.reason_code === 'LEAF_HOSTNAME_MISMATCH'
  );

  if (hostnameMismatch) {
    return {
      tone: 'red',
      headline: 'Certificate Does Not Match This Website Name',
      summary: hostnameMismatch.reason_detail,
    };
  }

  if (containerExposed) {
    return {
      tone: 'red',
      headline: 'Hacked Authority Trusted by Docker Container',
      summary: `Major web browsers already block this compromised certificate authority, but your Linux or Docker container root file still trusts it through a cross-signed copy.`,
    };
  }

  if (missingInter) {
    return {
      tone: 'amber',
      headline: 'Missing Certificate File on Your Server',
      summary: `${host} forgot to send its middle certificate. Firefox quietly fills it in from its built-in cache, while Chrome, Windows, and Safari cannot verify the site.`,
    };
  }

  if (audit.remediation?.verdict === 'CHAIN_SWAP_POSSIBLE' && audit.overall_verdict === 'FAIL') {
    return {
      tone: 'amber',
      headline: 'Easy Fix: Swap Your Chain File',
      summary: `Your website's own certificate is healthy, but it is currently linked to an older root authority that browsers are retiring. Swapping one chain file on your server fixes it with zero re-issuance.`,
    };
  }

  if (audit.overall_verdict === 'FAIL') {
    if (chrome.reason_code === 'CHROME_MAR2027_P256_CA_DISTRUST') {
      const authority = chrome.failing_cert || 'a certificate authority in the observed chain';
      const windowsRoot = windows.selected_path.at(-1);
      const windowsNote = windows.verdict === 'PASS' && windowsRoot
        ? `The Windows path found in this check ends at ${windowsRoot.display_name} and passes the February 23, 2027 P-256 root policy.`
        : undefined;

      if (doesLeafExpireBeforeDate(audit, '2027-03-15')) {
        return {
          tone: 'amber',
          headline: 'Renewal Warning: Chain Fails Mar 15, 2027 Policy',
          summary: `${host}'s observed certificate expires ${leafExpiry}. Its chain uses a P-256 CA (${authority}). If the renewal still chains through a P-256 CA, Chrome and Edge would reject that chain starting March 15, 2027.`,
          windowsNote,
        };
      }
      return {
        tone: 'red',
        headline: 'Observed Chain Fails Mar 15, 2027 Policy',
        summary: `${host}'s observed certificate expires ${leafExpiry}. Chrome and Edge would reject this chain under the March 15, 2027 policy because ${authority} uses P-256.`,
        windowsNote,
      };
    }
    if (windows.reason_code === 'WINDOWS_FEB2027_P256_ROOT_REMOVAL') {
      const root = windows.failing_cert || 'a P-256 root';
      if (doesLeafExpireBeforeDate(audit, '2027-02-23')) {
        return {
          tone: 'amber',
          headline: 'Renewal Warning: Chain Fails Feb 23, 2027 Policy',
          summary: `${host}'s observed certificate expires ${leafExpiry}. If the renewal still chains to the P-256 root ${root}, Windows would reject that path starting February 23, 2027.`,
        };
      }
      return {
        tone: 'red',
        headline: 'Observed Chain Fails Feb 23, 2027 Policy',
        summary: `${host}'s observed certificate expires ${leafExpiry}. Windows would reject this path under the February 23, 2027 policy because its trust anchor (${root}) uses P-256.`,
      };
    }
    return {
      tone: 'red',
      headline: 'Certificate Issue Detected',
      summary: `One or more browsers cannot trust ${host}'s certificate chain on ${audit.sim_date}. Review the failing browsers and the step-by-step fix below.`,
    };
  }

  return {
    tone: 'emerald',
    headline: 'Your Website Looks Good',
    summary: audit.is_policy_projection && doesLeafExpireBeforeDate(audit)
      ? `If ${host} renews under the same CA chain, that chain passes the checked policies for ${audit.sim_date}.`
      : `The observed chain for ${host} passes the checked client policies for ${audit.sim_date}.`,
  };
}

function getFriendlyStoreBadge(
  profile: ClientProfile,
  st: StoreResult,
  containerExposed: boolean
): { label: string; tone: 'emerald' | 'red' | 'amber' | 'neutral' } {
  if (profile === 'custom_bundle') {
    if (st.verdict === 'SKIPPED') return { label: 'Not Checked', tone: 'neutral' };
    if (containerExposed) return { label: 'Exposed', tone: 'red' };
    return st.verdict === 'PASS'
      ? { label: 'Trusted', tone: 'emerald' }
      : { label: 'Blocked', tone: 'red' };
  }
  if (st.verdict === 'PASS') {
    if (st.used_firefox_preload) return { label: 'Fragile', tone: 'amber' };
    return { label: 'Works', tone: 'emerald' };
  }
  if (st.reason_code === 'CHROME_MAR2027_P256_CA_DISTRUST') {
    return { label: 'Blocked Mar 15', tone: 'red' };
  }
  if (st.reason_code === 'WINDOWS_FEB2027_P256_ROOT_REMOVAL') {
    return { label: 'Blocked Feb 23', tone: 'red' };
  }
  if (st.reason_code === 'MISSING_INTERMEDIATE') {
    return { label: 'Missing Cert', tone: 'red' };
  }
  return { label: 'Blocked', tone: 'red' };
}

function getPlainStoreExplanation(
  profile: ClientProfile,
  st: StoreResult,
  containerExposed: boolean,
  simDate: string
): string {
  if (profile === 'custom_bundle' && containerExposed) {
    return 'Your Docker or Linux container root bundle still trusts a cross-signed copy of this compromised certificate authority, even though web browsers already block it.';
  }
  if (st.verdict === 'PASS') {
    if (st.used_firefox_preload) {
      return 'Firefox connects only because it quietly filled in the missing middle certificate from its built-in cache. Other browsers will still fail.';
    }
    const rootName = st.selected_path[st.selected_path.length - 1]?.display_name;
    if (profile === 'windows_schannel' && simDate >= '2027-02-23') {
      return `Not directly hit by Windows' announced Feb 23, 2027 P-256 root removal (no P-256 root in this chain).${
        rootName ? ` Verified cleanly to the trusted root "${rootName}".` : ''
      }`;
    }
    return rootName
      ? `Verified cleanly all the way to the trusted root "${rootName}".`
      : 'Verified cleanly with no issues.';
  }
  if (st.reason_code === 'CHROME_MAR2027_P256_CA_DISTRUST') {
    return `Starting March 15, 2027, Chrome and Edge will block all certificate authorities that use older P-256 keys. "${st.failing_cert || 'An issuer in this chain'}" uses P-256.`;
  }
  if (st.reason_code === 'WINDOWS_FEB2027_P256_ROOT_REMOVAL') {
    return `Starting February 23, 2027, Windows removes older P-256 root authorities. "${st.failing_cert || 'The root in this chain'}" is being removed.`;
  }
  if (st.reason_code === 'MISSING_INTERMEDIATE') {
    return 'The web server did not send its middle (intermediate) certificate, so this browser cannot connect the website to a trusted root.';
  }
  if (st.reason_code === 'EMUDHRA_OCT2026_WEAK_KEY' || st.reason_code === 'MOZILLA_ONECRL_REVOKED' || st.reason_code === 'CERT_REVOKED') {
    return 'This certificate authority was revoked after a security incident and is actively blocked by this browser.';
  }
  return st.reason_detail;
}

export function Step1ResultCard({
  audit,
  simDate,
  onSimDateChange,
  liveHostLabel,
  disabled = false,
}: Step1ResultCardProps) {
  const [expandedStore, setExpandedStore] = useState<ClientProfile | null>(null);
  const verdict = getFriendlyVerdict(audit);
  const leafExpiry = formatUtcDate(audit.leaf.not_after) || audit.leaf.not_after?.slice(0, 10) || '';
  const leafExpiresBeforeCutoff = doesLeafExpireBeforeDate(audit);
  const showPolicyProjectionCallout =
    Boolean(audit.is_policy_projection) &&
    leafExpiresBeforeCutoff &&
    audit.sim_date >= '2027-02-23';
  const containerExposed = Boolean(audit.compromised_spki_alert?.custom_bundle_exposed);
  const hasBundle = audit.stores.custom_bundle.verdict !== 'SKIPPED';

  const visibleProfiles: ClientProfile[] = hasBundle
    ? ['windows_schannel', 'chrome_edge', 'firefox', 'apple', 'custom_bundle']
    : ['windows_schannel', 'chrome_edge', 'firefox', 'apple'];

  useEffect(() => {
    if (expandedStore && !visibleProfiles.includes(expandedStore)) {
      setExpandedStore(null);
    }
  }, [expandedStore, hasBundle, audit.leaf.sha256, audit.sim_date]);

  const toneStyles = {
    emerald: {
      badge: 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-500/10 dark:text-emerald-300 dark:border-emerald-500/30',
      iconWrap: 'bg-emerald-50 text-emerald-600 ring-1 ring-emerald-500/15 dark:bg-emerald-500/15 dark:text-emerald-400',
      accent: 'border-t-[3px] border-t-emerald-500/80',
    },
    red: {
      badge: 'bg-red-50 text-red-700 border-red-200 dark:bg-red-500/10 dark:text-red-300 dark:border-red-500/30',
      iconWrap: 'bg-red-50 text-red-600 ring-1 ring-red-500/15 dark:bg-red-500/15 dark:text-red-400',
      accent: 'border-t-[3px] border-t-red-500/80',
    },
    amber: {
      badge: 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:border-amber-500/30',
      iconWrap: 'bg-amber-50 text-amber-600 ring-1 ring-amber-500/15 dark:bg-amber-500/15 dark:text-amber-400',
      accent: 'border-t-[3px] border-t-amber-500/80',
    },
  }[verdict.tone];

  const VerdictIcon =
    verdict.tone === 'emerald'
      ? CheckCircle2
      : verdict.headline.startsWith('Easy Fix')
        ? Wrench
        : verdict.tone === 'amber'
          ? AlertTriangle
          : ShieldAlert;

  return (
    <section className={`editorial-card animate-stagger-1 rounded-2xl p-4 sm:p-6 ${toneStyles.accent}`}>
      {/* Top Row: Step 1 Label + Date Switcher */}
      <div className="flex flex-col justify-between gap-4 border-b border-[var(--border-hairline)] pb-5 sm:flex-row sm:items-center">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            Step 1 · Result
          </span>
          <span className="text-[var(--border-strong)]">/</span>
          <span className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--text-primary)]">
            <Globe className="h-3.5 w-3.5 text-[var(--text-muted)]" />
            {liveHostLabel || audit.hostname || audit.leaf.display_name}
          </span>
          {liveHostLabel && (
            <span className="rounded-full bg-emerald-50 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
              Live Check
            </span>
          )}
          {leafExpiry && (
            <span className="rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--text-secondary)]">
              Current cert expires {leafExpiry}
            </span>
          )}
        </div>

        {/* Clean Check Date Segmented Control */}
        <div className="flex min-w-0 flex-col items-start gap-1.5 sm:flex-row sm:items-center sm:gap-2.5">
          <span className="text-xs font-medium text-[var(--text-muted)]">Check Date:</span>
          <div
            role="group"
            aria-label="Check Date"
            className="grid w-full grid-cols-3 rounded-xl border sm:inline-flex sm:w-auto border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5"
          >
            {TIMELINE_OPTIONS.map((opt) => {
              const active = simDate === opt.date;
              return (
                <button
                  key={opt.date}
                  type="button"
                  disabled={disabled}
                  onClick={() => onSimDateChange(opt.date)}
                  className={`min-h-10 rounded-lg px-1.5 py-1.5 text-xs sm:px-3 font-medium transition-all disabled:cursor-not-allowed disabled:opacity-50 ${
                    active
                      ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-[0_1px_2px_rgba(0,0,0,0.08)]'
                      : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Main Plain-English Verdict */}
      <div className="mt-6 flex flex-col gap-4 sm:flex-row sm:items-start">
        <div
          className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl ${toneStyles.iconWrap}`}
        >
          <VerdictIcon className="h-6 w-6" />
        </div>
        <div className="min-w-0 flex-1">
          <h2 className="font-display text-2xl font-bold text-[var(--text-primary)] sm:text-[26px]">
            {verdict.headline}
          </h2>
          <p className="mt-1.5 max-w-3xl text-[15px] leading-relaxed text-[var(--text-secondary)]">
            {verdict.summary}
          </p>
          {verdict.windowsNote && (
            <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-[var(--text-muted)]">
              {verdict.windowsNote}
            </p>
          )}
        </div>
      </div>

      {/* Policy Projection Callout */}
      {showPolicyProjectionCallout && (
        <div className="mt-4 flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl border border-amber-200/80 bg-amber-50/70 px-3.5 py-2.5 text-xs text-amber-900 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-200">
          <span className="font-semibold">Policy Projection</span>
          <span className="text-amber-800/90 dark:text-amber-200/90">
            Current cert expires <strong className="font-semibold">{leafExpiry}</strong> (before{' '}
            {audit.sim_date}). BadHop is projecting CA chain survival assuming renewal under the
            same issuing CA.
          </span>
        </div>
      )}

      {/* 1-Row Browser Status Strip */}
      <div className="mt-5">
        <div className="mb-2.5 flex flex-wrap items-center justify-between gap-1 text-xs text-[var(--text-muted)]">
          <span className="font-medium">How browsers and servers see this website</span>
          <span>Tap or click any tile for details</span>
        </div>

        <div
          className={`grid grid-cols-1 gap-2.5 sm:grid-cols-2 sm:gap-3 ${
            visibleProfiles.length === 5 ? 'lg:grid-cols-5' : 'lg:grid-cols-4'
          }`}
        >
          {visibleProfiles.map((profile) => {
            const st = audit.stores[profile];
            const meta = BROWSER_META[profile];
            const badge = getFriendlyStoreBadge(profile, st, containerExposed);
            const isSelected = expandedStore === profile;

            const badgeClass = {
              emerald:
                'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300',
              red: 'bg-red-50 text-red-700 dark:bg-red-500/15 dark:text-red-300',
              amber: 'bg-amber-50 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300',
              neutral: 'bg-[var(--bg-subtle)] text-[var(--text-muted)]',
            }[badge.tone];

            const Icon =
              profile === 'custom_bundle'
                ? Container
                : badge.tone === 'emerald'
                  ? CheckCircle2
                  : badge.tone === 'amber'
                    ? AlertTriangle
                    : XCircle;

            const iconColor = {
              emerald: 'text-emerald-600 dark:text-emerald-400',
              red: 'text-red-600 dark:text-red-400',
              amber: 'text-amber-600 dark:text-amber-400',
              neutral: 'text-[var(--text-muted)]',
            }[badge.tone];

            return (
              <button
                key={profile}
                type="button"
                onClick={() => setExpandedStore(isSelected ? null : profile)}
                className={`group flex min-h-[78px] flex-col justify-between rounded-xl border p-3.5 text-left transition-all active:scale-[0.99] ${
                  isSelected
                    ? 'border-[var(--text-primary)] bg-[var(--bg-subtle)] shadow-xs'
                    : 'border-[var(--border-hairline)] bg-[var(--bg-card)] hover:-translate-y-[1px] hover:border-[var(--border-strong)] hover:bg-[var(--bg-subtle)]/50 hover:shadow-[var(--shadow-card)]'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Icon className={`h-4 w-4 shrink-0 ${iconColor}`} />
                    <span className="text-sm font-semibold text-[var(--text-primary)]">
                      {meta.label}
                    </span>
                  </div>
                  <ChevronDown
                    className={`h-3.5 w-3.5 text-[var(--text-muted)] transition-transform ${
                      isSelected ? 'rotate-180' : ''
                    }`}
                  />
                </div>
                <div className="mt-3 flex items-center justify-between gap-2">
                  <span className="text-[11px] text-[var(--text-muted)]">{meta.sub}</span>
                  <span className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${badgeClass}`}>
                    {badge.label}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Expanded Plain-English Browser Explanation */}
        {expandedStore && visibleProfiles.includes(expandedStore) && (
          <div className="animate-fade-up mt-3 flex items-start gap-3 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-4 py-3.5 text-sm text-[var(--text-secondary)]">
            <Monitor className="mt-0.5 h-4 w-4 shrink-0 text-[var(--text-primary)]" />
            <div>
              <span className="font-semibold text-[var(--text-primary)]">
                {BROWSER_META[expandedStore].label}:{' '}
              </span>
              {getPlainStoreExplanation(
                expandedStore,
                audit.stores[expandedStore],
                containerExposed,
                audit.sim_date
              )}
            </div>
          </div>
        )}
      </div>

      {liveHostLabel && (
        <p className="mt-4 border-t border-[var(--border-hairline)] pt-3 text-[11px] text-[var(--text-muted)]">
          Reflects the chain served to this TLS connection; CDNs can serve different chains to
          different clients.
        </p>
      )}
    </section>
  );
}
