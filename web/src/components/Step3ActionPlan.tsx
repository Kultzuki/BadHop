import { useState } from 'react';
import { ArrowRight, Check, CheckCircle2, Copy, ShieldCheck } from 'lucide-react';
import type { AuditResult, LiveCaaLookup } from '../types/pki';
import { copyToClipboard } from '../utils/clipboard';

interface Step3ActionPlanProps {
  audit: AuditResult;
  liveCaa: LiveCaaLookup | null;
  onExploreImpact: () => void;
}

export function Step3ActionPlan({
  audit,
  liveCaa,
  onExploreImpact,
}: Step3ActionPlanProps) {
  const [copied, setCopied] = useState(false);

  const host = audit.hostname || audit.leaf.display_name || 'your website';
  const containerExposed = Boolean(audit.compromised_spki_alert?.custom_bundle_exposed);
  const missingInter =
    audit.overall_verdict === 'WARN_MISSING_INTERMEDIATE_FRAGILE' ||
    Object.values(audit.stores).some((s) => s.reason_code === 'MISSING_INTERMEDIATE');
  const rem = audit.remediation;
  const caa = rem?.caa_migration;

  // Step 1 copy
  let step1Title = 'No Certificate Changes Needed';
  const expiresBeforeSimDate = Date.parse(audit.leaf.not_after) < Date.parse(audit.sim_date);
  let step1Body = audit.is_policy_projection && expiresBeforeSimDate
    ? `If ${host} renews under the same CA chain, the chain passes the checked policies for ${audit.sim_date}. Keep your normal renewal running.`
    : `The observed chain for ${host} passes the checked policies for ${audit.sim_date}. Keep your normal renewal running.`;

  if (containerExposed) {
    step1Title = 'Update Your Docker / Linux Root Bundle Immediately';
    step1Body =
      'Web browsers already block this compromised authority, but your container root bundle (ca-certificates.crt) still trusts a cross-signed copy. Rebuild your container base image and update the ca-certificates package immediately.';
  } else if (missingInter) {
    const missingName = audit.stores.firefox.selected_path[1]?.display_name || 'the middle certificate';
    step1Title = 'Send the Full Certificate Chain from Your Server';
    step1Body = `Your web server forgot to include the middle certificate (${missingName}). Update your Nginx, Apache, or hosting SSL settings to serve fullchain.pem instead of cert.pem.`;
  } else if (rem?.verdict === 'CHAIN_SWAP_POSSIBLE') {
    const swapTarget = rem.alternate_cross_certs[0]?.display_name || 'the clean alternate root';
    step1Title = 'Swap Your Server’s Chain File (No New Certificate Needed)';
    step1Body = `Good news — your website’s certificate itself is fine! Update the intermediate chain file on your server to route through "${swapTarget}" instead of the older retiring root.`;
  } else if (rem?.verdict === 'LEAF_REISSUANCE_MANDATORY') {
    if (audit.stores.chrome_edge.reason_code === 'CHROME_MAR2027_P256_CA_DISTRUST') {
      const cutoff = Date.parse('2027-03-15');
      const expiration = Date.parse(audit.leaf.not_after);
      const deadline = new Date(Number.isFinite(expiration) ? Math.min(expiration, cutoff) : cutoff);
      const deadlineLabel = deadline.toLocaleDateString('en-US', {
        month: 'long', day: 'numeric', year: 'numeric', timeZone: 'UTC',
      });
      step1Title = 'Renew Using a Chain Without P-256 CAs';
      step1Body = `Deploy a certificate that chains through RSA or P-384 CAs before ${deadlineLabel}. A renewal that still uses a P-256 CA would fail the Chrome and Edge policy starting March 15, 2027.`;
    } else {
      step1Title = 'Replace the Certificate';
      step1Body = rem.explanation;
    }
  }

  // Step 2 reports the same CAA policy and candidate identifiers sent to the worker.
  let step2Title = 'DNS CAA Not Checked';
  let step2Body = 'Verify CAA for each DNS name on the certificate before switching providers.';

  if (rem?.verdict === 'CHAIN_SWAP_POSSIBLE') {
    step2Title = 'No DNS Changes Needed';
    step2Body =
      'Because you only need to swap the intermediate chain file on your server, your DNS records do not need any updates.';
  } else if (liveCaa?.caa_policy === 'unknown') {
    step2Title = 'DNS CAA Lookup Unavailable';
    step2Body = 'The live check could not verify CAA for every DNS name on the certificate. Check those records before switching providers.';
  } else if (liveCaa?.caa_policy === 'unrestricted' || liveCaa?.caa_status === 'none') {
    step2Title = 'Live DNS CAA Verified — No Restrictions Found';
    step2Body =
      'Live DNS CAA verified — no issuance restrictions were found for the DNS names on this certificate.';
  } else if (liveCaa?.caa_policy === 'blocked') {
    step2Title = 'DNS CAA Blocks New Certificates';
    step2Body = 'At least one DNS name has an applicable CAA policy with no authorized issuer. Review its records before renewing.';
  } else if (liveCaa?.caa_policy === 'restricted' && liveCaa.caa_domains.length === 0) {
    step2Title = 'No Shared CAA Issuer Identifier';
    step2Body = 'The DNS names list different issuer identifiers in their applicable CAA records. Confirm which CA can issue for all of the names before switching.';
  } else if (caa?.status === 'ZERO_DNS_CHANGE_MIGRATION') {
    const sampleProviders = Array.from(
      new Set(caa.authorized_clean_intermediates.map((o) => o.ca_owner))
    )
      .slice(0, 3)
      .join(', ');
    if (caa.caa_source === 'live_dns') {
      step2Title = 'Candidate Clean Issuers Match Live DNS CAA';
      step2Body = `Clean 2027-ready providers${
        sampleProviders ? ` (${sampleProviders})` : ''
      } match issuer identifiers common to the applicable DNS CAA records. Confirm any account and validation-method restrictions with the provider before renewing.`;
    } else {
      step2Title = 'Candidate Clean Issuers Match Supplied CAA';
      step2Body = `Clean 2027-ready providers${
        sampleProviders ? ` (${sampleProviders})` : ''
      } match the supplied CAA tags. Verify your live DNS CAA records (including issuewild and parameters) before switching.`;
    }
  } else if (caa?.status === 'CAA_LOCK_IN_WARNING') {
    step2Title = 'No Compatible Issuer Found in the Graph';
    step2Body =
      'BadHop found no compatible chain for the CAA issuer identifiers it checked. Confirm the provider’s issuance options before editing DNS.';
  } else if (liveCaa?.caa_status === 'found' || liveCaa?.caa_policy === 'restricted') {
    const authorizedList = liveCaa.caa_domains.join(', ');
    step2Title = 'Live DNS CAA Verified';
    step2Body = authorizedList
      ? `Live DNS CAA verified — authorized issuer(s): ${authorizedList}. Review these records if you plan to switch certificate providers.`
      : 'Live DNS CAA verified — issuance restrictions were found for the certificate’s DNS names. Review them if you switch providers.';
  }

  const buildChecklistText = () => {
    const lines = [
      `BadHop HTTPS Readiness Checklist — ${host} (${audit.sim_date})`,
      '',
      `1. ${step1Title}`,
      `   ${step1Body}`,
      '',
      `2. ${step2Title}`,
      `   ${step2Body}`,
      '',
      'Browser Summary:',
      `- Windows: ${audit.stores.windows_schannel.verdict}`,
      `- Chrome & Edge: ${audit.stores.chrome_edge.verdict}`,
      `- Firefox: ${audit.stores.firefox.verdict}${audit.stores.firefox.used_firefox_preload ? ' (Fragile: missing intermediate)' : ''}`,
      `- Safari / Apple: ${audit.stores.apple.verdict}`,
    ];
    if (audit.stores.custom_bundle.verdict !== 'SKIPPED') {
      lines.push(
        `- Docker / Container Bundle: ${containerExposed ? 'EXPOSED' : audit.stores.custom_bundle.verdict}`
      );
    }
    return lines.join('\n');
  };

  const handleCopy = async () => {
    const ok = await copyToClipboard(buildChecklistText());
    if (ok) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <section className="editorial-card animate-stagger-3 rounded-2xl p-6 sm:p-7">
      <div className="border-b border-[var(--border-hairline)] pb-4">
        <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          Step 3 · Action Plan
        </div>
        <h3 className="mt-0.5 font-display text-xl font-bold text-[var(--text-primary)]">
          What You Need to Change
        </h3>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-4 md:grid-cols-3">
        {/* Step 1 Card */}
        <div className="flex flex-col rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/65 p-5">
          <div className="flex items-center gap-2.5">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#111111] text-xs font-bold text-white dark:bg-[#FAFAFA] dark:text-[#111111]">
              1
            </span>
            <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              The Exact Fix
            </span>
          </div>
          <h4 className="mt-3 font-display text-[15px] font-bold text-[var(--text-primary)]">
            {step1Title}
          </h4>
          <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">{step1Body}</p>
        </div>

        {/* Step 2 Card */}
        <div className="flex flex-col rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/65 p-5">
          <div className="flex items-center gap-2.5">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#111111] text-xs font-bold text-white dark:bg-[#FAFAFA] dark:text-[#111111]">
              2
            </span>
            <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              DNS Settings Check
            </span>
          </div>
          <h4 className="mt-3 flex items-center gap-1.5 font-display text-[15px] font-bold text-[var(--text-primary)]">
            {caa?.status === 'ZERO_DNS_CHANGE_MIGRATION' && (
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            )}
            {step2Title}
          </h4>
          <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">{step2Body}</p>
        </div>

        {/* Step 3 Card */}
        <div className="flex flex-col justify-between rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/65 p-5">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="flex h-6 w-6 items-center justify-center rounded-full bg-[#111111] text-xs font-bold text-white dark:bg-[#FAFAFA] dark:text-[#111111]">
                3
              </span>
              <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Share or Explore
              </span>
            </div>
            <h4 className="mt-3 font-display text-[15px] font-bold text-[var(--text-primary)]">
              Send to Your Team
            </h4>
            <p className="mt-2 text-xs leading-relaxed text-[var(--text-secondary)]">
              Copy a plain-English checklist for your developer or hosting support, or inspect the
              global 2027 impact across all 6,295 CAs.
            </p>
          </div>

          <div className="mt-4 flex flex-col gap-2">
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-[#111111] px-3.5 py-2.5 text-xs font-semibold text-white transition hover:bg-[#27272A] dark:bg-[#FAFAFA] dark:text-[#111111] dark:hover:bg-[#E4E4E7]"
            >
              {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copied ? 'Copied Plain-English Checklist' : 'Copy Plain-English Checklist'}
            </button>
            <button
              type="button"
              onClick={onExploreImpact}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3.5 py-2 text-xs font-semibold text-[var(--text-primary)] transition hover:bg-[var(--bg-hover)]"
            >
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
              <span>Next: See Worldwide 2027 Impact</span>
              <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
