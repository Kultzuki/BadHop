import { useState } from 'react';
import {
  ArrowRight,
  Calendar,
  Cpu,
  FileWarning,
  GitBranch,
  Lock,
} from 'lucide-react';

interface HowItWorksPageProps {
  onStartChecking: () => void;
}

const GUIDE_STEPS = [
  {
    id: 'passports',
    number: '01',
    icon: GitBranch,
    title: 'Passports & Bosses: How HTTPS Trust Works',
    summary:
      'Think of your website’s HTTPS certificate like a passport. Browsers only trust it if a trusted authority stamped it.',
    details: [
      'Your website shows visitors its own certificate (the passport).',
      'That certificate was signed by a Security Issuer (an intermediate authority like Google WE1 or Let’s Encrypt).',
      'That issuer was signed by a Root Vault pre-installed inside Windows, Chrome, Firefox, and Apple devices.',
      'Because certificate companies cross-sign each other’s keys, internet trust is a multi-path web (a graph) — not a simple straight line.',
    ],
  },
  {
    id: 'mar2027',
    number: '02',
    icon: Calendar,
    title: 'Why February 23 & March 15, 2027 Matter',
    summary:
      'Major browsers are retiring older P-256 certificate authority keys in early 2027 — affecting roughly a quarter of the web.',
    details: [
      'February 23, 2027: Windows removes 5 Microsoft Windows P-256 root certificates across 4 keys (Chrome trusts 3 P-256 roots).',
      'March 15, 2027: Chrome and Edge stop trusting ALL P-256 certificate authorities (both roots and middle issuers) with zero grace period.',
      'Important nuance: Your website’s own P-256 key is still completely fine! Only P-256 signing authorities are being retired.',
      'Sometimes you only need to swap a chain file on your server; other times (like neo4j.com) you must issue a fresh certificate.',
    ],
  },
  {
    id: 'missing',
    number: '03',
    icon: FileWarning,
    title: 'Why a Missing Certificate Breaks Chrome (But Not Firefox)',
    summary:
      'A classic hidden server bug: your site works on your own laptop in Firefox, while customers on Chrome and Safari see a security error.',
    details: [
      'Web servers are supposed to send both their own certificate AND the middle issuer certificate (fullchain.pem).',
      'If a server forgets the middle certificate, Chrome, Windows, and Safari reject the connection.',
      'Firefox quietly downloads and caches 1,851 middle certificates in the background — accidentally hiding the bug from you until customers complain.',
      'BadHop simulates all 5 client stores accurately so you catch this split-brain failure before it reaches users.',
    ],
  },
  {
    id: 'offline',
    number: '04',
    icon: Cpu,
    title: 'How BadHop Runs 100% Offline with Relate',
    summary:
      'Private server and Docker audits never upload a single byte — the entire 6,295-CA Relate graph database runs right inside your browser.',
    details: [
      'BadHop compiles official public datasets from CCADB, Mozilla Remote Settings, and Mozilla OneCRL into a cryptographically verified graph.',
      'Your browser loads the entire graph into @relate/relate-wasm inside a dedicated background Web Worker in about 1.3 seconds.',
      'When you paste a private PEM file or Docker ca-certificates.crt bundle, every signature check and Cypher graph query runs locally with zero network requests.',
    ],
  },
];

export function HowItWorksPage({ onStartChecking }: HowItWorksPageProps) {
  const [activeId, setActiveId] = useState<string>(GUIDE_STEPS[0].id);
  const current = GUIDE_STEPS.find((s) => s.id === activeId) ?? GUIDE_STEPS[0];

  return (
    <div className="mx-auto max-w-5xl px-5 py-10 sm:px-6 sm:py-12">
      <div className="animate-fade-up max-w-2xl">
        <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          Plain-English Guide
        </div>
        <h1 className="mt-1 font-display text-3xl font-bold text-[var(--text-primary)] sm:text-4xl">
          How HTTPS Trust Works — Without the Jargon
        </h1>
        <p className="mt-3 text-[15px] leading-relaxed text-[var(--text-secondary)]">
          Click through the four steps below to understand why websites break in 2027, why Docker
          containers stay exposed to hacked authorities, and how BadHop checks everything safely.
        </p>
      </div>

      {/* 4 Interactive Step Cards */}
      <div className="animate-stagger-1 mt-8 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {GUIDE_STEPS.map((step) => {
          const active = step.id === activeId;
          const Icon = step.icon;
          return (
            <button
              key={step.id}
              type="button"
              onClick={() => setActiveId(step.id)}
              className={`flex flex-col rounded-2xl border p-5 text-left transition-all ${
                active
                  ? 'border-[var(--text-primary)] bg-[var(--bg-card)] shadow-[var(--shadow-card)]'
                  : 'border-[var(--border-hairline)] bg-[var(--bg-card)]/60 hover:border-[var(--border-strong)] hover:bg-[var(--bg-card)]'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs font-semibold text-[var(--text-muted)]">
                  {step.number}
                </span>
                <div
                  className={`flex h-8 w-8 items-center justify-center rounded-xl ${
                    active
                      ? 'bg-[#111111] text-white dark:bg-[#FAFAFA] dark:text-[#111111]'
                      : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)]'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </div>
              </div>
              <h2 className="mt-4 font-display text-[15px] font-bold leading-snug text-[var(--text-primary)]">
                {step.title}
              </h2>
            </button>
          );
        })}
      </div>

      {/* Active Step Deep-Dive Panel */}
      <div
        key={current.id}
        className="editorial-card animate-fade-up mt-6 rounded-2xl p-6 sm:p-8"
      >
        <div className="flex items-center gap-2 font-mono text-xs font-semibold text-[var(--text-muted)]">
          <span>STEP {current.number} OF 04</span>
        </div>
        <h3 className="mt-1 font-display text-2xl font-bold text-[var(--text-primary)]">
          {current.title}
        </h3>
        <p className="mt-2 max-w-3xl text-[15px] leading-relaxed text-[var(--text-secondary)]">
          {current.summary}
        </p>

        <ul className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2">
          {current.details.map((line, i) => (
            <li
              key={i}
              className="flex items-start gap-3 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/70 p-4 text-sm leading-relaxed text-[var(--text-primary)]"
            >
              <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-[var(--bg-card)] font-mono text-[11px] font-semibold text-[var(--text-secondary)]">
                {i + 1}
              </span>
              <span>{line}</span>
            </li>
          ))}
        </ul>
      </div>

      {/* Bottom CTA */}
      <div className="editorial-card animate-stagger-2 mt-8 flex flex-col items-start justify-between gap-4 rounded-2xl p-6 sm:flex-row sm:items-center">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-50 text-emerald-600 dark:bg-emerald-500/15 dark:text-emerald-400">
            <Lock className="h-5 w-5" />
          </div>
          <div>
            <div className="font-display text-base font-bold text-[var(--text-primary)]">
              Ready to check your own website?
            </div>
            <div className="text-xs text-[var(--text-secondary)]">
              Enter any public domain or audit a private certificate file 100% offline.
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onStartChecking}
          className="inline-flex shrink-0 items-center gap-2 rounded-xl bg-[#111111] px-5 py-2.5 text-sm font-semibold text-white transition hover:bg-[#27272A] dark:bg-[#FAFAFA] dark:text-[#111111]"
        >
          <span>Check a Website Now</span>
          <ArrowRight className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
}
