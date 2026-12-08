import { useState } from 'react';
import {
  Check,
  ChevronDown,
  Code2,
  Copy,
  Play,
  ShieldOff,
  Terminal,
} from 'lucide-react';
import type { AuditResult, CustomCypherResult } from '../types/pki';
import { copyToClipboard } from '../utils/clipboard';

interface DeveloperDetailsSectionProps {
  audit: AuditResult;
  whatIfOwner: string;
  onWhatIfOwnerChange: (owner: string) => void;
  topCaOwners: string[];
  onRunCypher: (query: string, params?: Record<string, unknown>) => Promise<CustomCypherResult>;
  isReady: boolean;
  disabled?: boolean;
}

const PRESET_QUERIES = [
  {
    label: 'Top P-256 CA Owners',
    query: `MATCH (c:CACert)-[:OWNED_BY]->(o:CAOwner)
WHERE c.is_p256_ca = true AND c.record_type = 'Intermediate'
RETURN o.name AS ca_owner, count(c) AS p256_intermediates
ORDER BY p256_intermediates DESC
LIMIT 10`,
  },
  {
    label: 'Oct 2026 eMudhra Cross-Signs',
    query: `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(other:CACert)
WHERE c.emudhra_weak_key_compromised = true AND c.ca_owner <> other.ca_owner
RETURN DISTINCT c.subject_cn AS ca, c.ca_owner AS owner_a, other.ca_owner AS owner_b
LIMIT 15`,
  },
  {
    label: 'Firefox Preload Count',
    query: `MATCH (c:CACert)
WHERE c.in_firefox_preload = true
RETURN count(c) AS firefox_preloaded_intermediates`,
  },
];

export function DeveloperDetailsSection({
  audit,
  whatIfOwner,
  onWhatIfOwnerChange,
  topCaOwners,
  onRunCypher,
  isReady,
  disabled = false,
}: DeveloperDetailsSectionProps) {
  const [open, setOpen] = useState(false);
  const [cypherInput, setCypherInput] = useState(PRESET_QUERIES[0].query);
  const [cypherResult, setCypherResult] = useState<CustomCypherResult | null>(null);
  const [running, setRunning] = useState(false);
  const [copiedCli, setCopiedCli] = useState(false);

  const lastQuery = audit.cypher_log[audit.cypher_log.length - 1] ?? null;
  const host = audit.hostname || 'neo4j.com';
  const cliCommand = `badhop live ${host} --date ${audit.sim_date}`;

  const handleRun = async (q: string) => {
    if (!isReady) return;
    setRunning(true);
    try {
      const res = await onRunCypher(q);
      setCypherResult(res);
    } catch (err) {
      setCypherResult({
        columns: [],
        rows: [],
        elapsed_ms: 0,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="editorial-card overflow-hidden rounded-2xl">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex w-full items-center justify-between gap-4 px-6 py-4 text-left transition-colors hover:bg-[var(--bg-subtle)]/60"
      >
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-subtle)] text-[var(--text-secondary)]">
            <Code2 className="h-4 w-4" />
          </div>
          <div>
            <div className="text-sm font-semibold text-[var(--text-primary)]">
              Developer &amp; Relate Graph Details
            </div>
            <div className="text-xs text-[var(--text-muted)]">
              RFC 5280 verdict codes, What-If CA distrust, Live Relate WASM Cypher console &amp;
              CLI/MCP
            </div>
          </div>
        </div>
        <div className="flex items-center gap-3">
          {lastQuery && (
            <span className="hidden rounded-full bg-[var(--bg-subtle)] px-2.5 py-1 font-mono text-[11px] text-[var(--text-secondary)] sm:inline">
              Last Cypher: {lastQuery.elapsed_ms.toFixed(1)} ms
            </span>
          )}
          <ChevronDown
            className={`h-4 w-4 text-[var(--text-muted)] transition-transform duration-200 ${
              open ? 'rotate-180' : ''
            }`}
          />
        </div>
      </button>

      {open && (
        <div className="animate-fade-up space-y-6 border-t border-[var(--border-hairline)] px-6 py-6">
          {/* Technical Verdict Codes & What-If */}
          <div className="grid grid-cols-1 gap-4 [&>*]:min-w-0 lg:grid-cols-2">
            <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 p-4">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                RFC 5280 &amp; Mode A / Mode B Verdict Codes
              </div>
              <div className="mt-3 space-y-2 font-mono text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[var(--text-muted)]">overall_verdict</span>
                  <span className="font-semibold text-[var(--text-primary)]">
                    {audit.overall_verdict}
                  </span>
                </div>
                {audit.remediation && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">remediation.verdict</span>
                    <span className="font-semibold text-[var(--text-primary)]">
                      {audit.remediation.verdict}
                    </span>
                  </div>
                )}
                {audit.remediation?.caa_migration && (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[var(--text-muted)]">caa_migration.status</span>
                    <span className="font-semibold text-[var(--text-primary)]">
                      {audit.remediation.caa_migration.status}
                    </span>
                  </div>
                )}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[var(--text-muted)]">policy_projection</span>
                  <span className="text-[var(--text-primary)]">
                    {audit.is_policy_projection ? 'true (90-day leaf)' : 'false'}
                  </span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[var(--text-muted)]">aki_serial_pinned</span>
                  <span className="text-[var(--text-primary)]">
                    {audit.leaf.aki_serial_pinned ? 'true' : 'false'}
                  </span>
                </div>
                <div className="mt-2 border-t border-[var(--border-hairline)] pt-2 space-y-1.5">
                  {Object.values(audit.stores).map((st) => (
                    <div key={st.profile} className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="text-[var(--text-muted)]">{st.profile}</span>
                      <span className="text-[var(--text-primary)]">
                        {st.verdict} · {st.reason_code}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* What-If Custom CA Distrust + CLI/MCP */}
            <div className="space-y-4">
              <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 p-4">
                <div className="flex items-center gap-2 font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  <ShieldOff className="h-3.5 w-3.5" />
                  What-If Custom CA Distrust
                </div>
                <p className="mt-1 text-xs text-[var(--text-secondary)]">
                  Simulate distrusting any CA Owner on top of the current chain:
                </p>
                <div className="mt-2.5 flex items-center gap-2">
                  <select
                    value={whatIfOwner}
                    disabled={disabled}
                    onChange={(e) => onWhatIfOwnerChange(e.target.value)}
                    aria-label="What-If Custom CA Distrust"
                    className="w-full rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3 py-2 text-xs text-[var(--text-primary)] focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <option value="">None (Standard Trust Stores)</option>
                    {topCaOwners.map((owner) => (
                      <option key={owner} value={owner}>
                        Distrust: {owner}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 p-4">
                <div className="flex items-center justify-between">
                  <span className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    <Terminal className="h-3.5 w-3.5" />
                    CLI &amp; MCP Reproduction
                  </span>
                  <button
                    type="button"
                    onClick={async () => {
                      const ok = await copyToClipboard(cliCommand);
                      if (ok) {
                        setCopiedCli(true);
                        setTimeout(() => setCopiedCli(false), 1800);
                      }
                    }}
                    className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {copiedCli ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedCli ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="mt-2 overflow-x-auto rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] p-2.5 font-mono text-[11px] text-[var(--text-primary)]">
                  {cliCommand}
                </pre>
              </div>
            </div>
          </div>

          {/* Embedded Live Relate WASM Cypher Console */}
          <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                Live Relate WASM Cypher Console
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {PRESET_QUERIES.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={() => {
                      setCypherInput(p.query);
                      void handleRun(p.query);
                    }}
                    className="rounded-full border border-[var(--border-hairline)] bg-[var(--bg-card)] px-2.5 py-1 text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            {lastQuery && (
              <div className="mt-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-card)] px-3 py-2 font-mono text-[11px] text-[var(--text-secondary)]">
                <span className="font-semibold text-[var(--text-primary)]">
                  Last Engine Query ({lastQuery.label}):
                </span>{' '}
                {lastQuery.elapsed_ms.toFixed(1)} ms · {lastQuery.row_count} rows
              </div>
            )}

            <div className="mt-3 flex flex-col gap-2 sm:flex-row">
              <textarea
                rows={3}
                value={cypherInput}
                onChange={(e) => setCypherInput(e.target.value)}
                className="min-w-0 flex-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-3 font-mono text-xs text-[var(--text-primary)] focus:outline-none"
              />
              <button
                type="button"
                disabled={!isReady || running}
                onClick={() => void handleRun(cypherInput)}
                className="inline-flex shrink-0 items-center justify-center gap-1.5 self-start rounded-xl bg-[#111111] px-4 py-2.5 text-xs font-semibold text-white hover:bg-[#27272A] disabled:opacity-50 dark:bg-[#FAFAFA] dark:text-[#111111]"
              >
                <Play className="h-3.5 w-3.5" />
                {running ? 'Running...' : 'Run Cypher'}
              </button>
            </div>

            {cypherResult && (
              <div className="mt-3 overflow-x-auto rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-3 font-mono text-[11px]">
                {cypherResult.error ? (
                  <div className="text-red-600 dark:text-red-400">{cypherResult.error}</div>
                ) : (
                  <>
                    <div className="mb-2 text-[var(--text-muted)]">
                      Returned {cypherResult.rows.length} rows in{' '}
                      {cypherResult.elapsed_ms.toFixed(1)} ms
                    </div>
                    <table className="w-full text-left">
                      <thead>
                        <tr className="border-b border-[var(--border-hairline)] text-[var(--text-muted)]">
                          {cypherResult.columns.map((c) => (
                            <th key={c} className="pb-1.5 pr-4 font-semibold">
                              {c}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {cypherResult.rows.slice(0, 12).map((row, idx) => (
                          <tr
                            key={idx}
                            className="border-b border-[var(--border-hairline)]/60 last:border-0"
                          >
                            {cypherResult.columns.map((c) => (
                              <td key={c} className="py-1.5 pr-4 text-[var(--text-primary)]">
                                {String(row[c] ?? '')}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
