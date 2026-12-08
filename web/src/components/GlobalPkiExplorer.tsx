import { useEffect, useRef, useState } from 'react';
import { Loader2, Search, ShieldOff } from 'lucide-react';
import { TrustGraph } from './TrustGraph';
import type {
  CaKillSwitchResult,
  CertMetadata,
  ExplorerData,
  GlobalBlastRadiusStats,
  SpkiDiamondGraph,
} from '../types/pki';

interface GlobalPkiExplorerProps {
  stats: GlobalBlastRadiusStats | null;
  explorerData: ExplorerData | null;
  onSelectSpki: (spki: string) => Promise<SpkiDiamondGraph>;
  onSimulateKillSwitch: (caOwner: string) => Promise<CaKillSwitchResult>;
}

const FEATURED_OWNERS = [
  'Sectigo',
  'DigiCert',
  'Google Trust Services LLC',
  'Amazon Trust Services',
  'GlobalSign nv-sa',
  'eMudhra Technologies Limited',
];

export function GlobalPkiExplorer({
  stats,
  explorerData,
  onSelectSpki,
  onSimulateKillSwitch,
}: GlobalPkiExplorerProps) {
  const [selectedOwner, setSelectedOwner] = useState<string>('Sectigo');
  const [activeKillSwitchOwner, setActiveKillSwitchOwner] = useState<string | null>('Sectigo');
  const [killResult, setKillResult] = useState<CaKillSwitchResult | null>(null);
  const [diamond, setDiamond] = useState<SpkiDiamondGraph | null>(null);
  const [selectedNode, setSelectedNode] = useState<CertMetadata | null>(null);
  const [loadingKillSwitch, setLoadingKillSwitch] = useState(false);
  const [loadingGraph, setLoadingGraph] = useState(false);
  const [spkiSearch, setSpkiSearch] = useState('');
  const [spkiFilter, setSpkiFilter] = useState<'all' | 'emudhra' | 'p256'>('all');
  const killSwitchRequestIdRef = useRef(0);
  const graphRequestIdRef = useRef(0);

  useEffect(() => {
    if (!stats || !selectedOwner) return;
    const killReqId = ++killSwitchRequestIdRef.current;
    const graphReqId = ++graphRequestIdRef.current;
    setLoadingKillSwitch(true);
    setLoadingGraph(true);
    onSimulateKillSwitch(selectedOwner)
      .then((res) => {
        if (killReqId === killSwitchRequestIdRef.current) {
          setKillResult(res);
        }
        if (graphReqId === graphRequestIdRef.current) {
          setDiamond(res.sample_graph);
          setActiveKillSwitchOwner(selectedOwner);
          setSelectedNode(null);
        }
      })
      .catch(() => {
        // ignore
      })
      .finally(() => {
        if (killReqId === killSwitchRequestIdRef.current) setLoadingKillSwitch(false);
        if (graphReqId === graphRequestIdRef.current) setLoadingGraph(false);
      });
  }, [selectedOwner, stats, onSimulateKillSwitch]);

  const handleSelectSpkiRow = async (spki: string) => {
    const graphReqId = ++graphRequestIdRef.current;
    setLoadingGraph(true);
    try {
      const g = await onSelectSpki(spki);
      if (graphReqId !== graphRequestIdRef.current) return;
      setDiamond(g);
      setActiveKillSwitchOwner(null);
      setSelectedNode(null);
    } catch {
      // ignore
    } finally {
      if (graphReqId === graphRequestIdRef.current) setLoadingGraph(false);
    }
  };

  const topOwners = explorerData?.top_p256_owners.slice(0, 6) ?? [];
  const maxOwnerCount = Math.max(...topOwners.map((o) => o.count), 1);

  const filteredSpkis = (explorerData?.multi_owner_spkis ?? []).filter((row) => {
    if (spkiFilter === 'emudhra' && !row.emudhra_weak) return false;
    if (spkiFilter === 'p256' && !row.p256_chain_impacted) return false;
    if (spkiSearch.trim()) {
      const q = spkiSearch.toLowerCase();
      return (
        row.subject_cn.toLowerCase().includes(q) ||
        row.owners.some((o) => o.toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <div className="mx-auto max-w-6xl space-y-6 px-3 py-6 sm:px-6 sm:py-8">
      {/* Editorial Intro */}
      <div className="animate-fade-up max-w-3xl">
        <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          Worldwide 2027 Impact
        </div>
        <h1 className="mt-1 font-display text-3xl font-bold text-[var(--text-primary)]">
          How the 2027 Certificate Changes Affect the Whole Web
        </h1>
        <p className="mt-2 text-[15px] leading-relaxed text-[var(--text-secondary)]">
          Live graph queries running locally inside your browser across all{' '}
          {stats ? stats.total_certs.toLocaleString() : '6,295'} real public certificate authorities
          from CCADB and Mozilla.
        </p>
      </div>

      {/* 4 Clean Stat Cards */}
      <div className="animate-stagger-1 grid grid-cols-2 gap-2 sm:gap-4 lg:grid-cols-4">
        <div className="editorial-card rounded-2xl p-5">
          <div className="text-xs font-medium text-[var(--text-muted)]">
            P-256 Roots Retiring
          </div>
          <div className="mt-2 font-display text-3xl font-bold text-red-600 dark:text-red-400">
            {stats?.windows_feb23_p256_roots ?? '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--text-secondary)]">
            Removed by Windows on Feb 23, 2027
          </div>
        </div>

        <div className="editorial-card rounded-2xl p-5">
          <div className="text-xs font-medium text-[var(--text-muted)]">
            Active P-256 Issuers
          </div>
          <div className="mt-2 font-display text-3xl font-bold text-red-600 dark:text-red-400">
            {stats?.active_tls_p256_intermediates ?? '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--text-secondary)]">
            Blocked by Chrome &amp; Edge Mar 15, 2027
          </div>
        </div>

        <div className="editorial-card rounded-2xl p-5">
          <div className="text-xs font-medium text-[var(--text-muted)]">
            Oct 2026 Hacked Cross-Signs
          </div>
          <div className="mt-2 font-display text-3xl font-bold text-amber-600 dark:text-amber-400">
            {stats?.emudhra_oct2026_compromised_total ?? '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--text-secondary)]">
            eMudhra + Sectigo shared keys
          </div>
        </div>

        <div className="editorial-card rounded-2xl p-5">
          <div className="text-xs font-medium text-[var(--text-muted)]">
            Cross-Signed Authorities
          </div>
          <div className="mt-2 font-display text-3xl font-bold text-[var(--text-primary)]">
            {stats?.multi_owner_spki_count ?? '—'}
          </div>
          <div className="mt-1 text-xs text-[var(--text-secondary)]">
            Shared across multiple CA companies
          </div>
        </div>
      </div>

      {/* What-If Simulator + Bar Chart Grid */}
      <div className="animate-stagger-2 grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left: What If a Certificate Authority Gets Hacked? */}
        <div className="editorial-card flex flex-col justify-between rounded-2xl p-6 lg:col-span-7">
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                <ShieldOff className="h-3.5 w-3.5 text-red-600 dark:text-red-400" />
                Interactive Simulator
              </div>
              {killResult && (
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  Cypher · {killResult.elapsed_ms.toFixed(0)} ms
                </span>
              )}
            </div>
            <h2 className="mt-1 font-display text-xl font-bold text-[var(--text-primary)]">
              What If a Certificate Authority Gets Hacked?
            </h2>
            <p className="mt-1 text-xs text-[var(--text-secondary)]">
              Pick any of the {stats?.total_owners ?? 173} real certificate companies to simulate
              distrusting them tomorrow.
            </p>

            {/* Quick Owner Pills */}
            <div className="mt-4 flex flex-wrap gap-1.5">
              {FEATURED_OWNERS.map((owner) => {
                const active = selectedOwner === owner;
                return (
                  <button
                    key={owner}
                    type="button"
                    onClick={() => setSelectedOwner(owner)}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition-all ${
                      active
                        ? 'bg-[#111111] text-white dark:bg-[#FAFAFA] dark:text-[#111111]'
                        : 'bg-[var(--bg-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {owner.replace(' LLC', '').replace(' Limited', '')}
                  </button>
                );
              })}
            </div>

            {/* Full 173-Owner Dropdown */}
            <div className="mt-3">
              <select
                value={selectedOwner}
                onChange={(e) => setSelectedOwner(e.target.value)}
                aria-label="Choose any Certificate Authority"
                className="w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3.5 py-2 text-xs font-medium text-[var(--text-primary)] focus:outline-none"
              >
                {(stats?.all_ca_owners ?? FEATURED_OWNERS).map((o) => (
                  <option key={o} value={o}>
                    {o}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Blast Radius Result KPIs */}
          <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-3 sm:gap-3">
            <div className="rounded-xl border border-red-200 bg-red-50/70 p-3.5 dark:border-red-500/25 dark:bg-red-500/10">
              <div className="text-[11px] font-medium text-red-800 dark:text-red-300">
                Downstream CAs Hit
              </div>
              <div className="mt-1 font-display text-2xl font-bold text-red-700 dark:text-red-300">
                {loadingKillSwitch ? '…' : (killResult?.downstream_intermediates_impacted ?? 0)}
              </div>
              <div className="text-[11px] text-red-700/80 dark:text-red-300/80">
                Active issuers affected
              </div>
            </div>

            <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 dark:border-emerald-500/25 dark:bg-emerald-500/10">
              <div className="text-[11px] font-medium text-emerald-800 dark:text-emerald-300">
                Survive via Cross-Sign
              </div>
              <div className="mt-1 font-display text-2xl font-bold text-emerald-700 dark:text-emerald-300">
                {loadingKillSwitch ? '…' : (killResult?.surviving_cross_signed_spkis ?? 0)}
              </div>
              <div className="truncate text-[11px] text-emerald-700/80 dark:text-emerald-300/80">
                {killResult?.surviving_owners.length
                  ? `Via ${killResult.surviving_owners.slice(0, 2).join(', ')}`
                  : 'Alternate roots'}
              </div>
            </div>

            <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-3.5 dark:border-amber-500/25 dark:bg-amber-500/10">
              <div className="text-[11px] font-medium text-amber-800 dark:text-amber-300">
                Docker Residual Risk
              </div>
              <div className="mt-1 font-display text-2xl font-bold text-amber-700 dark:text-amber-300">
                {loadingKillSwitch ? '…' : (killResult?.container_exposed_cross_spkis ?? 0)}
              </div>
              <div className="text-[11px] text-amber-700/80 dark:text-amber-300/80">
                Cross-signed keys open
              </div>
            </div>
          </div>
        </div>

        {/* Right: Top Affected Certificate Authorities Bar Chart */}
        <div className="editorial-card rounded-2xl p-6 lg:col-span-5">
          <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
            March 15, 2027 Ban
          </div>
          <h2 className="mt-1 font-display text-xl font-bold text-[var(--text-primary)]">
            Top Affected Certificate Authorities
          </h2>
          <p className="mt-1 text-xs text-[var(--text-secondary)]">
            Active P-256 signing authorities that Chrome &amp; Edge will stop trusting.
          </p>

          <div className="mt-5 space-y-3.5">
            {topOwners.map((item, idx) => {
              const pct = Math.max(4, Math.round((item.count / maxOwnerCount) * 100));
              return (
                <div key={item.owner} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-[var(--text-primary)]">{item.owner}</span>
                    <span className="font-mono font-semibold text-[var(--text-secondary)]">
                      {item.count}
                    </span>
                  </div>
                  <div className="h-2.5 w-full overflow-hidden rounded-full bg-[var(--bg-subtle)]">
                    <div
                      style={{
                        width: `${pct}%`,
                        animationDelay: `${idx * 65}ms`,
                      }}
                      className="animate-bar-grow h-full rounded-full bg-red-600/85 dark:bg-red-500"
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Live Cross-Sign Diamond Graph */}
      <div className="relative">
        {loadingGraph && (
          <div className="absolute right-6 top-5 z-20 inline-flex items-center gap-1.5 rounded-full bg-[var(--bg-subtle)] px-3 py-1 text-xs text-[var(--text-secondary)]">
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
            Running graph simulation...
          </div>
        )}
        <TrustGraph
          audit={null}
          diamondGraph={diamond}
          killSwitchOwner={activeKillSwitchOwner}
          selectedNode={selectedNode}
          onSelectNode={setSelectedNode}
          title={
            activeKillSwitchOwner
              ? `Cross-Sign Web · ${activeKillSwitchOwner}`
              : diamond
                ? `Cross-Sign Web · ${diamond.subject_cn}`
                : 'Cross-Sign Trust Graph'
          }
          subtitle={
            activeKillSwitchOwner
              ? 'Shows how a single shared public key connects multiple certificate companies — and which routes survive if one company is distrusted.'
              : 'Shows how this shared public key (SPKI) is cross-signed across multiple certificate authorities and roots.'
          }
        />
      </div>

      {/* Multi-Owner Cross-Signed Authorities Table */}
      <div className="editorial-card rounded-2xl p-6">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <h3 className="font-display text-lg font-bold text-[var(--text-primary)]">
              Multi-Owner Cross-Signed Authorities
            </h3>
            <p className="text-xs text-[var(--text-secondary)]">
              Click any row to inspect its shared-key cross-signing graph above.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex max-w-full flex-wrap items-center gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-0.5 text-xs">
              {(
                [
                  { id: 'all', label: 'All' },
                  { id: 'emudhra', label: 'Oct 2026 eMudhra' },
                  { id: 'p256', label: '2027 P-256 Impacted' },
                ] as const
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSpkiFilter(f.id)}
                  className={`rounded-full px-3 py-1 font-medium transition ${
                    spkiFilter === f.id
                      ? 'bg-[var(--bg-card)] text-[var(--text-primary)] shadow-sm'
                      : 'text-[var(--text-secondary)]'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2 rounded-full border border-[var(--border-hairline)] bg-[var(--bg-subtle)] px-3 py-1.5 text-xs">
              <Search className="h-3.5 w-3.5 text-[var(--text-muted)]" />
              <input
                type="text"
                value={spkiSearch}
                onChange={(e) => setSpkiSearch(e.target.value)}
                placeholder="Filter authorities..."
                className="w-36 bg-transparent text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus:outline-none"
              />
            </div>
          </div>
        </div>

        <div className="mt-4 max-w-full overflow-x-auto" tabIndex={0} role="region" aria-label="Cross-signed authorities table">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[var(--border-hairline)] text-[var(--text-muted)]">
                <th className="pb-2.5 pr-4 font-semibold">Authority Name</th>
                <th className="pb-2.5 pr-4 font-semibold">Shared Between Companies</th>
                <th className="pb-2.5 font-semibold">Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredSpkis.slice(0, 12).map((row) => (
                <tr
                  key={row.spki_sha256}
                  onClick={() => void handleSelectSpkiRow(row.spki_sha256)}
                  className="cursor-pointer border-b border-[var(--border-hairline)]/60 transition-colors last:border-0 hover:bg-[var(--bg-subtle)]"
                >
                  <td className="py-3 pr-4 font-semibold text-[var(--text-primary)]">
                    {row.subject_cn}
                  </td>
                  <td className="py-3 pr-4 text-[var(--text-secondary)]">
                    {row.owners.join(' ↔ ')}
                  </td>
                  <td className="py-3">
                    {row.emudhra_weak ? (
                      <span className="rounded-full bg-amber-50 px-2.5 py-0.5 text-[11px] font-semibold text-amber-800 dark:bg-amber-500/15 dark:text-amber-300">
                        Oct 2026 Weak Key
                      </span>
                    ) : row.p256_chain_impacted ? (
                      <span className="rounded-full bg-red-50 px-2.5 py-0.5 text-[11px] font-semibold text-red-700 dark:bg-red-500/15 dark:text-red-300">
                        2027 P-256 Chain
                      </span>
                    ) : (
                      <span className="rounded-full bg-emerald-50 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300">
                        Cross-Signed
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
