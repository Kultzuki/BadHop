import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  Maximize2,
  RotateCcw,
  ShieldCheck,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import type { AuditResult, CertMetadata, GraphEdge, SpkiDiamondGraph } from '../types/pki';

interface TrustGraphProps {
  audit: AuditResult | null;
  diamondGraph?: SpkiDiamondGraph | null;
  killSwitchOwner?: string | null;
  selectedNode: CertMetadata | null;
  onSelectNode: (node: CertMetadata | null) => void;
  title?: string;
  subtitle?: string;
}

interface PositionedNode {
  cert: CertMetadata;
  x: number;
  y: number;
  col: number;
  isLeaf: boolean;
  isRoot: boolean;
  isBadHop: boolean;
  isSwapNode: boolean;
  isPreloadNode: boolean;
  isContainerTrustNode: boolean;
  isUntrustedRoot: boolean;
  isKillTarget: boolean;
  isKillSurvivor: boolean;
}

const NODE_W = 248;
const NODE_H = 104;
const COL_GAP = 330;
const ROW_GAP = 148;

function truncate(s: string, max: number): string {
  if (!s) return 'Unknown';
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function getFriendlyRole(node: PositionedNode): string {
  if (node.isLeaf) return 'YOUR WEBSITE';
  if (node.isRoot) return 'ROOT VAULT';
  if (node.col >= 2) return 'CROSS-SIGNER';
  return 'SECURITY ISSUER';
}

function getFriendlyBadge(
  node: PositionedNode,
  simDate: string
): { label: string; tone: 'emerald' | 'red' | 'amber' | 'neutral' } {
  if (node.isKillTarget) return { label: 'Simulated Ban', tone: 'red' };
  if (node.cert.emudhra_weak_key_compromised || node.cert.is_emudhra_oct2026) {
    return { label: 'Hacked Key', tone: 'red' };
  }
  if (node.cert.revoked || node.cert.in_mozilla_onecrl) {
    return { label: 'Revoked', tone: 'red' };
  }
  if (node.isKillSurvivor) return { label: 'Survives via Alternate', tone: 'emerald' };
  if (node.isSwapNode) return { label: 'Swap Here', tone: 'emerald' };
  if (node.isPreloadNode) return { label: 'Missing from Server', tone: 'amber' };
  if (node.isBadHop) {
    if (node.cert.is_p256_ca && simDate >= '2027-03-15') {
      return { label: 'Blocked Mar 15', tone: 'red' };
    }
    if (node.cert.is_p256_ca && simDate >= '2027-02-23') {
      return { label: 'Blocked Feb 23', tone: 'red' };
    }
    return { label: 'Blocked', tone: 'red' };
  }
  if (node.isContainerTrustNode) return { label: 'Docker Trusts', tone: 'amber' };
  if (node.isUntrustedRoot) return { label: 'Not Trusted', tone: 'red' };
  if (node.isLeaf) return { label: 'Website Certificate', tone: 'neutral' };
  return { label: 'Trusted', tone: 'emerald' };
}

function getPlainCertRoleExplanation(node: PositionedNode): string {
  if (node.isLeaf) {
    return 'This is the website’s own HTTPS certificate. Visitors’ browsers check who signed it to make sure the website is genuine.';
  }
  if (node.isRoot) {
    return 'A Root Vault is pre-installed inside Windows, Chrome, Firefox, and Apple devices. Every trusted website must trace back to one of these.';
  }
  if (node.isPreloadNode) {
    return 'This middle certificate was not sent by the web server. Firefox quietly fills it in from a built-in cache, while other browsers fail.';
  }
  if (node.isSwapNode) {
    return 'This is a clean alternate root/cross-sign that BadHop discovered in public records. Pointing your server here fixes trust with no new certificate required.';
  }
  if (node.cert.emudhra_weak_key_compromised) {
    return 'This signing authority suffered a weak-key security incident in October 2026 and is actively blocked by all major browsers.';
  }
  if (node.isBadHop) {
    return 'This certificate authority uses an older key type (ECDSA P-256) that browsers are retiring in early 2027.';
  }
  return 'An intermediate security issuer vouches for websites on behalf of a trusted Root Vault.';
}

export function TrustGraph({
  audit,
  diamondGraph = null,
  killSwitchOwner = null,
  selectedNode,
  onSelectNode,
  title,
  subtitle,
}: TrustGraphProps) {
  const stageRef = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const [devOpen, setDevOpen] = useState(false);
  const panStartRef = useRef({ x: 0, y: 0, panX: 0, panY: 0 });

  useEffect(() => {
    setDevOpen(false);
  }, [selectedNode?.sha256]);

  const layout = useMemo(() => {
    const rawNodes: CertMetadata[] = diamondGraph
      ? diamondGraph.nodes
      : audit
        ? audit.graph.nodes
        : [];
    const rawEdges: GraphEdge[] = diamondGraph
      ? diamondGraph.edges
      : audit
        ? audit.graph.edges
        : [];

    if (rawNodes.length === 0) {
      return {
        positioned: [] as PositionedNode[],
        bySha: new Map<string, PositionedNode>(),
        edges: [] as GraphEdge[],
        spkiPairs: [] as Array<{ a: PositionedNode; b: PositionedNode; spki: string }>,
        bounds: { minX: 0, minY: 0, maxX: 800, maxY: 360 },
      };
    }

    const nodeMap = new Map<string, CertMetadata>();
    for (const n of rawNodes) nodeMap.set(n.sha256, n);

    const outgoing = new Map<string, GraphEdge[]>();
    const incomingCount = new Map<string, number>();
    for (const n of rawNodes) {
      outgoing.set(n.sha256, []);
      incomingCount.set(n.sha256, 0);
    }
    for (const e of rawEdges) {
      if (!nodeMap.has(e.source) || !nodeMap.has(e.target)) continue;
      if (e.source === e.target) continue;
      outgoing.get(e.source)!.push(e);
      incomingCount.set(e.target, (incomingCount.get(e.target) || 0) + 1);
    }

    const colMap = new Map<string, number>();
    const roots = rawNodes.filter((n) => (incomingCount.get(n.sha256) || 0) === 0);
    const startNodes = roots.length > 0 ? roots : [rawNodes[0]];
    const queue: Array<{ sha: string; col: number }> = startNodes.map((n) => ({
      sha: n.sha256,
      col: 0,
    }));

    while (queue.length > 0) {
      const { sha, col } = queue.shift()!;
      const prev = colMap.get(sha);
      if (prev !== undefined && prev >= col) continue;
      colMap.set(sha, col);
      if (col >= 6) continue;
      for (const e of outgoing.get(sha) || []) {
        queue.push({ sha: e.target, col: col + 1 });
      }
    }
    for (const n of rawNodes) {
      if (!colMap.has(n.sha256)) colMap.set(n.sha256, 0);
    }

    const badHopShas = new Set<string>();
    const swapShas = new Set<string>();
    const preloadShas = new Set<string>();
    const containerTrustShas = new Set<string>();

    if (audit && !diamondGraph) {
      for (const st of Object.values(audit.stores)) {
        if (st.verdict === 'FAIL' && st.failing_hop_index !== null && st.selected_path[st.failing_hop_index]) {
          badHopShas.add(st.selected_path[st.failing_hop_index].sha256);
        }
      }
      for (const e of rawEdges) {
        if (e.type === 'MODE_B_SWAP') swapShas.add(e.target);
        if (e.type === 'SIGNED_BY_PRELOAD') preloadShas.add(e.target);
      }
      if (audit.compromised_spki_alert?.custom_bundle_exposed && audit.custom_bundle_root_shas) {
        for (const rSha of audit.custom_bundle_root_shas) containerTrustShas.add(rSha);
      }
    }

    const byCol = new Map<number, CertMetadata[]>();
    for (const n of rawNodes) {
      const c = colMap.get(n.sha256) ?? 0;
      if (!byCol.has(c)) byCol.set(c, []);
      byCol.get(c)!.push(n);
    }

    const positioned: PositionedNode[] = [];
    const bySha = new Map<string, PositionedNode>();

    const sortedCols = Array.from(byCol.keys()).sort((a, b) => a - b);
    for (const c of sortedCols) {
      const list = byCol.get(c)!;
      const totalH = (list.length - 1) * ROW_GAP;
      const startY = -totalH / 2;

      list.forEach((cert, idx) => {
        const isLeaf = !diamondGraph && audit?.leaf.sha256 === cert.sha256;
        const isRoot =
          cert.record_type === 'Root' ||
          ((outgoing.get(cert.sha256) || []).length === 0 && !isLeaf);
        const anyStoreTrusts =
          cert.trust_chrome || cert.trust_mozilla || cert.trust_apple || cert.trust_microsoft;
        const isUntrustedRoot = isRoot && !anyStoreTrusts && !swapShas.has(cert.sha256);

        const isKillTarget = Boolean(
          killSwitchOwner &&
            cert.ca_owner.toLowerCase() === killSwitchOwner.toLowerCase()
        );
        const isCompromisedOrRevoked = Boolean(
          cert.emudhra_weak_key_compromised ||
            cert.is_emudhra_oct2026 ||
            cert.revoked ||
            cert.in_mozilla_onecrl
        );
        const isKillSurvivor = Boolean(
          killSwitchOwner &&
            !isKillTarget &&
            !isCompromisedOrRevoked &&
            cert.ca_owner.toLowerCase() !== killSwitchOwner.toLowerCase()
        );

        const p: PositionedNode = {
          cert,
          x: c * COL_GAP,
          y: startY + idx * ROW_GAP,
          col: c,
          isLeaf,
          isRoot,
          isBadHop: badHopShas.has(cert.sha256),
          isSwapNode: swapShas.has(cert.sha256),
          isPreloadNode: preloadShas.has(cert.sha256),
          isContainerTrustNode: containerTrustShas.has(cert.sha256),
          isUntrustedRoot,
          isKillTarget,
          isKillSurvivor,
        };
        positioned.push(p);
        bySha.set(cert.sha256, p);
      });
    }

    // Shared SPKI pairs
    const spkiGroups = new Map<string, PositionedNode[]>();
    for (const p of positioned) {
      if (!p.cert.spki_sha256) continue;
      if (!spkiGroups.has(p.cert.spki_sha256)) spkiGroups.set(p.cert.spki_sha256, []);
      spkiGroups.get(p.cert.spki_sha256)!.push(p);
    }
    const spkiPairs: Array<{ a: PositionedNode; b: PositionedNode; spki: string }> = [];
    for (const [spki, group] of spkiGroups.entries()) {
      if (group.length >= 2) {
        for (let i = 0; i < group.length - 1; i++) {
          spkiPairs.push({ a: group[i], b: group[i + 1], spki });
        }
      }
    }

    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const p of positioned) {
      minX = Math.min(minX, p.x);
      minY = Math.min(minY, p.y);
      maxX = Math.max(maxX, p.x + NODE_W);
      maxY = Math.max(maxY, p.y + NODE_H);
    }

    return {
      positioned,
      bySha,
      edges: rawEdges.filter((e) => bySha.has(e.source) && bySha.has(e.target) && e.source !== e.target),
      spkiPairs,
      bounds: { minX, minY, maxX, maxY },
    };
  }, [audit, diamondGraph, killSwitchOwner]);

  const fitToView = () => {
    const el = stageRef.current;
    if (!el || layout.positioned.length === 0) return;
    const rect = el.getBoundingClientRect();
    if (rect.width < 50 || rect.height < 50) return;
    const padX = rect.width < 640 ? 16 : 56;
    const padY = 64;
    const contentW = Math.max(layout.bounds.maxX - layout.bounds.minX, NODE_W);
    const contentH = Math.max(layout.bounds.maxY - layout.bounds.minY, NODE_H);
    const scale = Math.min(
      (rect.width - padX * 2) / contentW,
      (rect.height - padY * 2) / contentH,
      1.04
    );
    const clamped = Math.max(0.12, Math.min(scale, 1.05));
    const cx = (layout.bounds.minX + layout.bounds.maxX) / 2;
    const cy = (layout.bounds.minY + layout.bounds.maxY) / 2;
    setZoom(clamped);
    setPan({
      x: rect.width / 2 - cx * clamped,
      y: rect.height / 2 - cy * clamped,
    });
  };

  useEffect(() => {
    const id = requestAnimationFrame(() => fitToView());
    return () => cancelAnimationFrame(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout.positioned.length, audit?.leaf.sha256, audit?.sim_date, diamondGraph?.spki_sha256]);

  useEffect(() => {
    const onResize = () => fitToView();
    window.addEventListener('resize', onResize);
    return () => window.removeEventListener('resize', onResize);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout]);

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!e.isPrimary || e.button !== 0 || (e.target as Element).closest('[data-graph-node]')) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setIsPanning(true);
    panStartRef.current = { x: e.clientX, y: e.clientY, panX: pan.x, panY: pan.y };
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
    setPan({
      x: panStartRef.current.panX + (e.clientX - panStartRef.current.x),
      y: panStartRef.current.panY + (e.clientY - panStartRef.current.y),
    });
  };

  const stopPanning = () => setIsPanning(false);

  const selectedPositioned = selectedNode
    ? layout.bySha.get(selectedNode.sha256) ?? null
    : null;

  const simDate = audit?.sim_date ?? '2027-03-15';

  return (
    <section className="editorial-card animate-stagger-2 relative overflow-hidden rounded-2xl">
      {/* Clean Header Strip */}
      <div className="flex flex-col justify-between gap-2 border-b border-[var(--border-hairline)] px-6 py-4 sm:flex-row sm:items-center">
        <div>
          {!diamondGraph && (
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
              Step 2 · Trust Chain
            </div>
          )}
          <h3 className="font-display text-lg font-bold text-[var(--text-primary)]">
            {title || 'Who Vouched for This Website?'}
          </h3>
          <p className="text-xs text-[var(--text-secondary)]">
            {subtitle ||
              'Read left to right: your website → its signing authority → the trusted root vault. Click any card for details.'}
          </p>
        </div>

        {/* Minimal Legend */}
        <div className="flex flex-wrap items-center gap-3.5 text-xs text-[var(--text-secondary)]">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-600" /> Trusted
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-red-600" /> Blocked
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block w-4 border-t-2 border-dashed border-emerald-600" /> Swap
            Path
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rotate-45 bg-indigo-500" /> Same Key
          </span>
        </div>
      </div>

      <div aria-label="Graph certificates" className="flex flex-wrap gap-2 border-b border-[var(--border-hairline)] p-3 sm:hidden">
        {layout.positioned.map(({ cert }) => (
          <button
            key={cert.sha256}
            type="button"
            aria-pressed={selectedNode?.sha256 === cert.sha256}
            onClick={() => onSelectNode(cert)}
            className="min-h-10 max-w-full break-words rounded-lg border border-[var(--border-hairline)] px-2 py-1 text-left text-xs aria-pressed:bg-[var(--bg-subtle)]"
          >
            {cert.display_name || cert.subject_cn}
          </button>
        ))}
      </div>

      {/* Airy Interactive SVG Canvas */}
      <div className="relative h-[300px] w-full overflow-hidden sm:h-[400px]">
        <div
          ref={stageRef}
          className={`graph-dot-grid relative h-full w-full select-none ${
            isPanning ? 'cursor-grabbing' : 'cursor-grab'
          }`}
        >
          <svg
            className="h-full w-full touch-none"
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onLostPointerCapture={stopPanning}
          >
            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* Shared SPKI Connectors */}
              {layout.spkiPairs.map(({ a, b, spki }, idx) => {
                const x1 = a.x + NODE_W / 2;
                const y1 = a.y + NODE_H;
                const x2 = b.x + NODE_W / 2;
                const y2 = b.y;
                const sameCol = a.col === b.col;
                const d = sameCol
                  ? `M ${x1} ${y1} L ${x2} ${y2}`
                  : `M ${x1} ${y1} C ${x1} ${y1 + 52}, ${x2} ${b.y + NODE_H + 52}, ${x2} ${b.y + NODE_H}`;
                const mx = (x1 + x2) / 2;
                const my = sameCol ? (y1 + y2) / 2 : Math.max(y1, b.y + NODE_H) + 38;
                return (
                  <g key={`spki-${spki}-${idx}`}>
                    <path
                      d={d}
                      fill="none"
                      stroke="#6366F1"
                      strokeWidth={1.5}
                      strokeDasharray="4 4"
                      opacity={0.7}
                    />
                    <rect
                      x={mx - 42}
                      y={my - 10}
                      width={84}
                      height={20}
                      rx={10}
                      className="fill-indigo-50 stroke-indigo-200 dark:fill-[#1B1D36] dark:stroke-indigo-500/40"
                    />
                    <text
                      x={mx}
                      y={my + 3.5}
                      textAnchor="middle"
                      className="fill-indigo-700 text-[10px] font-semibold dark:fill-indigo-300"
                    >
                      Same Key
                    </text>
                  </g>
                );
              })}

              {/* Edges */}
              {layout.edges.map((e, idx) => {
                const src = layout.bySha.get(e.source);
                const tgt = layout.bySha.get(e.target);
                if (!src || !tgt) return null;

                const x1 = src.x + NODE_W;
                const y1 = src.y + NODE_H / 2;
                const x2 = tgt.x;
                const y2 = tgt.y + NODE_H / 2;
                const dx = Math.max(55, (x2 - x1) * 0.45);
                const isSwap = e.type === 'MODE_B_SWAP';
                const isPreload = e.type === 'SIGNED_BY_PRELOAD';
                const isBadEdge =
                  !isSwap &&
                  (src.isBadHop ||
                    tgt.isBadHop ||
                    src.isKillTarget ||
                    tgt.isKillTarget ||
                    src.cert.emudhra_weak_key_compromised);
                const isContainerEdge = !isSwap && tgt.isContainerTrustNode;

                const d = isSwap
                  ? `M ${x1} ${y1 + 10} C ${x1 + dx} ${y1 + 65}, ${x2 - dx} ${y2 + 65}, ${x2} ${y2}`
                  : `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;

                const stroke = isSwap
                  ? '#059669'
                  : isContainerEdge
                    ? '#D97706'
                    : isPreload
                      ? '#0284C7'
                      : isBadEdge
                        ? '#DC2626'
                        : '#94A3B8';

                const midX = (x1 + x2) / 2;
                const midY = isSwap ? (y1 + y2) / 2 + 46 : (y1 + y2) / 2;

                return (
                  <g key={`edge-${e.source}-${e.target}-${idx}`}>
                    <path
                      d={d}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={isSwap || isBadEdge || isContainerEdge ? 2.4 : 1.7}
                      strokeDasharray={isSwap ? '7 5' : isPreload ? '5 4' : undefined}
                      className={
                        isSwap
                          ? 'animate-swap-flow'
                          : isBadEdge
                            ? 'animate-bad-hop'
                            : undefined
                      }
                    />
                    {/* Clean Arrowhead */}
                    <circle cx={x2} cy={y2} r={3.5} fill={stroke} />

                    {isSwap && (
                      <g>
                        <rect
                          x={midX - 42}
                          y={midY - 11}
                          width={84}
                          height={22}
                          rx={11}
                          className="fill-emerald-50 stroke-emerald-300 dark:fill-emerald-950 dark:stroke-emerald-500/50"
                        />
                        <text
                          x={midX}
                          y={midY + 3.5}
                          textAnchor="middle"
                          className="fill-emerald-700 text-[10px] font-semibold dark:fill-emerald-300"
                        >
                          Swap Here
                        </text>
                      </g>
                    )}

                    {isContainerEdge && (
                      <g>
                        <rect
                          x={midX - 48}
                          y={midY - 11}
                          width={96}
                          height={22}
                          rx={11}
                          className="fill-amber-50 stroke-amber-300 dark:fill-amber-950 dark:stroke-amber-500/50"
                        />
                        <text
                          x={midX}
                          y={midY + 3.5}
                          textAnchor="middle"
                          className="fill-amber-800 text-[10px] font-semibold dark:fill-amber-300"
                        >
                          Docker Trusts
                        </text>
                      </g>
                    )}
                  </g>
                );
              })}

              {/* Certificate Cards — Clean 3-Item Design */}
              {layout.positioned.map((node) => {
                const badge = getFriendlyBadge(node, simDate);
                const role = getFriendlyRole(node);
                const isSelected = selectedNode?.sha256 === node.cert.sha256;

                const borderClass = isSelected
                  ? 'stroke-[#111111] dark:stroke-[#FAFAFA]'
                  : badge.tone === 'red'
                    ? 'stroke-red-400 dark:stroke-red-500/70'
                    : badge.tone === 'emerald' && (node.isSwapNode || node.isKillSurvivor)
                      ? 'stroke-emerald-400 dark:stroke-emerald-500/70'
                      : badge.tone === 'amber'
                        ? 'stroke-amber-400 dark:stroke-amber-500/70'
                        : 'stroke-[#E5E5E2] dark:stroke-white/15';

                const badgeFill =
                  badge.tone === 'red'
                    ? 'fill-red-50 dark:fill-red-500/15'
                    : badge.tone === 'emerald'
                      ? 'fill-emerald-50 dark:fill-emerald-500/15'
                      : badge.tone === 'amber'
                        ? 'fill-amber-50 dark:fill-amber-500/15'
                        : 'fill-[#F3F3F1] dark:fill-white/10';

                const badgeText =
                  badge.tone === 'red'
                    ? 'fill-red-700 dark:fill-red-300'
                    : badge.tone === 'emerald'
                      ? 'fill-emerald-700 dark:fill-emerald-300'
                      : badge.tone === 'amber'
                        ? 'fill-amber-800 dark:fill-amber-300'
                        : 'fill-[#52525B] dark:fill-[#D4D4D8]';

                return (
                  <g
                    key={node.cert.sha256}
                    data-graph-node="true"
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => onSelectNode(node.cert)}
                    className="cursor-pointer transition-opacity hover:opacity-95"
                  >
                    {/* Subtle shadow & card body */}
                    <rect
                      x={0}
                      y={0}
                      width={NODE_W}
                      height={NODE_H}
                      rx={14}
                      strokeWidth={isSelected ? 2.2 : 1.5}
                      strokeDasharray={node.isSwapNode ? '6 4' : undefined}
                      className={`fill-white dark:fill-[#16161A] ${borderClass}`}
                    />

                    {/* 1. Friendly Role Label */}
                    <text
                      x={16}
                      y={24}
                      className="fill-[#71717A] text-[10px] font-semibold tracking-wider"
                    >
                      {role}
                    </text>

                    {/* 2. Large Legible Name */}
                    <text
                      x={16}
                      y={51}
                      className="fill-[#111111] text-[15px] font-bold dark:fill-[#FAFAFA]"
                    >
                      {truncate(node.cert.display_name || node.cert.subject_cn, 25)}
                    </text>

                    {/* 3. Clear Plain Status Badge */}
                    <rect
                      x={16}
                      y={66}
                      width={Math.min(NODE_W - 32, badge.label.length * 6.8 + 22)}
                      height={22}
                      rx={11}
                      className={badgeFill}
                    />
                    <text
                      x={27}
                      y={80.5}
                      className={`text-[11px] font-semibold ${badgeText}`}
                    >
                      {badge.label}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Compact Bottom-Left Zoom Controls */}
          <div
            onMouseDown={(e) => e.stopPropagation()}
            className="absolute bottom-3.5 left-4 flex items-center gap-1 rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)]/95 p-1 text-xs shadow-sm backdrop-blur-sm"
          >
            <button
              type="button"
              onClick={fitToView}
              className="flex items-center gap-1 rounded-lg px-2 py-1 text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              title="Fit graph to view"
            >
              <Maximize2 className="h-3.5 w-3.5" />
              <span>Fit</span>
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, z + 0.15))}
              className="rounded-lg p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              aria-label="Zoom in"
            >
              <ZoomIn className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.12, z - 0.15))}
              className="rounded-lg p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              aria-label="Zoom out"
            >
              <ZoomOut className="h-3.5 w-3.5" />
            </button>
            <button
              type="button"
              onClick={fitToView}
              className="rounded-lg p-1 text-[var(--text-secondary)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
              aria-label="Reset view"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>

          {/* Right Slide-Over Inspector when a Card is Clicked */}
          {selectedPositioned && (
            <div
              onMouseDown={(e) => e.stopPropagation()}
              className="animate-slide-in-right absolute inset-y-0 right-0 z-20 flex w-full max-w-sm cursor-auto select-text flex-col border-l border-[var(--border-hairline)] bg-[var(--bg-card)] shadow-2xl"
            >
              <div className="flex items-start justify-between gap-3 border-b border-[var(--border-hairline)] px-5 py-4">
                <div className="min-w-0">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {getFriendlyRole(selectedPositioned)}
                  </div>
                  <h4 className="mt-0.5 truncate font-display text-base font-bold text-[var(--text-primary)]">
                    {selectedPositioned.cert.display_name || selectedPositioned.cert.subject_cn}
                  </h4>
                  {selectedPositioned.cert.ca_owner && (
                    <div className="mt-0.5 text-xs text-[var(--text-secondary)]">
                      Operated by {selectedPositioned.cert.ca_owner}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => onSelectNode(null)}
                  aria-label="Close certificate details"
                  className="rounded-lg p-1.5 text-[var(--text-muted)] hover:bg-[var(--bg-subtle)] hover:text-[var(--text-primary)]"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4 text-sm">
                <div>
                  <div className="text-xs font-semibold text-[var(--text-primary)]">
                    What is this certificate?
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[var(--text-secondary)]">
                    {getPlainCertRoleExplanation(selectedPositioned)}
                  </p>
                </div>

                <div className="grid grid-cols-2 gap-2.5 text-xs">
                  <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2.5">
                    <div className="text-[10px] text-[var(--text-muted)]">Key Type</div>
                    <div className="mt-0.5 font-semibold text-[var(--text-primary)]">
                      {selectedPositioned.cert.key_curve ||
                        (selectedPositioned.cert.key_bits
                          ? `${selectedPositioned.cert.key_alg} ${selectedPositioned.cert.key_bits}`
                          : selectedPositioned.cert.key_alg)}
                    </div>
                  </div>
                  <div className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-subtle)] p-2.5">
                    <div className="text-[10px] text-[var(--text-muted)]">Expires</div>
                    <div className="mt-0.5 font-semibold text-[var(--text-primary)]">
                      {selectedPositioned.cert.not_after?.slice(0, 10) || 'Unknown'}
                    </div>
                  </div>
                </div>

                {/* Collapsible Developer Details Accordion */}
                <div className="rounded-xl border border-[var(--border-hairline)]">
                  <button
                    type="button"
                    onClick={() => setDevOpen((o) => !o)}
                    className="flex w-full items-center justify-between px-3.5 py-2.5 text-left text-xs font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-subtle)]"
                  >
                    <span className="flex items-center gap-1.5">
                      <ShieldCheck className="h-3.5 w-3.5 text-[var(--text-muted)]" />
                      View Developer Details
                    </span>
                    <ChevronDown
                      className={`h-3.5 w-3.5 text-[var(--text-muted)] transition-transform ${
                        devOpen ? 'rotate-180' : ''
                      }`}
                    />
                  </button>
                  {devOpen && (
                    <div className="space-y-2 border-t border-[var(--border-hairline)] bg-[var(--bg-subtle)]/50 px-3.5 py-3 font-mono text-[11px] text-[var(--text-secondary)]">
                      <div>
                        <span className="text-[var(--text-muted)]">SHA-256:</span>{' '}
                        <span className="break-all text-[var(--text-primary)]">
                          {selectedPositioned.cert.sha256}
                        </span>
                      </div>
                      <div>
                        <span className="text-[var(--text-muted)]">SPKI:</span>{' '}
                        <span className="break-all text-[var(--text-primary)]">
                          {selectedPositioned.cert.spki_sha256}
                        </span>
                      </div>
                      <div>
                        <span className="text-[var(--text-muted)]">Valid:</span>{' '}
                        {selectedPositioned.cert.not_before?.slice(0, 10)} →{' '}
                        {selectedPositioned.cert.not_after?.slice(0, 10)}
                      </div>
                      <div>
                        <span className="text-[var(--text-muted)]">pathLen:</span>{' '}
                        {selectedPositioned.cert.path_len_constraint === null
                          ? 'unconstrained'
                          : selectedPositioned.cert.path_len_constraint}
                      </div>
                      <div>
                        <span className="text-[var(--text-muted)]">Trust Stores:</span>{' '}
                        {[
                          selectedPositioned.cert.trust_chrome && 'Chrome',
                          selectedPositioned.cert.trust_microsoft && 'Windows',
                          selectedPositioned.cert.trust_mozilla && 'Firefox',
                          selectedPositioned.cert.trust_apple && 'Apple',
                        ]
                          .filter(Boolean)
                          .join(', ') || 'None (Intermediate/Leaf)'}
                      </div>
                      {selectedPositioned.cert.permitted_dns.length > 0 && (
                        <div>
                          <span className="text-[var(--text-muted)]">Permitted DNS:</span>{' '}
                          {selectedPositioned.cert.permitted_dns.join(', ')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
