import init, { RelateDb } from '@relate/relate-wasm';
import { verifyLeafDerWithSpkiB64 } from '../crypto/pemParser';
import type {
  AlternateCrossCert,
  AuditResult,
  CaaMigrationOption,
  CaaMigrationReadiness,
  CaKillSwitchResult,
  CertMetadata,
  ClientProfile,
  CompromisedSpkiCertReport,
  CompromisedSpkiEntry,
  CompromisedSpkiReport,
  CustomCypherResult,
  CypherExecutionRecord,
  ExplorerData,
  GlobalBlastRadiusStats,
  GraphEdge,
  MultiOwnerSpkiRow,
  OwnerP256Count,
  ParsedBundlePayload,
  RemediationResult,
  SpkiDiamondGraph,
  StoreResult,
  WhatIfDistrustRule,
} from '../types/pki';
import { ALL_PROFILES } from '../types/pki';

const WINDOWS_P256_ROOT_REMOVAL_DATE = '2027-02-23';
const CHROME_P256_CA_DISTRUST_DATE = '2027-03-15';
const BASELINE_DATE_ISO = '2026-12-08T00:00:00Z';

interface RawGraphSeed {
  schema_version: number;
  generated_at: string;
  certs: CertMetadata[];
  spkis: Array<{
    spki_sha256: string;
    subject_dn_hash: string;
    subject_cn: string;
    key_alg: string;
    key_curve: string | null;
    key_bits: number | null;
    is_p256_ca: boolean;
  }>;
  owners: string[];
  caa_domains: string[];
  edges: {
    signed_by: Array<[string, string, string]>;
    authorized_for_caa: Array<[string, string]>;
  };
}

interface WireEnvelope {
  columns: string[];
  rows: Array<Record<string, unknown>>;
  stats?: Record<string, number>;
  elapsed_ms?: number;
  error: string | null;
}

let db: RelateDb | null = null;
let cachedStats: GlobalBlastRadiusStats | null = null;
let initPromise: Promise<GlobalBlastRadiusStats> | null = null;

// ---------------------------------------------------------------------------
// Wire & Date Helpers
// ---------------------------------------------------------------------------

function execCypher(
  query: string,
  params: Record<string, unknown> | null = null,
  log?: CypherExecutionRecord[],
  label?: string
): WireEnvelope {
  if (!db) throw new Error('Relate WASM database is not initialized.');
  const raw = db.execute(query, params ? JSON.stringify(params) : null);
  const env = JSON.parse(raw) as WireEnvelope;
  if (env.error) {
    throw new Error(`Relate Cypher error: ${env.error}`);
  }
  if (log && label) {
    log.push({
      label,
      query: query.trim(),
      params,
      elapsed_ms: Number((env.elapsed_ms ?? 0).toFixed(2)),
      row_count: env.rows.length,
    });
  }
  return env;
}

function unwrapNode(val: unknown): CertMetadata {
  const obj = val as { kind?: string; properties?: Record<string, unknown> } | Record<string, unknown>;
  const raw =
    obj && typeof obj === 'object' && 'properties' in obj && obj.properties
      ? (obj.properties as Record<string, unknown>)
      : (obj as Record<string, unknown>);

  return {
    sha256: String(raw.sha256 ?? ''),
    spki_sha256: String(raw.spki_sha256 ?? ''),
    subject_dn_hash: String(raw.subject_dn_hash ?? ''),
    issuer_dn_hash: String(raw.issuer_dn_hash ?? ''),
    display_name: String(raw.display_name ?? raw.subject_cn ?? ''),
    subject_cn: String(raw.subject_cn ?? ''),
    issuer_cn: String(raw.issuer_cn ?? ''),
    serial_hex: String(raw.serial_hex ?? ''),
    ca_owner: String(raw.ca_owner ?? 'Unknown'),
    record_type: String(raw.record_type ?? 'Intermediate'),
    key_alg: String(raw.key_alg ?? 'Other'),
    key_curve: raw.key_curve ? String(raw.key_curve) : null,
    key_bits: typeof raw.key_bits === 'number' ? raw.key_bits : null,
    is_p256_ca: Boolean(raw.is_p256_ca),
    not_before: String(raw.not_before ?? ''),
    not_after: String(raw.not_after ?? ''),
    is_ca: Boolean(raw.is_ca),
    has_key_usage: Boolean(raw.has_key_usage),
    key_cert_sign: Boolean(raw.key_cert_sign),
    spki_der_b64: raw.spki_der_b64 ? String(raw.spki_der_b64) : null,
    path_len_constraint:
      typeof raw.path_len_constraint === 'number' ? raw.path_len_constraint : null,
    ekus: Array.isArray(raw.ekus) ? raw.ekus.map(String) : [],
    permitted_dns: Array.isArray(raw.permitted_dns) ? raw.permitted_dns.map(String) : [],
    excluded_dns: Array.isArray(raw.excluded_dns) ? raw.excluded_dns.map(String) : [],
    permitted_ip: Array.isArray(raw.permitted_ip) ? raw.permitted_ip.map(String) : [],
    excluded_ip: Array.isArray(raw.excluded_ip) ? raw.excluded_ip.map(String) : [],
    san_dns: Array.isArray(raw.san_dns) ? raw.san_dns.map(String) : [],
    san_ips: Array.isArray(raw.san_ips) ? raw.san_ips.map(String) : [],
    ski_hex: raw.ski_hex ? String(raw.ski_hex) : null,
    aki_hex: raw.aki_hex ? String(raw.aki_hex) : null,
    trust_chrome: Boolean(raw.trust_chrome),
    trust_mozilla: Boolean(raw.trust_mozilla),
    trust_apple: Boolean(raw.trust_apple),
    trust_microsoft: Boolean(raw.trust_microsoft),
    chrome_distrust_after: raw.chrome_distrust_after ? String(raw.chrome_distrust_after) : null,
    mozilla_distrust_after: raw.mozilla_distrust_after ? String(raw.mozilla_distrust_after) : null,
    apple_distrust_after: raw.apple_distrust_after ? String(raw.apple_distrust_after) : null,
    ms_distrust_after: raw.ms_distrust_after ? String(raw.ms_distrust_after) : null,
    revoked: Boolean(raw.revoked),
    revoked_global: Boolean(raw.revoked_global ?? raw.revoked),
    chrome_revoked: Boolean(raw.chrome_revoked),
    windows_revoked: Boolean(raw.windows_revoked),
    apple_revoked: Boolean(raw.apple_revoked),
    revocation_reason: raw.revocation_reason ? String(raw.revocation_reason) : null,
    in_mozilla_onecrl: Boolean(raw.in_mozilla_onecrl),
    in_firefox_preload: Boolean(raw.in_firefox_preload),
    is_emudhra_oct2026: Boolean(raw.is_emudhra_oct2026),
    emudhra_weak_key_compromised: Boolean(raw.emudhra_weak_key_compromised),
    in_ccadb: true,
  };
}

function parseIsoUtcMs(dateStr: string): number {
  const s = dateStr.trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    return Date.parse(`${s}T00:00:00Z`);
  }
  return Date.parse(s);
}

function simDateYmd(simDate: string): string {
  const d = new Date(parseIsoUtcMs(simDate));
  return d.toISOString().slice(0, 10);
}

function simDateIso(simDate: string): string {
  const d = new Date(parseIsoUtcMs(simDate));
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function normalizeDnsName(name: string): string {
  const s = name.trim().replace(/\.+$/, '').toLowerCase();
  if (!s) return '';
  let prefix = '';
  let rest = s;
  if (rest.startsWith('*.')) {
    prefix = '*.';
    rest = rest.slice(2);
  } else if (rest.startsWith('.')) {
    prefix = '.';
    rest = rest.slice(1);
  }
  if (rest && /[^\x00-\x7f]/.test(rest)) {
    try {
      rest = new URL(`http://${rest}`).hostname.toLowerCase();
    } catch {
      // Keep lowercased input if URL/IDNA parsing fails
    }
  }
  return prefix + rest;
}

function hostnameMatchesLeafSan(
  hostname: string,
  sanDns: string[],
  sanIps: string[] = []
): boolean {
  const rawHost = hostname.trim().replace(/\.+$/, '').toLowerCase();
  if (!rawHost) return true;
  // IP literal check
  const isIpLike = /^(\d{1,3}\.){3}\d{1,3}$/.test(rawHost) || rawHost.includes(':');
  if (isIpLike) {
    const parseIp = rawHost.includes(':') ? parseIpv6ToBigInt : parseIpv4ToBigInt;
    const address = parseIp(rawHost);
    return address !== null && sanIps.some((ip) => parseIp(ip) === address);
  }
  const h = normalizeDnsName(rawHost);
  for (const rawPattern of sanDns) {
    const p = normalizeDnsName(rawPattern);
    if (!p) continue;
    if (h === p) return true;
    if (p.startsWith('*.')) {
      const base = p.slice(2);
      if (base.includes('.') && h.endsWith(`.${base}`)) {
        const prefix = h.slice(0, -(base.length + 1));
        if (prefix.length > 0 && !prefix.includes('.')) {
          return true;
        }
      }
    }
  }
  return false;
}

function parseIpv4ToBigInt(ip: string): bigint | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  let raw = ip.trim().toLowerCase();
  if (!raw.includes(':')) return null;
  if (raw.includes('.')) {
    const lastColon = raw.lastIndexOf(':');
    const ipv4 = parseIpv4ToBigInt(raw.slice(lastColon + 1));
    if (ipv4 === null) return null;
    raw = `${raw.slice(0, lastColon + 1)}${(ipv4 >> 16n).toString(16)}:${(ipv4 & 0xffffn).toString(16)}`;
  }
  const halves = raw.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && left.length !== 8) return null;
  if (halves.length === 2 && missing < 1) return null;
  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function ipMatchesConstraint(ipStr: string, cidrStr: string): boolean {
  const [netRaw, prefixRaw] = cidrStr.trim().split('/');
  if (!netRaw) return false;
  const ip4 = parseIpv4ToBigInt(ipStr);
  const net4 = parseIpv4ToBigInt(netRaw);
  if (ip4 !== null && net4 !== null) {
    const prefix = prefixRaw !== undefined ? Number(prefixRaw) : 32;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
    if (prefix === 0) return true;
    const shift = BigInt(32 - prefix);
    return (ip4 >> shift) === (net4 >> shift);
  }
  const ip6 = parseIpv6ToBigInt(ipStr);
  const net6 = parseIpv6ToBigInt(netRaw);
  if (ip6 !== null && net6 !== null) {
    const prefix = prefixRaw !== undefined ? Number(prefixRaw) : 128;
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return false;
    if (prefix === 0) return true;
    const shift = BigInt(128 - prefix);
    return (ip6 >> shift) === (net6 >> shift);
  }
  return false;
}

function dnsMatchesConstraint(hostname: string, constraint: string): boolean {
  const host = normalizeDnsName(hostname);
  const cons = normalizeDnsName(constraint);
  if (!host || !cons) return false;
  if (cons.startsWith('.')) {
    return host.endsWith(cons) && host.length > cons.length;
  }
  return host === cons || host.endsWith(`.${cons}`);
}

function dnsSanPermittedByConstraint(sanDns: string, constraint: string): boolean {
  const san = normalizeDnsName(sanDns);
  const cons = normalizeDnsName(constraint);
  if (!san || !cons) return false;
  if (!san.startsWith('*.')) return dnsMatchesConstraint(san, cons);
  const base = san.slice(2);
  if (!base) return false;
  if (cons.startsWith('.')) {
    return base === cons.slice(1) || base.endsWith(cons);
  }
  return base === cons || base.endsWith(`.${cons}`);
}

function dnsSanExcludedByConstraint(sanDns: string, constraint: string): boolean {
  const san = normalizeDnsName(sanDns);
  const cons = normalizeDnsName(constraint);
  if (!san || !cons) return false;
  if (!san.startsWith('*.')) return dnsMatchesConstraint(san, cons);
  const base = san.slice(2);
  if (!base) return false;
  if (dnsSanPermittedByConstraint(san, cons)) return true;
  if (!cons.startsWith('.') && cons.endsWith(`.${base}`)) {
    const prefix = cons.slice(0, -(base.length + 1));
    if (prefix.length > 0 && !prefix.includes('.')) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Hydration
// ---------------------------------------------------------------------------

function postProgress(percent: number, message: string) {
  self.postMessage({ type: 'PROGRESS', percent, message });
}

async function fetchAndDecompressGraph(url: string): Promise<RawGraphSeed> {
  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Failed to fetch PKI graph (${resp.status}): ${url}`);
  }
  const buf = await resp.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const isGzip = bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b;

  if (isGzip) {
    const stream = new Blob([buf])
      .stream()
      .pipeThrough(new DecompressionStream('gzip'));
    const text = await new Response(stream).text();
    return JSON.parse(text) as RawGraphSeed;
  }
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text) as RawGraphSeed;
}

function runBatched<T>(items: T[], size: number, fn: (chunk: T[]) => void) {
  for (let i = 0; i < items.length; i += size) {
    fn(items.slice(i, i + size));
  }
}

async function initEngine(baseUrl: string): Promise<GlobalBlastRadiusStats> {
  if (db && cachedStats) return cachedStats;
  if (initPromise) return initPromise;
  initPromise = initEngineInternal(baseUrl).catch((err) => {
    initPromise = null;
    throw err;
  });
  return initPromise;
}

async function initEngineInternal(baseUrl: string): Promise<GlobalBlastRadiusStats> {
  if (db && cachedStats) return cachedStats;
  const t0 = performance.now();

  postProgress(10, 'Loading @relate/relate-wasm binary...');
  const wasmUrl = new URL('./relate_bg.wasm', baseUrl).href;
  await init({ module_or_path: wasmUrl });

  postProgress(25, 'Fetching & decompressing CCADB Web PKI graph (gzip)...');
  const graphUrl = new URL('./data/badhop-graph.json.gz', baseUrl).href;
  const seed = await fetchAndDecompressGraph(graphUrl);

  postProgress(45, 'Creating Relate indexes...');
  db = new RelateDb();
  execCypher('CREATE INDEX ON :CACert(sha256)');
  execCypher('CREATE INDEX ON :CACert(spki_sha256)');
  execCypher('CREATE INDEX ON :CACert(subject_dn_hash)');
  execCypher('CREATE INDEX ON :SPKI(spki_sha256)');
  execCypher('CREATE INDEX ON :CAOwner(name)');
  execCypher('CREATE INDEX ON :CAADomain(domain)');

  postProgress(55, `Hydrating ${seed.certs.length.toLocaleString()} CA certificates...`);
  runBatched(
    seed.owners.map((name) => ({ name })),
    500,
    (rows) => execCypher('UNWIND $rows AS r CREATE (:CAOwner {name: r.name})', { rows })
  );

  runBatched(
    seed.caa_domains.map((domain) => ({ domain })),
    500,
    (rows) => execCypher('UNWIND $rows AS r CREATE (:CAADomain {domain: r.domain})', { rows })
  );

  runBatched(seed.spkis, 1000, (rows) =>
    execCypher(
      `UNWIND $rows AS r
       CREATE (:SPKI {
         spki_sha256: r.spki_sha256,
         subject_dn_hash: r.subject_dn_hash,
         subject_cn: r.subject_cn,
         key_alg: r.key_alg,
         key_curve: r.key_curve,
         key_bits: r.key_bits,
         is_p256_ca: r.is_p256_ca
       })`,
      { rows }
    )
  );

  runBatched(seed.certs, 500, (rows) =>
    execCypher(
      `UNWIND $rows AS r
       CREATE (:CACert {
         sha256: r.sha256,
         spki_sha256: r.spki_sha256,
         spki_der_b64: r.spki_der_b64,
         subject_dn_hash: r.subject_dn_hash,
         issuer_dn_hash: r.issuer_dn_hash,
         display_name: r.display_name,
         subject_cn: r.subject_cn,
         issuer_cn: r.issuer_cn,
         serial_hex: r.serial_hex,
         ca_owner: r.ca_owner,
         record_type: r.record_type,
         key_alg: r.key_alg,
         key_curve: r.key_curve,
         key_bits: r.key_bits,
         is_p256_ca: r.is_p256_ca,
         not_before: r.not_before,
         not_after: r.not_after,
         is_ca: r.is_ca,
         has_key_usage: r.has_key_usage,
         key_cert_sign: r.key_cert_sign,
         path_len_constraint: r.path_len_constraint,
         ekus: r.ekus,
         permitted_dns: r.permitted_dns,
         excluded_dns: r.excluded_dns,
         permitted_ip: r.permitted_ip,
         excluded_ip: r.excluded_ip,
         san_dns: r.san_dns,
         san_ips: r.san_ips,
         ski_hex: r.ski_hex,
         aki_hex: r.aki_hex,
         trust_chrome: r.trust_chrome,
         trust_mozilla: r.trust_mozilla,
         trust_apple: r.trust_apple,
         trust_microsoft: r.trust_microsoft,
         chrome_distrust_after: r.chrome_distrust_after,
         mozilla_distrust_after: r.mozilla_distrust_after,
         apple_distrust_after: r.apple_distrust_after,
         ms_distrust_after: r.ms_distrust_after,
         revoked: r.revoked,
         revoked_global: r.revoked_global,
         chrome_revoked: r.chrome_revoked,
         windows_revoked: r.windows_revoked,
         apple_revoked: r.apple_revoked,
         revocation_reason: r.revocation_reason,
         in_mozilla_onecrl: r.in_mozilla_onecrl,
         in_firefox_preload: r.in_firefox_preload,
         is_emudhra_oct2026: r.is_emudhra_oct2026,
         emudhra_weak_key_compromised: r.emudhra_weak_key_compromised
       })`,
      { rows }
    )
  );

  postProgress(75, 'Linking SPKI, CAOwner, and cryptographically verified edges...');
  runBatched(
    seed.certs.map((c) => ({
      sha256: c.sha256,
      spki_sha256: c.spki_sha256,
      ca_owner: c.ca_owner,
    })),
    1000,
    (rows) =>
      execCypher(
        `UNWIND $rows AS r
         MATCH (c:CACert {sha256: r.sha256})
         MATCH (s:SPKI {spki_sha256: r.spki_sha256})
         MATCH (o:CAOwner {name: r.ca_owner})
         CREATE (c)-[:HAS_SPKI]->(s)
         CREATE (c)-[:OWNED_BY]->(o)`,
        { rows }
      )
  );

  runBatched(
    seed.edges.signed_by.map(([child, parent, sig_alg]) => ({ child, parent, sig_alg })),
    1000,
    (rows) =>
      execCypher(
        `UNWIND $rows AS r
         MATCH (c:CACert {sha256: r.child})
         MATCH (p:CACert {sha256: r.parent})
         CREATE (c)-[:VERIFIED_SIGNED_BY {sig_alg: r.sig_alg}]->(p)`,
        { rows }
      )
  );

  runBatched(
    seed.edges.authorized_for_caa.map(([owner, domain]) => ({ owner, domain })),
    500,
    (rows) =>
      execCypher(
        `UNWIND $rows AS r
         MATCH (o:CAOwner {name: r.owner})
         MATCH (d:CAADomain {domain: r.domain})
         CREATE (o)-[:AUTHORIZED_FOR_CAA]->(d)`,
        { rows }
      )
  );

  postProgress(92, 'Computing Global Blast Radius KPIs...');
  const winRootsRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.record_type = 'Root' AND c.is_p256_ca = true AND c.trust_microsoft = true
     RETURN count(c) AS n`
  );
  const trustedP256RootsRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.record_type = 'Root' AND c.is_p256_ca = true
       AND (c.trust_chrome = true OR c.trust_mozilla = true OR c.trust_apple = true OR c.trust_microsoft = true)
     RETURN count(c) AS n`
  );
  const chromeP256Res = execCypher(
    `MATCH (c:CACert)
     WHERE c.is_p256_ca = true AND c.revoked = false AND c.not_after >= '2026-12-08T00:00:00Z'
     RETURN count(c) AS n`
  );
  const tlsP256InterRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.record_type = 'Intermediate' AND c.is_p256_ca = true
       AND c.revoked = false AND c.not_after >= '2026-12-08T00:00:00Z'
     RETURN c.ekus AS ekus`
  );
  const activeTlsP256Inter = tlsP256InterRes.rows.filter((r) => {
    const ekus = Array.isArray(r.ekus) ? r.ekus.map(String) : [];
    return ekus.length === 0 || ekus.includes('serverAuth') || ekus.includes('anyExtendedKeyUsage');
  }).length;
  const multiOwnerSpkiRes = execCypher(
    `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(o:CACert)
     WHERE c.ca_owner <> o.ca_owner
     RETURN DISTINCT s.spki_sha256 AS spki`
  );
  const emudhraCrossRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.emudhra_weak_key_compromised = true AND c.ca_owner <> 'eMudhra Technologies Limited'
     RETURN count(c) AS n`
  );
  const emudhraTotalRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.emudhra_weak_key_compromised = true
     RETURN count(c) AS n`
  );
  const emudhraSpkiRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.emudhra_weak_key_compromised = true
     RETURN DISTINCT c.spki_sha256 AS spki`
  );
  const preloadRes = execCypher(
    `MATCH (c:CACert) WHERE c.in_firefox_preload = true RETURN count(c) AS n`
  );
  const onecrlRes = execCypher(
    `MATCH (c:CACert) WHERE c.in_mozilla_onecrl = true RETURN count(c) AS n`
  );
  const ownersRes = execCypher(
    `MATCH (c:CACert)
     WHERE c.not_after >= '2026-12-08T00:00:00Z' AND c.revoked = false
     RETURN c.ca_owner AS owner, count(c) AS cnt
     ORDER BY cnt DESC
     LIMIT 35`
  );

  const hydrate_ms = Math.round(performance.now() - t0);
  cachedStats = {
    total_certs: seed.certs.length,
    total_spkis: seed.spkis.length,
    total_owners: seed.owners.length,
    total_caa_domains: seed.caa_domains.length,
    total_edges: seed.edges.signed_by.length + seed.certs.length * 2 + seed.edges.authorized_for_caa.length,
    windows_feb23_p256_roots: Number(winRootsRes.rows[0]?.n ?? 3),
    trusted_p256_roots: Number(trustedP256RootsRes.rows[0]?.n ?? 5),
    active_tls_p256_intermediates: activeTlsP256Inter,
    chrome_mar15_p256_cas: Number(chromeP256Res.rows[0]?.n ?? 0),
    multi_owner_spki_count: multiOwnerSpkiRes.rows.length,
    emudhra_oct2026_cross_signs: Number(emudhraCrossRes.rows[0]?.n ?? 0),
    emudhra_oct2026_compromised_total: Number(emudhraTotalRes.rows[0]?.n ?? 0),
    emudhra_compromised_spki_count: emudhraSpkiRes.rows.length,
    firefox_preloaded_count: Number(preloadRes.rows[0]?.n ?? 0),
    onecrl_count: Number(onecrlRes.rows[0]?.n ?? 0),
    hydrate_ms,
    top_ca_owners: ownersRes.rows.map((r) => String(r.owner)).filter(Boolean),
    all_ca_owners: [...seed.owners].sort((a, b) => a.localeCompare(b)),
  };

  postProgress(100, `Relate WASM ready (${hydrate_ms} ms)`);
  return cachedStats;
}

// ---------------------------------------------------------------------------
// DB Lookups & Enrichment
// ---------------------------------------------------------------------------

function getCertBySha256(sha256: string): CertMetadata | null {
  const res = execCypher('MATCH (c:CACert {sha256: $sha}) RETURN c LIMIT 1', {
    sha: sha256.toLowerCase(),
  });
  return res.rows.length > 0 ? unwrapNode(res.rows[0].c) : null;
}

function getSpkiCompromiseFlags(spkiSha256: string) {
  const res = execCypher(
    `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI {spki_sha256: $spki})
     RETURN c.in_mozilla_onecrl AS onecrl,
            c.emudhra_weak_key_compromised AS emudhra_weak,
            c.is_emudhra_oct2026 AS emudhra_oct`,
    { spki: spkiSha256.toLowerCase() }
  );
  return {
    any_onecrl: res.rows.some((r) => Boolean(r.onecrl)),
    any_emudhra_weak: res.rows.some((r) => Boolean(r.emudhra_weak)),
    any_emudhra_oct: res.rows.some((r) => Boolean(r.emudhra_oct)),
  };
}

function enrichCert(meta: CertMetadata): CertMetadata {
  const out: CertMetadata = { ...meta };
  if (out.record_type === 'Leaf' && !out.is_ca) {
    return out;
  }
  const dbCert = getCertBySha256(out.sha256);
  if (dbCert) {
    out.display_name = dbCert.display_name;
    out.ca_owner = dbCert.ca_owner;
    out.trust_chrome = dbCert.trust_chrome;
    out.trust_mozilla = dbCert.trust_mozilla;
    out.trust_apple = dbCert.trust_apple;
    out.trust_microsoft = dbCert.trust_microsoft;
    out.chrome_distrust_after = dbCert.chrome_distrust_after;
    out.mozilla_distrust_after = dbCert.mozilla_distrust_after;
    out.apple_distrust_after = dbCert.apple_distrust_after;
    out.ms_distrust_after = dbCert.ms_distrust_after;
    out.revoked = dbCert.revoked;
    out.revoked_global = dbCert.revoked_global;
    out.chrome_revoked = dbCert.chrome_revoked;
    out.windows_revoked = dbCert.windows_revoked;
    out.apple_revoked = dbCert.apple_revoked;
    out.has_key_usage = dbCert.has_key_usage;
    out.key_cert_sign = dbCert.key_cert_sign;
    out.spki_der_b64 = dbCert.spki_der_b64;
    out.revocation_reason = dbCert.revocation_reason;
    out.in_mozilla_onecrl = dbCert.in_mozilla_onecrl;
    out.in_firefox_preload = dbCert.in_firefox_preload;
    out.is_emudhra_oct2026 = dbCert.is_emudhra_oct2026;
    out.emudhra_weak_key_compromised = dbCert.emudhra_weak_key_compromised;
    out.is_p256_ca = dbCert.is_p256_ca;
    if (out.record_type !== 'Leaf' || out.is_ca) {
      out.record_type = dbCert.record_type;
    }
    out.in_ccadb = true;
  } else {
    const flags = getSpkiCompromiseFlags(out.spki_sha256);
    if (flags.any_emudhra_weak) out.emudhra_weak_key_compromised = true;
    if (flags.any_emudhra_oct) out.is_emudhra_oct2026 = true;
    if (flags.any_onecrl) out.in_mozilla_onecrl = true;
  }
  return out;
}

// ---------------------------------------------------------------------------
// RFC 5280 + Client Policy Validator
// ---------------------------------------------------------------------------

function isTrustedRoot(
  node: CertMetadata,
  profile: ClientProfile,
  customRootShas: Set<string> | null
): boolean {
  if (profile === 'chrome_edge') return node.record_type === 'Root' && node.trust_chrome;
  if (profile === 'windows_schannel') return node.record_type === 'Root' && node.trust_microsoft;
  if (profile === 'firefox') return node.record_type === 'Root' && node.trust_mozilla;
  if (profile === 'apple') return node.record_type === 'Root' && node.trust_apple;
  if (profile === 'custom_bundle') return Boolean(customRootShas && customRootShas.has(node.sha256));
  return false;
}

function checkWhatIf(
  node: CertMetadata,
  simYmd: string,
  rules: WhatIfDistrustRule[]
): string | null {
  if (node.record_type === 'Leaf' && !node.is_ca) return null;
  const owner = (node.ca_owner || '').toLowerCase();
  const spki = (node.spki_sha256 || '').toLowerCase();
  const sha = (node.sha256 || '').toLowerCase();

  for (const rule of rules) {
    if (rule.effective_date && simYmd < simDateYmd(rule.effective_date)) continue;
    const owners = [
      ...(rule.ca_owners ?? []),
      ...(rule.ca_owner ? [rule.ca_owner] : []),
    ].map((o) => o.toLowerCase());
    if (
      owners.some(
        (o) =>
          o &&
          (owner === o || (owner.startsWith(o) && ' ,.-('.includes(owner.charAt(o.length))))
      )
    ) {
      return `What-If custom distrust triggered for CA Owner '${node.ca_owner}'.`;
    }
    if (rule.spki_sha256 && spki === rule.spki_sha256.toLowerCase()) {
      return `What-If custom distrust triggered for SPKI ${spki.slice(0, 16)}...`;
    }
    if (rule.cert_sha256 && sha === rule.cert_sha256.toLowerCase()) {
      return `What-If custom distrust triggered for cert ${sha.slice(0, 16)}...`;
    }
  }
  return null;
}

function checkCaPolicyGate(
  node: CertMetadata,
  isRoot: boolean,
  profile: ClientProfile,
  simYmd: string
): [string, string] | null {
  // custom_bundle has NO browser OneCRL/CRLSet blocks or browser P-256 distrust dates!
  if (profile === 'custom_bundle') return null;

  const isP256Ca = Boolean(node.is_p256_ca);
  const revokedGlobal = Boolean(node.revoked_global ?? node.revoked);

  if (profile === 'chrome_edge') {
    if (simYmd >= CHROME_P256_CA_DISTRUST_DATE && isP256Ca) {
      return [
        'CHROME_MAR2027_P256_CA_DISTRUST',
        `Chrome/Edge distrusts all ECDSA P-256 CAs starting ${CHROME_P256_CA_DISTRUST_DATE} (zero grandfathering); '${node.display_name}' uses P-256.`,
      ];
    }
    if (node.chrome_distrust_after && simYmd >= simDateYmd(node.chrome_distrust_after)) {
      return [
        'CHROME_DISTRUST_AFTER',
        `'${node.display_name}' is distrusted by Chrome after ${node.chrome_distrust_after}.`,
      ];
    }
    if (node.emudhra_weak_key_compromised || node.chrome_revoked || revokedGlobal) {
      return [
        'CRLSET_OR_REVOKED',
        `'${node.display_name}' is blocked via CRLSet/revocation (${node.revocation_reason || 'Compromised/Revoked CA'}).`,
      ];
    }
    return null;
  }

  if (profile === 'windows_schannel') {
    // Windows Feb 23, 2027 removes P-256 ROOTS ONLY!
    if (simYmd >= WINDOWS_P256_ROOT_REMOVAL_DATE && isP256Ca && isRoot) {
      return [
        'WINDOWS_FEB2027_P256_ROOT_REMOVAL',
        `Windows Schannel removes ECDSA P-256 roots starting ${WINDOWS_P256_ROOT_REMOVAL_DATE}; root '${node.display_name}' uses P-256.`,
      ];
    }
    if (node.ms_distrust_after && simYmd >= simDateYmd(node.ms_distrust_after)) {
      return [
        'MICROSOFT_DISTRUST_AFTER',
        `'${node.display_name}' is distrusted by Microsoft after ${node.ms_distrust_after}.`,
      ];
    }
    if (node.emudhra_weak_key_compromised || node.windows_revoked || revokedGlobal) {
      return [
        'WINDOWS_CTL_REVOKED',
        `'${node.display_name}' is disallowed/revoked in Windows CTL (${node.revocation_reason || 'Compromised/Revoked CA'}).`,
      ];
    }
    return null;
  }

  if (profile === 'firefox') {
    if (node.mozilla_distrust_after && simYmd >= simDateYmd(node.mozilla_distrust_after)) {
      return [
        'MOZILLA_DISTRUST_AFTER',
        `'${node.display_name}' is distrusted by Mozilla after ${node.mozilla_distrust_after}.`,
      ];
    }
    if (node.in_mozilla_onecrl || node.emudhra_weak_key_compromised || revokedGlobal) {
      return [
        'MOZILLA_ONECRL_REVOKED',
        `'${node.display_name}' is blocked by Mozilla OneCRL/revocation (${node.revocation_reason || 'OneCRL'}).`,
      ];
    }
    return null;
  }

  if (profile === 'apple') {
    if (node.apple_distrust_after && simYmd >= simDateYmd(node.apple_distrust_after)) {
      return [
        'APPLE_DISTRUST_AFTER',
        `'${node.display_name}' is distrusted by Apple after ${node.apple_distrust_after}.`,
      ];
    }
    if (node.emudhra_weak_key_compromised || node.apple_revoked || revokedGlobal) {
      return [
        'APPLE_REVOKED',
        `'${node.display_name}' is revoked/blocked in Apple Trust Store (${node.revocation_reason || 'Compromised/Revoked CA'}).`,
      ];
    }
    return null;
  }

  return null;
}

interface PathValidationResult {
  valid: boolean;
  failing_hop_index: number | null;
  failing_cert: string | null;
  reason_code: string | null;
  reason_detail: string | null;
}

function validatePath(
  path: CertMetadata[],
  profile: ClientProfile,
  simDate: string,
  hostname: string | null,
  whatIfRules: WhatIfDistrustRule[],
  customRootShas: Set<string> | null,
  strictLeafExpiry: boolean | null = null
): PathValidationResult {
  const isStandaloneRoot =
    path.length === 1 && path[0]?.record_type === 'Root' && Boolean(path[0]?.is_ca);
  if (path.length < 2 && !isStandaloneRoot) {
    return {
      valid: false,
      failing_hop_index: 0,
      failing_cert: path[0]?.display_name ?? null,
      reason_code: 'INCOMPLETE_CHAIN',
      reason_detail: 'Path does not terminate at a trust anchor root.',
    };
  }

  const simMs = parseIsoUtcMs(simDate);
  const simYmd = simDateYmd(simDate);
  const baselineMs = parseIsoUtcMs(BASELINE_DATE_ISO);

  // 0. Cycle guard: unique spki_sha256 across CA nodes
  const seenSpkis = new Set<string>();
  for (let i = 1; i < path.length; i++) {
    const spki = path[i].spki_sha256;
    if (seenSpkis.has(spki)) {
      return {
        valid: false,
        failing_hop_index: i,
        failing_cert: path[i].display_name,
        reason_code: 'CYCLE_DETECTED',
        reason_detail: `SPKI ${spki.slice(0, 16)}... appears multiple times in path.`,
      };
    }
    seenSpkis.add(spki);
  }

  // 1. Trust anchor check
  const root = path[path.length - 1];
  if (!isTrustedRoot(root, profile, customRootShas)) {
    return {
      valid: false,
      failing_hop_index: path.length - 1,
      failing_cert: root.display_name,
      reason_code: 'UNTRUSTED_ROOT',
      reason_detail: `Root '${root.display_name}' is not trusted in '${profile}'.`,
    };
  }

  // 2. Per-hop checks
  for (let idx = 0; idx < path.length; idx++) {
    const node = path[idx];
    const isLeaf = idx === 0;
    const isRoot = idx === path.length - 1;

    // 2a. Validity window (respect strictLeafExpiry if explicitly set)
    const nb = parseIsoUtcMs(node.not_before);
    const na = parseIsoUtcMs(node.not_after);
    let enforceValidity = true;
    if (isLeaf && !node.is_ca) {
      if (strictLeafExpiry === false) {
        enforceValidity = false;
      } else if (strictLeafExpiry === null && simMs > baselineMs && nb <= baselineMs && baselineMs <= na) {
        enforceValidity = false;
      }
    }
    if (enforceValidity) {
      if (simMs < nb) {
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: 'CERT_NOT_YET_VALID',
          reason_detail: `'${node.display_name}' is not valid until ${node.not_before} (simulated date: ${simYmd}).`,
        };
      }
      if (simMs > na) {
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: 'CERT_EXPIRED',
          reason_detail: `'${node.display_name}' expired on ${node.not_after} (simulated date: ${simYmd}).`,
        };
      }
    }

    // 2a-bis. RFC 9525 Leaf Hostname / SAN verification
    if (isLeaf && !node.is_ca && hostname && (node.san_dns !== undefined || node.san_ips !== undefined)) {
      const sanDns = node.san_dns ?? [];
      const sanIps = node.san_ips ?? [];
      if (!hostnameMatchesLeafSan(hostname, sanDns, sanIps)) {
        const sanSummary = [...sanDns, ...sanIps].join(', ') || '(no SAN entries)';
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: 'LEAF_HOSTNAME_MISMATCH',
          reason_detail: `This certificate was issued for ${sanSummary}, not '${hostname}'.`,
        };
      }
    }

    // 2b. BasicConstraints
    if (!isLeaf && !node.is_ca) {
      return {
        valid: false,
        failing_hop_index: idx,
        failing_cert: node.display_name,
        reason_code: 'NOT_A_CA',
        reason_detail: `'${node.display_name}' does not have BasicConstraints CA=TRUE.`,
      };
    }

    // 2b-bis. RFC 5280 §4.2.1.3 & §6.1.4(n) Intermediate keyCertSign
    if (!isLeaf && !isRoot && node.has_key_usage && !node.key_cert_sign) {
      return {
        valid: false,
        failing_hop_index: idx,
        failing_cert: node.display_name,
        reason_code: 'MISSING_KEY_CERT_SIGN',
        reason_detail: `Intermediate CA '${node.display_name}' has a KeyUsage extension without keyCertSign (RFC 5280 §4.2.1.3).`,
      };
    }

    // 2c. pathLenConstraint (RFC 5280 §6.1.4(l)-(m))
    // Count non-self-issued CA certificates strictly below this CA.
    if (!isLeaf && node.path_len_constraint !== null) {
      let intermediatesBelow = 0;
      for (let subIdx = 0; subIdx < idx; subIdx++) {
        const sub = path[subIdx];
        if (sub.is_ca && sub.subject_dn_hash !== sub.issuer_dn_hash) {
          intermediatesBelow++;
        }
      }
      if (intermediatesBelow > node.path_len_constraint) {
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: 'PATH_LEN_CONSTRAINT_VIOLATED',
          reason_detail: `'${node.display_name}' enforces pathLenConstraint=${node.path_len_constraint}, but ${intermediatesBelow} non-self-issued intermediate CA(s) sit below it.`,
        };
      }
    }

    // 2d. EKU serverAuth
    if (
      node.ekus.length > 0 &&
      !node.ekus.includes('serverAuth') &&
      !node.ekus.includes('anyExtendedKeyUsage')
    ) {
      return {
        valid: false,
        failing_hop_index: idx,
        failing_cert: node.display_name,
        reason_code: 'EKU_MISSING_SERVER_AUTH',
        reason_detail: `'${node.display_name}' EKU [${node.ekus.join(', ')}] does not permit serverAuth.`,
      };
    }

    // 2e. RFC 5280 §6.1.3(b)-(c) Complete DNS & IP Name Constraints
    // Check requested hostname/IP AND all subordinate certs below this CA (leaf + subordinate CAs!)
    if (!isLeaf) {
      const permittedDns = node.permitted_dns ?? [];
      const excludedDns = node.excluded_dns ?? [];
      const permittedIp = node.permitted_ip ?? [];
      const excludedIp = node.excluded_ip ?? [];
      if (
        permittedDns.length > 0 ||
        excludedDns.length > 0 ||
        permittedIp.length > 0 ||
        excludedIp.length > 0
      ) {
        if (hostname) {
          const hostIsIp =
            parseIpv4ToBigInt(hostname) !== null || parseIpv6ToBigInt(hostname) !== null;
          if (hostIsIp) {
            if (permittedIp.length > 0 && !permittedIp.some((p) => ipMatchesConstraint(hostname, p))) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `IP '${hostname}' is not permitted by IP Name Constraints on '${node.display_name}'.`,
              };
            }
            if (excludedIp.length > 0 && excludedIp.some((e) => ipMatchesConstraint(hostname, e))) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `IP '${hostname}' is excluded by IP Name Constraints on '${node.display_name}'.`,
              };
            }
          } else {
            if (
              permittedDns.length > 0 &&
              !permittedDns.some((p) => dnsMatchesConstraint(hostname, p))
            ) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_NOT_PERMITTED',
                reason_detail: `Hostname '${hostname}' is not permitted by Name Constraints on '${node.display_name}'.`,
              };
            }
            if (
              excludedDns.length > 0 &&
              excludedDns.some((e) => dnsMatchesConstraint(hostname, e))
            ) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_EXCLUDED',
                reason_detail: `Hostname '${hostname}' is excluded by Name Constraints on '${node.display_name}'.`,
              };
            }
          }
        }
        for (let subIdx = 0; subIdx < idx; subIdx++) {
          const sub = path[subIdx];
          for (const sanName of sub.san_dns ?? []) {
            if (
              permittedDns.length > 0 &&
              !permittedDns.some((p) => dnsSanPermittedByConstraint(sanName, p))
            ) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `Subordinate cert '${sub.display_name}' SAN '${sanName}' is not permitted by Name Constraints on '${node.display_name}'.`,
              };
            }
            if (
              excludedDns.length > 0 &&
              excludedDns.some((e) => dnsSanExcludedByConstraint(sanName, e))
            ) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `Subordinate cert '${sub.display_name}' SAN '${sanName}' is excluded by Name Constraints on '${node.display_name}'.`,
              };
            }
          }
          for (const sanIp of sub.san_ips ?? []) {
            if (permittedIp.length > 0 && !permittedIp.some((p) => ipMatchesConstraint(sanIp, p))) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `Subordinate cert '${sub.display_name}' IP SAN '${sanIp}' is not permitted by IP Name Constraints on '${node.display_name}'.`,
              };
            }
            if (excludedIp.length > 0 && excludedIp.some((e) => ipMatchesConstraint(sanIp, e))) {
              return {
                valid: false,
                failing_hop_index: idx,
                failing_cert: node.display_name,
                reason_code: 'NAME_CONSTRAINT_VIOLATION',
                reason_detail: `Subordinate cert '${sub.display_name}' IP SAN '${sanIp}' is excluded by IP Name Constraints on '${node.display_name}'.`,
              };
            }
          }
        }
      }
    }

    // 2f. Policy gates (CA nodes ONLY — NEVER P-256 leaf keys!)
    if (!isLeaf || node.is_ca) {
      const gate = checkCaPolicyGate(node, isRoot, profile, simYmd);
      if (gate) {
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: gate[0],
          reason_detail: gate[1],
        };
      }
      const wif = checkWhatIf(node, simYmd, whatIfRules);
      if (wif) {
        return {
          valid: false,
          failing_hop_index: idx,
          failing_cert: node.display_name,
          reason_code: 'WHAT_IF_CUSTOM_DISTRUST',
          reason_detail: wif,
        };
      }
    }
  }

  return {
    valid: true,
    failing_hop_index: null,
    failing_cert: null,
    reason_code: null,
    reason_detail: null,
  };
}

// ---------------------------------------------------------------------------
// Cypher Path Traversals (Cycle-Proof *0..6 + Unique SPKI)
// ---------------------------------------------------------------------------

function queryRelatePathsFromSha(
  startSha: string,
  allowedIntermediateShas: string[],
  allowFirefoxPreload: boolean,
  log?: CypherExecutionRecord[],
  label?: string
): CertMetadata[][] {
  const cypher = allowFirefoxPreload
    ? `MATCH p = (start:CACert {sha256: $start_sha})-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
WHERE r.record_type = 'Root'
  AND ALL(n IN nodes(p)[0..-1] WHERE n.sha256 IN $sent_shas OR n.in_firefox_preload = true)
WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
WHERE ALL(i IN range(0, size(spkis) - 1)
      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
RETURN ns`
    : `MATCH p = (start:CACert {sha256: $start_sha})-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
WHERE r.record_type = 'Root'
  AND ALL(n IN nodes(p)[0..-1] WHERE n.sha256 IN $sent_shas)
WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
WHERE ALL(i IN range(0, size(spkis) - 1)
      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
RETURN ns`;

  const res = execCypher(
    cypher,
    { start_sha: startSha, sent_shas: allowedIntermediateShas },
    log,
    label
  );
  return res.rows.map((r) => (r.ns as unknown[]).map(unwrapNode));
}

async function queryFirefoxPreloadedIssuers(
  leafMeta: CertMetadata,
  leafRawB64?: string,
  log?: CypherExecutionRecord[]
): Promise<CertMetadata[]> {
  const res = execCypher(
    `MATCH (c:CACert)
WHERE c.in_firefox_preload = true
  AND c.subject_dn_hash = $issuer_dn_hash
RETURN c`,
    { issuer_dn_hash: leafMeta.issuer_dn_hash },
    log,
    'Mode A (Firefox Preload Lookup)'
  );
  let candidates = res.rows.map((r) => unwrapNode(r.c));
  if (leafMeta.aki_hex) {
    const skiMatches = candidates.filter((c) => c.ski_hex === leafMeta.aki_hex);
    if (skiMatches.length > 0) candidates = skiMatches;
  }
  if (leafMeta.aki_serial_pinned && leafMeta.aki_serial_hex) {
    candidates = candidates.filter((c) => c.serial_hex === leafMeta.aki_serial_hex);
  }
  if (leafRawB64) {
    const verified: CertMetadata[] = [];
    for (const c of candidates) {
      if (!c.spki_der_b64) continue;
      const status = await verifyLeafDerWithSpkiB64(leafRawB64, c.spki_der_b64);
      if (status === 'VALID') {
        verified.push(c);
      }
    }
    return verified;
  }
  return candidates;
}

// ---------------------------------------------------------------------------
// CAA Migration Readiness & Compromised SPKI Audit
// ---------------------------------------------------------------------------

function recommendCleanCaaAlternatives(simIso: string): CaaMigrationOption[] {
  const res = execCypher(
    `MATCH (d:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(o:CAOwner)<-[:OWNED_BY]-(ca:CACert)
WHERE d.domain IN ['letsencrypt.org', 'pki.goog']
  AND ca.record_type = 'Intermediate'
  AND ca.is_ca = true
  AND ca.is_p256_ca = false
  AND ca.revoked = false
  AND ca.in_mozilla_onecrl = false
  AND ca.emudhra_weak_key_compromised = false
  AND ca.not_before <= $sim_iso
  AND ca.not_after >= $sim_iso
MATCH (ca)-[:VERIFIED_SIGNED_BY]->(r:CACert)
WHERE r.record_type = 'Root'
  AND r.is_p256_ca = false
  AND r.trust_chrome = true
  AND r.revoked = false
  AND r.not_before <= $sim_iso
  AND r.not_after >= $sim_iso
RETURN DISTINCT d.domain AS caa_domain, o.name AS ca_owner,
       ca.display_name AS display_name, ca.key_alg AS key_alg,
       ca.key_curve AS key_curve, ca.key_bits AS key_bits,
       ca.ekus AS ekus`,
    { sim_iso: simIso }
  );
  const out: CaaMigrationOption[] = [];
  for (const r of res.rows) {
    const ekus = Array.isArray(r.ekus) ? r.ekus.map(String) : [];
    if (ekus.length > 0 && !ekus.includes('serverAuth') && !ekus.includes('anyExtendedKeyUsage')) {
      continue;
    }
    out.push({
      caa_domain: String(r.caa_domain),
      ca_owner: String(r.ca_owner),
      display_name: String(r.display_name),
      key_alg: String(r.key_alg),
      key_curve: r.key_curve ? String(r.key_curve) : null,
      key_bits: typeof r.key_bits === 'number' ? r.key_bits : null,
    });
    if (out.length >= 6) break;
  }
  return out;
}

function checkCaaMigrationReadiness(
  caaDomains: string[],
  simDate: string,
  log?: CypherExecutionRecord[],
  caaSource: 'live_dns' | 'preset_example' | 'user_supplied' = 'user_supplied'
): CaaMigrationReadiness {
  const simIso = simDateIso(simDate);
  const simYmd = simDateYmd(simDate);
  const normalized = caaDomains.map((d) => d.trim().toLowerCase()).filter(Boolean);

  if (normalized.length === 0) {
    return {
      status: 'CAA_NOT_PROVIDED',
      caa_source: caaSource,
      queried_caa_domains: [],
      authorized_clean_intermediates: [],
      recommended_alternatives: recommendCleanCaaAlternatives(simIso),
    };
  }

  const res = execCypher(
    `MATCH (d:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(o:CAOwner)<-[:OWNED_BY]-(ca:CACert)
WHERE d.domain IN $domains
  AND ca.record_type = 'Intermediate'
  AND ca.is_ca = true
  AND (ca.has_key_usage = false OR ca.key_cert_sign = true)
MATCH p = (ca)-[:VERIFIED_SIGNED_BY*1..5]->(r:CACert)
WHERE r.record_type = 'Root'
  AND r.trust_chrome = true
  AND ALL(n IN nodes(p) WHERE
        n.is_p256_ca = false
    AND n.revoked_global = false
    AND n.chrome_revoked = false
    AND n.windows_revoked = false
    AND n.apple_revoked = false
    AND n.in_mozilla_onecrl = false
    AND n.emudhra_weak_key_compromised = false
    AND n.not_before <= $sim_iso
    AND n.not_after >= $sim_iso
  )
WITH d, o, ca, r, nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
WHERE ALL(i IN range(0, size(spkis) - 1)
      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
RETURN DISTINCT d.domain AS caa_domain,
       o.name AS ca_owner,
       ca.sha256 AS sha256,
       ca.display_name AS display_name,
       ca.key_alg AS key_alg,
       ca.key_curve AS key_curve,
       ca.key_bits AS key_bits,
       ca.ekus AS ekus,
       ca.not_after AS not_after,
       r.display_name AS root_name,
       ns`,
    { domains: normalized, sim_iso: simIso },
    log,
    'Mode B (DNS CAA Migration Readiness)'
  );

  const cleanOptions: CaaMigrationOption[] = [];
  const seenShas = new Set<string>();
  for (const r of res.rows) {
    const ekus = Array.isArray(r.ekus) ? r.ekus.map(String) : [];
    if (ekus.length > 0 && !ekus.includes('serverAuth') && !ekus.includes('anyExtendedKeyUsage')) {
      continue;
    }
    const pathNodes = (r.ns as unknown[]).map(unwrapNode);
    const hasDistrust = pathNodes.some(
      (n) =>
        (n.chrome_distrust_after && simYmd >= simDateYmd(n.chrome_distrust_after)) ||
        (n.mozilla_distrust_after && simYmd >= simDateYmd(n.mozilla_distrust_after)) ||
        (n.ms_distrust_after && simYmd >= simDateYmd(n.ms_distrust_after)) ||
        (n.apple_distrust_after && simYmd >= simDateYmd(n.apple_distrust_after))
    );
    if (hasDistrust) continue;

    const sha = String(r.sha256);
    if (seenShas.has(sha)) continue;
    seenShas.add(sha);
    cleanOptions.push({
      caa_domain: String(r.caa_domain),
      ca_owner: String(r.ca_owner),
      sha256: sha,
      display_name: String(r.display_name),
      key_alg: String(r.key_alg),
      key_curve: r.key_curve ? String(r.key_curve) : null,
      key_bits: typeof r.key_bits === 'number' ? r.key_bits : null,
      not_after: String(r.not_after),
      root_name: String(r.root_name),
    });
  }

  if (cleanOptions.length > 0) {
    const sourceNote =
      caaSource === 'live_dns'
        ? 'Verify full RFC 8659 issuance policy (including issuewild, accounturi, or validationmethods parameters) before re-issuing.'
        : 'Based on example/supplied CAA tags — verify live DNS CAA records before switching.';
    return {
      status: 'ZERO_DNS_CHANGE_MIGRATION',
      caa_source: caaSource,
      queried_caa_domains: normalized,
      explanation: `Candidate clean non-P-256 (RSA/P-384) TLS intermediates match CAA tags (${normalized.join(', ')}) across full verified chains (${cleanOptions.length} found). ${sourceNote}`,
      authorized_clean_intermediates: cleanOptions.slice(0, 10),
      recommended_alternatives: [],
    };
  }

  return {
    status: 'CAA_LOCK_IN_WARNING',
    caa_source: caaSource,
    queried_caa_domains: normalized,
    explanation: `The graph has no matching non-P-256 TLS chain for the checked CAA issuer identifiers on ${simYmd}. Confirm the provider’s issuance options before editing DNS.`,
    authorized_clean_intermediates: [],
    recommended_alternatives: recommendCleanCaaAlternatives(simIso),
  };
}

function auditCompromisedSpki(
  spkiSha256: string | null,
  customRootShas: Set<string>,
  log?: CypherExecutionRecord[],
  simDate?: string
): CompromisedSpkiReport {
  const simMs = simDate ? parseIsoUtcMs(simDate) : null;
  const res = spkiSha256
    ? execCypher(
        `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI {spki_sha256: $spki})<-[:HAS_SPKI]-(other:CACert)
WHERE c.ca_owner <> other.ca_owner
RETURN s.spki_sha256 AS spki_sha256,
       s.subject_cn AS subject_cn,
       s.key_alg AS key_alg,
       s.key_curve AS key_curve,
       c, other`,
        { spki: spkiSha256.toLowerCase() },
        log,
        'Compromised-SPKI Cross-Owner Leakage'
      )
    : execCypher(
        `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(other:CACert)
WHERE c.emudhra_weak_key_compromised = true
  AND c.ca_owner <> other.ca_owner
RETURN s.spki_sha256 AS spki_sha256,
       s.subject_cn AS subject_cn,
       s.key_alg AS key_alg,
       s.key_curve AS key_curve,
       c, other`,
        null,
        log,
        'Compromised-SPKI Cross-Owner Leakage'
      );

  const bySpki = new Map<
    string,
    {
      spki_sha256: string;
      subject_cn: string;
      key_alg: string;
      key_curve: string | null;
      certs: Map<string, CertMetadata>;
    }
  >();

  for (const row of res.rows) {
    const spki = String(row.spki_sha256);
    if (!bySpki.has(spki)) {
      bySpki.set(spki, {
        spki_sha256: spki,
        subject_cn: String(row.subject_cn),
        key_alg: String(row.key_alg),
        key_curve: row.key_curve ? String(row.key_curve) : null,
        certs: new Map(),
      });
    }
    const entry = bySpki.get(spki)!;
    const cNode = unwrapNode(row.c);
    const oNode = unwrapNode(row.other);
    entry.certs.set(cNode.sha256, cNode);
    entry.certs.set(oNode.sha256, oNode);
  }

  const leaked_spkis: CompromisedSpkiEntry[] = [];
  let exposedChainCount = 0;

  for (const [, entry] of bySpki) {
    const certs = Array.from(entry.certs.values());
    const owners = Array.from(new Set(certs.map((c) => c.ca_owner))).sort();
    const certReports: CompromisedSpkiCertReport[] = [];

    for (const c of certs) {
      const pRes = execCypher(
        `MATCH p = (c:CACert {sha256: $sha})-[:VERIFIED_SIGNED_BY*1..5]->(r:CACert)
WHERE r.record_type = 'Root'
WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
WHERE ALL(i IN range(0, size(spkis) - 1)
      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
RETURN ns`,
        { sha: c.sha256 }
      );
      const rootPaths = pRes.rows.map((pr) => (pr.ns as unknown[]).map(unwrapNode));
      const rootNames = new Set<string>();
      const exposedRoots = new Set<string>();

      for (const rp of rootPaths) {
        const rNode = rp[rp.length - 1];
        rootNames.add(rNode.display_name);
        if (customRootShas.size > 0 && customRootShas.has(rNode.sha256)) {
          const allValidOnDate =
            simMs === null ||
            rp.every((n) => {
              const nb = parseIsoUtcMs(n.not_before);
              const na = parseIsoUtcMs(n.not_after);
              return nb <= simMs && simMs <= na;
            });
          if (allValidOnDate) {
            exposedRoots.add(rNode.display_name);
            exposedChainCount += 1;
          }
        }
      }

      certReports.push({
        sha256: c.sha256,
        display_name: c.display_name,
        ca_owner: c.ca_owner,
        issuer_cn: c.issuer_cn,
        in_mozilla_onecrl: c.in_mozilla_onecrl,
        revoked: c.revoked,
        emudhra_weak_key_compromised: c.emudhra_weak_key_compromised,
        roots: Array.from(rootNames).sort(),
        exposed_in_custom_bundle: exposedRoots.size > 0,
        exposed_bundle_roots: Array.from(exposedRoots).sort(),
      });
    }

    leaked_spkis.push({
      spki_sha256: entry.spki_sha256,
      subject_cn: entry.subject_cn,
      key_alg: entry.key_alg,
      key_curve: entry.key_curve,
      owners,
      certificates: certReports,
    });
  }

  return {
    total_cross_owner_compromised_spkis: leaked_spkis.length,
    custom_bundle_checked: customRootShas.size > 0,
    custom_bundle_root_count: customRootShas.size,
    custom_bundle_exposed: exposedChainCount > 0,
    exposed_chain_count: exposedChainCount,
    leaked_spkis,
  };
}

// ---------------------------------------------------------------------------
// Mode A + Mode B Main Audit Orchestrator
// ---------------------------------------------------------------------------

function buildLocalAdjacency(bundle: ParsedBundlePayload): Map<string, string[]> {
  const adj = new Map<string, string[]>();
  for (const e of bundle.verified_edges) {
    if (e.status !== 'VALID') continue;
    const list = adj.get(e.child_sha256) ?? [];
    if (!list.includes(e.parent_sha256)) list.push(e.parent_sha256);
    adj.set(e.child_sha256, list);
  }
  return adj;
}

function buildUploadedTrails(
  startMeta: CertMetadata,
  sentMetaBySha: Map<string, CertMetadata>,
  adj: Map<string, string[]>
): CertMetadata[][] {
  const trails: CertMetadata[][] = [];
  const dfs = (curr: CertMetadata, trail: CertMetadata[], seenSpkis: Set<string>, depth: number) => {
    if (depth > 6) return;
    if (curr.in_ccadb) {
      trails.push([...trail]);
      return;
    }
    const parents = (adj.get(curr.sha256) ?? [])
      .map((sha) => sentMetaBySha.get(sha))
      .filter((m): m is CertMetadata => m !== undefined && !seenSpkis.has(m.spki_sha256));
    if (parents.length === 0) {
      trails.push([...trail]);
      return;
    }
    for (const parentMeta of parents) {
      const nextSeen = new Set(seenSpkis);
      nextSeen.add(parentMeta.spki_sha256);
      dfs(parentMeta, [...trail, parentMeta], nextSeen, depth + 1);
    }
  };
  dfs(startMeta, [startMeta], new Set([startMeta.spki_sha256]), 0);
  return trails;
}

function buildLocalPathsToCustomRoots(
  startMeta: CertMetadata,
  sentMetaBySha: Map<string, CertMetadata>,
  customRootMetaBySha: Map<string, CertMetadata>,
  adj: Map<string, string[]>
): CertMetadata[][] {
  const paths: CertMetadata[][] = [];
  const dfs = (curr: CertMetadata, trail: CertMetadata[], seenSpkis: Set<string>, depth: number) => {
    if (depth > 6) return;
    if (customRootMetaBySha.has(curr.sha256)) {
      paths.push([...trail]);
      return;
    }
    for (const parentSha of adj.get(curr.sha256) ?? []) {
      const parentMeta = customRootMetaBySha.get(parentSha) ?? sentMetaBySha.get(parentSha);
      if (!parentMeta) continue;
      if (seenSpkis.has(parentMeta.spki_sha256)) continue;
      if (customRootMetaBySha.has(parentSha)) {
        paths.push([...trail, parentMeta]);
      } else {
        const nextSeen = new Set(seenSpkis);
        nextSeen.add(parentMeta.spki_sha256);
        dfs(parentMeta, [...trail, parentMeta], nextSeen, depth + 1);
      }
    }
  };
  dfs(startMeta, [startMeta], new Set([startMeta.spki_sha256]), 0);
  return paths;
}

async function runAudit(params: {
  bundle: ParsedBundlePayload;
  hostname: string | null;
  simDate: string;
  caaDomains: string[];
  whatIfRules: WhatIfDistrustRule[];
  caaSource?: 'live_dns' | 'preset_example' | 'user_supplied';
  strictLeafExpiry?: boolean | null;
}): Promise<AuditResult> {
  const {
    bundle,
    hostname,
    simDate,
    caaDomains,
    whatIfRules,
    caaSource = 'user_supplied',
    strictLeafExpiry = null,
  } = params;
  const cypherLog: CypherExecutionRecord[] = [];

  const leafMeta = enrichCert(bundle.leaf);
  const sentMetaBySha = new Map<string, CertMetadata>();
  for (const im of bundle.sent_intermediates) {
    sentMetaBySha.set(im.sha256, enrichCert(im));
  }
  const sentShas = Array.from(sentMetaBySha.keys());

  const customRootMetaBySha = new Map<string, CertMetadata>();
  for (const cr of bundle.custom_roots) {
    const enriched = enrichCert(cr);
    enriched.record_type = 'Root';
    customRootMetaBySha.set(enriched.sha256, enriched);
  }
  const customRootShas = new Set<string>(customRootMetaBySha.keys());
  const hasCustomBundle = customRootShas.size > 0;

  const adj = buildLocalAdjacency(bundle);
  const leafParents = adj.get(leafMeta.sha256) ?? [];
  const directIssuersSent = leafParents
    .map((sha) => sentMetaBySha.get(sha))
    .filter((m): m is CertMetadata => Boolean(m));
  const directCustomRoots = leafParents
    .map((sha) => customRootMetaBySha.get(sha))
    .filter((m): m is CertMetadata => Boolean(m));

  const graphNodes = new Map<string, CertMetadata>();
  graphNodes.set(leafMeta.sha256, leafMeta);
  for (const m of sentMetaBySha.values()) {
    graphNodes.set(m.sha256, m);
  }
  const graphEdges = new Map<string, GraphEdge>();
  const addEdge = (source: string, target: string, type: GraphEdge['type']) => {
    const key = `${source}->${target}:${type}`;
    if (!graphEdges.has(key)) {
      graphEdges.set(key, { source, target, type });
    }
  };

  const storeResults = {} as Record<ClientProfile, StoreResult>;
  let loggedStrictModeA = false;
  let loggedFirefoxModeA = false;

  for (const profile of ALL_PROFILES) {
    if (profile === 'custom_bundle' && !hasCustomBundle) {
      storeResults[profile] = {
        profile,
        verdict: 'SKIPPED',
        reason_code: 'NO_CUSTOM_BUNDLE_PROVIDED',
        reason_detail: 'No custom ca-certificates.crt bundle supplied.',
        failing_hop_index: null,
        failing_cert: null,
        used_firefox_preload: false,
        selected_path: [],
        candidate_paths_checked: 0,
      };
      continue;
    }

    if (bundle.unsupported_sig_alg && directIssuersSent.length === 0 && directCustomRoots.length === 0) {
      storeResults[profile] = {
        profile,
        verdict: 'FAIL',
        reason_code: 'UNSUPPORTED_SIG_ALG',
        reason_detail: bundle.sig_errors.join('; ') || 'Unsupported signature algorithm.',
        failing_hop_index: 0,
        failing_cert: leafMeta.display_name,
        used_firefox_preload: false,
        selected_path: [leafMeta],
        candidate_paths_checked: 0,
      };
      continue;
    }

    const candidatePaths: Array<{ path: CertMetadata[]; usedPreload: boolean }> = [];

    if (profile === 'custom_bundle') {
      for (const rc of directCustomRoots) {
        candidatePaths.push({ path: [leafMeta, rc], usedPreload: false });
      }
      for (const di of directIssuersSent) {
        for (const lp of buildLocalPathsToCustomRoots(di, sentMetaBySha, customRootMetaBySha, adj)) {
          candidatePaths.push({ path: [leafMeta, ...lp], usedPreload: false });
        }
        if (di.in_ccadb) {
          for (const rp of queryRelatePathsFromSha(di.sha256, sentShas, false)) {
            if (rp.length > 0 && customRootShas.has(rp[rp.length - 1].sha256)) {
              candidatePaths.push({ path: [leafMeta, ...rp], usedPreload: false });
            }
          }
        }
      }
      // Direct CCADB CA cert or standalone root audit against custom_bundle (e.g., Fixture 3 eMudhra + Docker bundle!)
      if (directIssuersSent.length === 0 && leafMeta.is_ca) {
        if (customRootShas.has(leafMeta.sha256)) {
          candidatePaths.push({ path: [leafMeta], usedPreload: false });
        } else if (leafMeta.in_ccadb) {
          const allowedWithLeaf = [...sentShas, leafMeta.sha256];
          for (const rp of queryRelatePathsFromSha(
            leafMeta.sha256,
            allowedWithLeaf,
            false,
            cypherLog,
            'Mode A (Custom Container Bundle Path)'
          )) {
            if (rp.length >= 2 && customRootShas.has(rp[rp.length - 1].sha256)) {
              candidatePaths.push({ path: [leafMeta, ...rp.slice(1)], usedPreload: false });
            }
          }
        }
      }
    } else {
      const allowPreload = profile === 'firefox';
      for (const di of directIssuersSent) {
        if (di.in_ccadb) {
          const shouldLog =
            (allowPreload && !loggedFirefoxModeA) || (!allowPreload && !loggedStrictModeA);
          const rps = queryRelatePathsFromSha(
            di.sha256,
            sentShas,
            allowPreload,
            shouldLog ? cypherLog : undefined,
            allowPreload ? 'Mode A (Firefox + Preload Traversal)' : 'Mode A (Strict Client-View Traversal)'
          );
          if (shouldLog) {
            if (allowPreload) loggedFirefoxModeA = true;
            else loggedStrictModeA = true;
          }
          for (const rp of rps) {
            const usedPre = rp.slice(0, -1).some((n) => !sentMetaBySha.has(n.sha256));
            candidatePaths.push({ path: [leafMeta, ...rp], usedPreload: usedPre });
          }
        } else {
          // Parity with Python _build_uploaded_trails: walk verified local server-sent intermediates
          // up to any CCADB-known intermediate/root (e.g. Leaf -> new I_1 -> CCADB I_2 -> Root)
          for (const trail of buildUploadedTrails(di, sentMetaBySha, adj)) {
            const tail = trail[trail.length - 1];
            if (tail.in_ccadb) {
              const rps = queryRelatePathsFromSha(tail.sha256, sentShas, allowPreload);
              for (const rp of rps) {
                const combined = [...trail.slice(0, -1), ...rp];
                const spkis = combined.map((n) => n.spki_sha256);
                if (new Set(spkis).size !== spkis.length) continue;
                const usedPre = rp.slice(0, -1).some((n) => !sentMetaBySha.has(n.sha256));
                candidatePaths.push({ path: [leafMeta, ...combined], usedPreload: usedPre });
              }
            } else {
              candidatePaths.push({ path: [leafMeta, ...trail], usedPreload: false });
            }
          }
        }
      }

      // Direct CCADB CA cert or standalone root audit (e.g., Fixture 3 eMudhra or pasted root)
      if (directIssuersSent.length === 0 && leafMeta.is_ca) {
        if (leafMeta.record_type === 'Root') {
          candidatePaths.push({ path: [leafMeta], usedPreload: false });
        }
        if (leafMeta.in_ccadb) {
          const allowedWithLeaf = [...sentShas, leafMeta.sha256];
          const shouldLog =
            (allowPreload && !loggedFirefoxModeA) || (!allowPreload && !loggedStrictModeA);
          const rps = queryRelatePathsFromSha(
            leafMeta.sha256,
            allowedWithLeaf,
            allowPreload,
            shouldLog ? cypherLog : undefined,
            allowPreload ? 'Mode A (Firefox Direct CA Audit)' : 'Mode A (Strict Direct CA Audit)'
          );
          if (shouldLog) {
            if (allowPreload) loggedFirefoxModeA = true;
            else loggedStrictModeA = true;
          }
          for (const rp of rps) {
            if (rp.length >= 2) {
              const usedPre = rp.slice(1, -1).some((n) => !allowedWithLeaf.includes(n.sha256));
              candidatePaths.push({ path: [leafMeta, ...rp.slice(1)], usedPreload: usedPre });
            }
          }
        }
      }

      // Firefox ONLY: preloaded missing direct issuer (with cryptographic signature verification!)
      if (allowPreload && directIssuersSent.length === 0 && !(leafMeta.is_ca && leafMeta.in_ccadb)) {
        const preloadedIssuers = await queryFirefoxPreloadedIssuers(
          leafMeta,
          bundle.leaf_raw_b64,
          cypherLog
        );
        for (const pi of preloadedIssuers) {
          const rps = queryRelatePathsFromSha(
            pi.sha256,
            sentShas,
            true,
            cypherLog,
            'Mode A (Firefox Preloaded Chain Traversal)'
          );
          for (const rp of rps) {
            candidatePaths.push({ path: [leafMeta, ...rp], usedPreload: true });
          }
        }
      }
    }

    // Deduplicate paths
    const deduped: Array<{ path: CertMetadata[]; usedPreload: boolean }> = [];
    const seenKeys = new Set<string>();
    for (const item of candidatePaths) {
      const k = item.path.map((n) => n.sha256).join('>');
      if (!seenKeys.has(k)) {
        seenKeys.add(k);
        deduped.push(item);
      }
    }

    // Add to graph
    for (const { path, usedPreload } of deduped) {
      for (const n of path) {
        if (!graphNodes.has(n.sha256)) graphNodes.set(n.sha256, n);
      }
      for (let i = 0; i < path.length - 1; i++) {
        const a = path[i];
        const b = path[i + 1];
        const etype: GraphEdge['type'] =
          usedPreload && !sentMetaBySha.has(b.sha256) && b.record_type !== 'Root'
            ? 'SIGNED_BY_PRELOAD'
            : 'VERIFIED_SIGNED_BY';
        addEdge(a.sha256, b.sha256, etype);
      }
    }

    // Validate candidate paths
    let passingPath: CertMetadata[] | null = null;
    let passingUsedPreload = false;
    let bestFailure: PathValidationResult | null = null;
    let bestFailurePath: CertMetadata[] = [];

    for (const { path, usedPreload } of deduped) {
      const vres = validatePath(
        path,
        profile,
        simDate,
        hostname,
        whatIfRules,
        profile === 'custom_bundle' ? customRootShas : null,
        strictLeafExpiry
      );
      if (vres.valid) {
        if (!passingPath || (passingUsedPreload && !usedPreload)) {
          passingPath = path;
          passingUsedPreload = usedPreload;
        }
      } else {
        if (
          !bestFailure ||
          (bestFailure.reason_code === 'UNTRUSTED_ROOT' && vres.reason_code !== 'UNTRUSTED_ROOT')
        ) {
          bestFailure = vres;
          bestFailurePath = path;
        }
      }
    }

    if (passingPath) {
      storeResults[profile] = {
        profile,
        verdict: 'PASS',
        reason_code: passingUsedPreload ? 'OK_VIA_FIREFOX_PRELOAD' : 'OK',
        reason_detail: passingUsedPreload
          ? 'Valid chain built using Mozilla Remote Settings preloaded intermediate (missing from server TLS handshake).'
          : profile === 'custom_bundle' && leafMeta.emudhra_weak_key_compromised
            ? 'EXPOSED: Custom container bundle still trusts this compromised cross-signed CA!'
            : 'Valid chain to trusted root.',
        failing_hop_index: null,
        failing_cert: null,
        used_firefox_preload: passingUsedPreload,
        selected_path: passingPath,
        candidate_paths_checked: deduped.length,
      };
    } else if (bestFailure) {
      storeResults[profile] = {
        profile,
        verdict: 'FAIL',
        reason_code: bestFailure.reason_code ?? 'VALIDATION_FAILED',
        reason_detail: bestFailure.reason_detail ?? 'Path validation failed.',
        failing_hop_index: bestFailure.failing_hop_index,
        failing_cert: bestFailure.failing_cert,
        used_firefox_preload: false,
        selected_path: bestFailurePath,
        candidate_paths_checked: deduped.length,
      };
    } else {
      const missing = directIssuersSent.length === 0;
      storeResults[profile] = {
        profile,
        verdict: 'FAIL',
        reason_code: missing ? 'MISSING_INTERMEDIATE' : 'NO_TRUSTED_PATH',
        reason_detail: missing
          ? `Server did not send intermediate issuing '${leafMeta.display_name}' (expected issuer: '${leafMeta.issuer_cn}').`
          : `No verified path from server-sent chain to any trusted root in '${profile}'.`,
        failing_hop_index: 0,
        failing_cert: leafMeta.display_name,
        used_firefox_preload: false,
        selected_path: [leafMeta],
        candidate_paths_checked: 0,
      };
    }
  }

  // Overall verdict + Firefox fragility check
  const ffRes = storeResults.firefox;
  const strictMissing = ALL_PROFILES.filter(
    (p) =>
      p !== 'firefox' &&
      storeResults[p].verdict === 'FAIL' &&
      storeResults[p].reason_code === 'MISSING_INTERMEDIATE'
  );
  let overallVerdict: AuditResult['overall_verdict'] = 'PASS';
  if (ffRes && ffRes.verdict === 'PASS' && ffRes.used_firefox_preload && strictMissing.length > 0) {
    overallVerdict = 'WARN_MISSING_INTERMEDIATE_FRAGILE';
    ffRes.fragility_warning = 'WARN_MISSING_INTERMEDIATE_FRAGILE';
  } else if (ALL_PROFILES.some((p) => storeResults[p].verdict === 'FAIL')) {
    overallVerdict = 'FAIL';
  }

  // Mode B: Remediation Discovery
  const failingStores = ALL_PROFILES.filter((p) => storeResults[p].verdict === 'FAIL');
  let remediation: RemediationResult | null = null;
  if (failingStores.length > 0) {
    const primaryI1 = directIssuersSent[0] ?? null;
    remediation = await runModeBRemediation({
      leafMeta,
      leafRawB64: bundle.leaf_raw_b64,
      directIssuer: primaryI1,
      failingStores,
      storeResults,
      simDate,
      hostname,
      caaDomains,
      caaSource,
      strictLeafExpiry,
      whatIfRules,
      customRootShas: hasCustomBundle ? customRootShas : null,
      graphNodes,
      addEdge,
      cypherLog,
    });
  }

  // Compromised SPKI Cross-Owner Leakage check if relevant
  let compromisedSpkiAlert: CompromisedSpkiReport | null = null;
  const compromisedNode = Array.from(graphNodes.values()).find(
    (n) => n.emudhra_weak_key_compromised || n.in_mozilla_onecrl
  );
  if (compromisedNode) {
    compromisedSpkiAlert = auditCompromisedSpki(
      compromisedNode.spki_sha256,
      customRootShas,
      cypherLog,
      simDate
    );
    // Inject real multi-owner cross-sign sibling certs + their verified paths to roots into the graph
    for (const leaked of compromisedSpkiAlert.leaked_spkis) {
      for (const certRep of leaked.certificates) {
        const siblingNode = getCertBySha256(certRep.sha256);
        if (siblingNode && !graphNodes.has(siblingNode.sha256)) {
          graphNodes.set(siblingNode.sha256, siblingNode);
        }
        const pRes = execCypher(
          `MATCH p = (c:CACert {sha256: $sha})-[:VERIFIED_SIGNED_BY*1..5]->(r:CACert)
           WHERE r.record_type = 'Root'
           WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
           WHERE ALL(i IN range(0, size(spkis) - 1)
                 WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
           RETURN ns`,
          { sha: certRep.sha256 }
        );
        for (const pr of pRes.rows) {
          const ns = (pr.ns as unknown[]).map(unwrapNode);
          for (const n of ns) {
            if (!graphNodes.has(n.sha256)) graphNodes.set(n.sha256, n);
          }
          for (let i = 0; i < ns.length - 1; i++) {
            addEdge(ns[i].sha256, ns[i + 1].sha256, 'VERIFIED_SIGNED_BY');
          }
        }
      }
    }
  }

  const simMs = parseIsoUtcMs(simDate);
  const baselineMs = parseIsoUtcMs(BASELINE_DATE_ISO);
  const leafNb = parseIsoUtcMs(leafMeta.not_before);
  const leafNa = parseIsoUtcMs(leafMeta.not_after);
  const isPolicyProjection =
    !leafMeta.is_ca && simMs > leafNa && (
      strictLeafExpiry === false ||
      (strictLeafExpiry === null && simMs > baselineMs && leafNb <= baselineMs && baselineMs <= leafNa)
    );

  return {
    sim_date: simDateYmd(simDate),
    hostname,
    overall_verdict: overallVerdict,
    is_policy_projection: isPolicyProjection,
    custom_bundle_root_shas: Array.from(customRootShas),
    leaf: leafMeta,
    server_sent_intermediates: Array.from(sentMetaBySha.values()),
    stores: storeResults,
    remediation,
    graph: {
      nodes: Array.from(graphNodes.values()),
      edges: Array.from(graphEdges.values()),
    },
    cypher_log: cypherLog,
    compromised_spki_alert: compromisedSpkiAlert,
  };
}

async function runModeBRemediation(args: {
  leafMeta: CertMetadata;
  leafRawB64?: string;
  directIssuer: CertMetadata | null;
  failingStores: ClientProfile[];
  storeResults: Record<ClientProfile, StoreResult>;
  simDate: string;
  hostname: string | null;
  caaDomains: string[];
  caaSource: 'live_dns' | 'preset_example' | 'user_supplied';
  strictLeafExpiry: boolean | null;
  whatIfRules: WhatIfDistrustRule[];
  customRootShas: Set<string> | null;
  graphNodes: Map<string, CertMetadata>;
  addEdge: (source: string, target: string, type: GraphEdge['type']) => void;
  cypherLog: CypherExecutionRecord[];
}): Promise<RemediationResult> {
  const {
    leafMeta,
    leafRawB64,
    directIssuer,
    failingStores,
    storeResults,
    simDate,
    hostname,
    caaDomains,
    caaSource,
    strictLeafExpiry,
    whatIfRules,
    customRootShas,
    graphNodes,
    addEdge,
    cypherLog,
  } = args;

  const simMs = parseIsoUtcMs(simDate);
  const simYmd = simDateYmd(simDate);

  // Case -2: RFC 9525 Leaf hostname mismatch
  if (failingStores.some((s) => storeResults[s].reason_code === 'LEAF_HOSTNAME_MISMATCH')) {
    return {
      verdict: 'LEAF_REISSUANCE_MANDATORY',
      reason_code: 'LEAF_HOSTNAME_MISMATCH',
      explanation: `The leaf certificate does not cover '${hostname}'. Swapping intermediate chain files cannot change a leaf certificate's Subject Alternative Names — a new leaf certificate covering '${hostname}' must be issued.`,
      alternate_cross_certs: [],
      caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
    };
  }

  // Case -1: Leaf expiry / not-yet-valid (when not covered by Policy Projection)
  if (!leafMeta.is_ca) {
    const leafNb = parseIsoUtcMs(leafMeta.not_before);
    const leafNa = parseIsoUtcMs(leafMeta.not_after);
    const baselineMs = parseIsoUtcMs(BASELINE_DATE_ISO);
    const projectsRenewal =
      simMs > leafNa &&
      (strictLeafExpiry === false ||
        (strictLeafExpiry === null && simMs > baselineMs && leafNb <= baselineMs && baselineMs <= leafNa));
    if (simMs > leafNa && !projectsRenewal) {
      return {
        verdict: 'LEAF_REISSUANCE_MANDATORY',
        reason_code: 'LEAF_EXPIRED',
        explanation: `Leaf certificate '${leafMeta.display_name}' expired on ${leafMeta.not_after} (evaluated on ${simYmd}). Swapping intermediate chain files cannot extend an expired leaf certificate's validity window — a new leaf certificate must be issued.`,
        alternate_cross_certs: [],
        caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
      };
    }
    if (simMs < leafNb) {
      return {
        verdict: 'LEAF_REISSUANCE_MANDATORY',
        reason_code: 'LEAF_NOT_YET_VALID',
        explanation: `Leaf certificate '${leafMeta.display_name}' is not valid until ${leafMeta.not_before} (evaluated on ${simYmd}). Swapping intermediate chain files cannot make a not-yet-valid leaf certificate valid.`,
        alternate_cross_certs: [],
        caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
      };
    }
  }

  // Case 0: Missing direct intermediate — cryptographically verify AND re-evaluate full resulting chain!
  if (!directIssuer) {
    if (leafMeta.is_ca && leafMeta.emudhra_weak_key_compromised) {
      return {
        verdict: 'LEAF_REISSUANCE_MANDATORY',
        reason_code: 'COMPROMISED_CA_SPKI',
        explanation: `'${leafMeta.display_name}' is a weak-key compromised CA blocked by browser OneCRL/CRLSet. Revoke and replace all certificates issued under this CA and update container ca-certificates.crt bundles immediately.`,
        alternate_cross_certs: [],
        caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
      };
    }
    const preloaded = await queryFirefoxPreloadedIssuers(leafMeta, leafRawB64);
    if (preloaded.length > 0) {
      const evalStores = ALL_PROFILES.filter((s) => storeResults[s].verdict !== 'SKIPPED');
      const restored: AlternateCrossCert[] = [];
      for (const pi of preloaded) {
        const rps = queryRelatePathsFromSha(pi.sha256, [pi.sha256], true);
        for (const rp of rps) {
          const candPath = [leafMeta, ...rp];
          const storesFixed: string[] = [];
          const storesPassing: string[] = [];
          for (const st of evalStores) {
            const vres = validatePath(
              candPath,
              st,
              simDate,
              hostname,
              whatIfRules,
              st === 'custom_bundle' ? customRootShas : null,
              strictLeafExpiry
            );
            if (vres.valid) {
              storesPassing.push(st);
              if (failingStores.includes(st)) storesFixed.push(st);
            }
          }
          if (failingStores.every((fs) => storesFixed.includes(fs))) {
            restored.push({
              sha256: pi.sha256,
              display_name: pi.display_name,
              issuer_cn: pi.issuer_cn,
              ca_owner: pi.ca_owner,
              key_alg: pi.key_alg,
              key_curve: pi.key_curve,
              stores_fixed: storesFixed,
              stores_passing: storesPassing,
              chain: rp,
            });
            break;
          }
        }
      }
      if (restored.length > 0) {
        return {
          verdict: 'CHAIN_SWAP_POSSIBLE',
          subtype: 'SEND_MISSING_INTERMEDIATE',
          explanation: `Server omitted the direct issuing intermediate '${restored[0].display_name}'. Firefox masked this failure via Remote Settings preloading, while Chrome, Windows, Apple, and CLI clients fail. Configure your TLS server to send the complete fullchain.pem — verified to restore all failing stores on ${simYmd}.`,
          alternate_cross_certs: restored,
          caa_migration: null,
        };
      }
      const pi0 = preloaded[0];
      return {
        verdict: 'LEAF_REISSUANCE_MANDATORY',
        reason_code: 'MISSING_INTERMEDIATE_AND_TAINTED',
        explanation: `Your server is missing intermediate '${pi0.display_name}', AND '${pi0.display_name}' (${pi0.key_alg}${pi0.key_curve ? ` ${pi0.key_curve}` : ''}) itself fails policy on ${simYmd}. Simply adding '${pi0.display_name}' fixes Windows/Apple today, but you must issue a new certificate under a clean P-384/RSA CA before March 15, 2027.`,
        alternate_cross_certs: [],
        caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
      };
    }
    return {
      verdict: 'LEAF_REISSUANCE_MANDATORY',
      explanation:
        'Direct issuing intermediate is missing from the server-sent chain and could not be cryptographically verified in CCADB. Re-issue or supply the valid intermediate certificate.',
      alternate_cross_certs: [],
      caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
    };
  }

  // Case 1: Leaf AKI pins authorityCertSerialNumber
  if (leafMeta.aki_serial_pinned) {
    return {
      verdict: 'LEAF_REISSUANCE_MANDATORY',
      reason_code: 'AKI_SERIAL_PINNED',
      explanation: `Leaf certificate's AuthorityKeyIdentifier pins authorityCertSerialNumber (0x${leafMeta.aki_serial_hex}), locking validation to the exact issuing certificate serial. Cross-signing cannot satisfy a serial-pinned AKI — leaf re-issuance is mandatory.`,
      alternate_cross_certs: [],
      caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
    };
  }

  // Case 2: Direct issuer I_1 itself violates policy/validity or uses P-256
  const taintReasons: string[] = [];
  if (simMs > parseIsoUtcMs(directIssuer.not_after)) {
    taintReasons.push(`direct issuer '${directIssuer.display_name}' is expired (${directIssuer.not_after})`);
  } else if (simMs < parseIsoUtcMs(directIssuer.not_before)) {
    taintReasons.push(`direct issuer '${directIssuer.display_name}' is not yet valid (${directIssuer.not_before})`);
  }
  if (directIssuer.is_p256_ca) {
    taintReasons.push(
      `direct issuer '${directIssuer.display_name}' uses an ECDSA P-256 CA key (distrusted by Chrome/Edge starting ${CHROME_P256_CA_DISTRUST_DATE}; cross-signing cannot remediate a P-256 direct issuer)`
    );
  }
  for (const st of failingStores) {
    const gate = checkCaPolicyGate(directIssuer, false, st, simYmd);
    if (gate) taintReasons.push(`[${st}] ${gate[1]}`);
    const wif = checkWhatIf(directIssuer, simYmd, whatIfRules);
    if (wif) taintReasons.push(`[${st}] ${wif}`);
  }

  if (taintReasons.length > 0) {
    const keyLabel = `${directIssuer.key_alg}${directIssuer.key_curve ? ` ${directIssuer.key_curve}` : ''}`;
    return {
      verdict: 'LEAF_REISSUANCE_MANDATORY',
      reason_code: 'DIRECT_ISSUER_TAINTED',
      explanation: `Direct issuing intermediate '${directIssuer.display_name}' (${keyLabel}) itself violates policy: ${taintReasons.join('; ')}. Because the leaf's cryptographic signature is permanently bound to this intermediate's SPKI, cross-signing cannot rescue a tainted direct issuer — leaf re-issuance under a clean RSA/P-384 intermediate is mandatory.`,
      alternate_cross_certs: [],
      caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
    };
  }

  // Case 3: Direct issuer I_1 is clean -> query Relate for alternate cross-certs sharing (SubjectDN, SPKI)
  const altRes = execCypher(
    `MATCH (s:SPKI {spki_sha256: $i1_spki})<-[:HAS_SPKI]-(alt:CACert)
WHERE alt.subject_dn_hash = $i1_subject_dn_hash
MATCH p = (alt)-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
WHERE r.record_type = 'Root'
WITH alt, nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
WHERE ALL(i IN range(0, size(spkis) - 1)
      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
RETURN alt, ns`,
    {
      i1_spki: directIssuer.spki_sha256,
      i1_subject_dn_hash: directIssuer.subject_dn_hash,
    },
    cypherLog,
    'Mode B (Alternate Cross-Sign Swap Discovery)'
  );

  const evalStores = ALL_PROFILES.filter((s) => storeResults[s].verdict !== 'SKIPPED');
  const previouslyPassing = evalStores.filter((s) => storeResults[s].verdict === 'PASS');
  const validAlternates: AlternateCrossCert[] = [];
  const seenKeys = new Set<string>();

  for (const row of altRes.rows) {
    const altNode = unwrapNode(row.alt);
    const ns = (row.ns as unknown[]).map(unwrapNode);
    const candPath = [leafMeta, ...ns];
    const pkey = candPath.map((n) => n.sha256).join('>');
    if (seenKeys.has(pkey)) continue;
    seenKeys.add(pkey);

    const storesFixed: string[] = [];
    const storesPassing: string[] = [];
    for (const st of evalStores) {
      const vres = validatePath(
        candPath,
        st,
        simDate,
        hostname,
        whatIfRules,
        st === 'custom_bundle' ? customRootShas : null,
        strictLeafExpiry
      );
      if (vres.valid) {
        storesPassing.push(st);
        if (failingStores.includes(st)) storesFixed.push(st);
      }
    }

    if (
      failingStores.every((fs) => storesFixed.includes(fs)) &&
      previouslyPassing.every((ps) => storesPassing.includes(ps))
    ) {
      validAlternates.push({
        sha256: altNode.sha256,
        display_name: altNode.display_name,
        issuer_cn: altNode.issuer_cn,
        ca_owner: altNode.ca_owner,
        key_alg: altNode.key_alg,
        key_curve: altNode.key_curve,
        not_after: altNode.not_after,
        stores_fixed: storesFixed,
        stores_passing: storesPassing,
        chain: ns,
      });
    }
  }

  if (validAlternates.length > 0) {
    validAlternates.sort(
      (a, b) =>
        (b.stores_fixed?.length ?? 0) - (a.stores_fixed?.length ?? 0) ||
        (b.stores_passing?.length ?? 0) - (a.stores_passing?.length ?? 0) ||
        (a.chain?.length ?? 0) - (b.chain?.length ?? 0)
    );
    const best = validAlternates[0];
    // Overlay Mode B swap path onto the visualization graph in dashed emerald!
    if (best.chain && best.chain.length > 0) {
      for (const n of best.chain) {
        if (!graphNodes.has(n.sha256)) graphNodes.set(n.sha256, n);
      }
      addEdge(leafMeta.sha256, best.chain[0].sha256, 'MODE_B_SWAP');
      for (let i = 0; i < best.chain.length - 1; i++) {
        addEdge(best.chain[i].sha256, best.chain[i + 1].sha256, 'MODE_B_SWAP');
      }
    }
    const keyLabel = `${directIssuer.key_alg}${directIssuer.key_curve ? ` ${directIssuer.key_curve}` : ''}`;
    return {
      verdict: 'CHAIN_SWAP_POSSIBLE',
      reason_code: 'ALTERNATE_CROSS_CERT_FOUND',
      explanation: `Direct issuer '${directIssuer.display_name}' is clean (${keyLabel}) and leaf AKI is not serial-pinned. CCADB holds an alternate cross-certificate for the exact same (SubjectDN, SPKI) issued by '${best.issuer_cn}' (${best.sha256.slice(0, 16)}...), fixing ${best.stores_fixed?.join(', ')} with ZERO leaf re-issuance!`,
      alternate_cross_certs: validAlternates.slice(0, 5),
      caa_migration: null,
    };
  }

  return {
    verdict: 'LEAF_REISSUANCE_MANDATORY',
    reason_code: 'NO_CLEAN_CROSS_SIGN_AVAILABLE',
    explanation: `Direct issuer '${directIssuer.display_name}' is clean, but no valid alternate cross-certificate exists in CCADB that satisfies ${failingStores.join(', ')} on ${simYmd}. Leaf re-issuance under a clean chain is required.`,
    alternate_cross_certs: [],
    caa_migration: checkCaaMigrationReadiness(caaDomains, simDate, cypherLog, caaSource),
  };
}

// ---------------------------------------------------------------------------
// Global PKI Explorer Queries (Live Relate WASM Cypher)
// ---------------------------------------------------------------------------

function getExplorerData(): ExplorerData {
  const t0 = performance.now();

  // 1. Active unexpired TLS P-256 intermediates by CA Owner (Mar 15, 2027 blast radius)
  const p256Res = execCypher(
    `MATCH (c:CACert)
     WHERE c.record_type = 'Intermediate'
       AND c.is_p256_ca = true
       AND c.revoked = false
       AND c.not_after >= '2026-12-08T00:00:00Z'
     RETURN c.ca_owner AS owner, c.ekus AS ekus`
  );
  const ownerCounts = new Map<string, number>();
  for (const row of p256Res.rows) {
    const ekus = Array.isArray(row.ekus) ? row.ekus.map(String) : [];
    if (ekus.length > 0 && !ekus.includes('serverAuth') && !ekus.includes('anyExtendedKeyUsage')) {
      continue;
    }
    const owner = String(row.owner || 'Unknown');
    ownerCounts.set(owner, (ownerCounts.get(owner) ?? 0) + 1);
  }
  const top_p256_owners: OwnerP256Count[] = Array.from(ownerCounts.entries())
    .map(([owner, count]) => ({ owner, count }))
    .sort((a, b) => b.count - a.count || a.owner.localeCompare(b.owner));

  // 2. All 101 Multi-Owner Cross-Signed SPKIs
  const spkiRes = execCypher(
    `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(o:CACert)
     WHERE c.ca_owner <> o.ca_owner
     RETURN DISTINCT s.spki_sha256 AS spki_sha256,
            s.subject_cn AS subject_cn,
            s.key_alg AS key_alg,
            s.key_curve AS key_curve,
            s.key_bits AS key_bits,
            s.is_p256_ca AS is_p256_ca,
            c.ca_owner AS owner,
            c.emudhra_weak_key_compromised AS emudhra_weak,
            c.in_mozilla_onecrl AS onecrl`
  );

  const bySpki = new Map<
    string,
    {
      spki_sha256: string;
      subject_cn: string;
      key_alg: string;
      key_curve: string | null;
      key_bits: number | null;
      is_p256_ca: boolean;
      owners: Set<string>;
      emudhra_weak: boolean;
      in_onecrl: boolean;
    }
  >();

  for (const row of spkiRes.rows) {
    const spki = String(row.spki_sha256);
    if (!bySpki.has(spki)) {
      bySpki.set(spki, {
        spki_sha256: spki,
        subject_cn: String(row.subject_cn || ''),
        key_alg: String(row.key_alg || 'Other'),
        key_curve: row.key_curve ? String(row.key_curve) : null,
        key_bits: typeof row.key_bits === 'number' ? row.key_bits : null,
        is_p256_ca: Boolean(row.is_p256_ca),
        owners: new Set<string>(),
        emudhra_weak: false,
        in_onecrl: false,
      });
    }
    const item = bySpki.get(spki)!;
    item.owners.add(String(row.owner || 'Unknown'));
    if (Boolean(row.emudhra_weak)) item.emudhra_weak = true;
    if (Boolean(row.onecrl)) item.in_onecrl = true;
  }

  // 2b. Multi-Owner SPKIs where the SPKI OR any verified issuer/root in its chain uses P-256
  const p256ChainRes = execCypher(
    `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(o:CACert)
     WHERE c.ca_owner <> o.ca_owner
     MATCH (c)-[:VERIFIED_SIGNED_BY*0..5]->(anc:CACert)
     WHERE anc.is_p256_ca = true
     RETURN DISTINCT s.spki_sha256 AS spki`
  );
  const p256ChainSet = new Set(p256ChainRes.rows.map((r) => String(r.spki)));

  const multi_owner_spkis: MultiOwnerSpkiRow[] = Array.from(bySpki.values())
    .map((x) => ({
      spki_sha256: x.spki_sha256,
      subject_cn: x.subject_cn,
      key_alg: x.key_alg,
      key_curve: x.key_curve,
      key_bits: x.key_bits,
      is_p256_ca: x.is_p256_ca,
      p256_chain_impacted: x.is_p256_ca || p256ChainSet.has(x.spki_sha256),
      owners: Array.from(x.owners).sort(),
      emudhra_weak: x.emudhra_weak,
      in_onecrl: x.in_onecrl,
    }))
    .sort((a, b) => {
      // Surface Oct 2026 eMudhra / OneCRL and P-256 chain impacted first
      const score = (r: MultiOwnerSpkiRow) =>
        (r.emudhra_weak ? 4 : 0) + (r.p256_chain_impacted ? 2 : 0) + (r.in_onecrl ? 1 : 0);
      return score(b) - score(a) || a.subject_cn.localeCompare(b.subject_cn);
    });

  return {
    top_p256_owners,
    multi_owner_spkis,
    elapsed_ms: Number((performance.now() - t0).toFixed(2)),
  };
}

function getSpkiDiamond(spkiSha256: string): SpkiDiamondGraph {
  const t0 = performance.now();
  const norm = spkiSha256.toLowerCase();

  const certRes = execCypher(
    `MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI {spki_sha256: $spki})
     RETURN c, s.subject_cn AS subject_cn`,
    { spki: norm }
  );

  const nodesMap = new Map<string, CertMetadata>();
  const edgesMap = new Map<string, GraphEdge>();
  let subjectCn = '';
  const owners = new Set<string>();

  for (const row of certRes.rows) {
    const c = unwrapNode(row.c);
    if (!subjectCn) subjectCn = String(row.subject_cn || c.subject_cn);
    owners.add(c.ca_owner);
    nodesMap.set(c.sha256, c);

    const pRes = execCypher(
      `MATCH p = (c:CACert {sha256: $sha})-[:VERIFIED_SIGNED_BY*1..5]->(r:CACert)
       WHERE r.record_type = 'Root'
       WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
       WHERE ALL(i IN range(0, size(spkis) - 1)
             WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
       RETURN ns`,
      { sha: c.sha256 }
    );
    for (const pr of pRes.rows) {
      const ns = (pr.ns as unknown[]).map(unwrapNode);
      for (const n of ns) {
        if (!nodesMap.has(n.sha256)) nodesMap.set(n.sha256, n);
      }
      for (let i = 0; i < ns.length - 1; i++) {
        const key = `${ns[i].sha256}->${ns[i + 1].sha256}:VERIFIED_SIGNED_BY`;
        if (!edgesMap.has(key)) {
          edgesMap.set(key, {
            source: ns[i].sha256,
            target: ns[i + 1].sha256,
            type: 'VERIFIED_SIGNED_BY',
          });
        }
      }
    }
  }

  return {
    spki_sha256: norm,
    subject_cn: subjectCn,
    owners: Array.from(owners).sort(),
    nodes: Array.from(nodesMap.values()),
    edges: Array.from(edgesMap.values()),
    elapsed_ms: Number((performance.now() - t0).toFixed(2)),
  };
}

function simulateCaKillSwitch(caOwner: string): CaKillSwitchResult {
  const t0 = performance.now();

  // 1. Active roots owned by this CA Owner
  const rootsRes = execCypher(
    `MATCH (o:CAOwner {name: $owner})<-[:OWNED_BY]-(r:CACert)
     WHERE r.record_type = 'Root' AND r.revoked = false AND r.not_after >= '2026-12-08T00:00:00Z'
     RETURN r`,
    { owner: caOwner }
  );
  const activeRoots = rootsRes.rows.map((r) => unwrapNode(r.r));

  // 2. Active downstream intermediates chaining to any root of this CA Owner (*1..6, cycle-proof)
  const downRes = execCypher(
    `MATCH (o:CAOwner {name: $owner})<-[:OWNED_BY]-(r:CACert)
     WHERE r.record_type = 'Root'
     MATCH p = (c:CACert)-[:VERIFIED_SIGNED_BY*1..6]->(r)
     WHERE c.record_type = 'Intermediate'
       AND c.revoked = false
       AND c.not_after >= '2026-12-08T00:00:00Z'
     WITH c, [n IN nodes(p) | n.spki_sha256] AS spkis
     WHERE ALL(i IN range(0, size(spkis) - 1)
           WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
     RETURN DISTINCT c.sha256 AS sha`,
    { owner: caOwner }
  );
  const downstreamCount = downRes.rows.length;

  // 3. Cross-signed SPKIs shared with another CA Owner (resilience vs container leakage)
  const crossRes = execCypher(
    `MATCH (o:CAOwner {name: $owner})<-[:OWNED_BY]-(c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(other:CACert)
     WHERE other.ca_owner <> $owner
     RETURN DISTINCT s.spki_sha256 AS spki,
            other.ca_owner AS other_owner,
            other.revoked AS other_revoked,
            other.not_after AS other_not_after,
            other.in_mozilla_onecrl AS other_onecrl`,
    { owner: caOwner }
  );

  const survivingSpkis = new Set<string>();
  const containerExposedSpkis = new Set<string>();
  const survivingOwners = new Set<string>();
  for (const row of crossRes.rows) {
    const spki = String(row.spki);
    const otherNotAfter = String(row.other_not_after || '');
    const otherRevoked = Boolean(row.other_revoked);
    const otherOneCrl = Boolean(row.other_onecrl);
    const otherOwner = String(row.other_owner || '');
    if (otherNotAfter >= '2026-12-08T00:00:00Z') {
      containerExposedSpkis.add(spki);
      if (!otherRevoked && !otherOneCrl) {
        survivingSpkis.add(spki);
        if (otherOwner) survivingOwners.add(otherOwner);
      }
    }
  }

  // 4. Build a clean, readable sample blast-radius subgraph (up to 6-8 nodes)
  const nodesMap = new Map<string, CertMetadata>();
  const edgesMap = new Map<string, GraphEdge>();

  const addNode = (n: CertMetadata) => {
    if (!nodesMap.has(n.sha256)) nodesMap.set(n.sha256, n);
  };
  const addEdge = (source: string, target: string, type: GraphEdge['type']) => {
    const key = `${source}->${target}:${type}`;
    if (!edgesMap.has(key)) edgesMap.set(key, { source, target, type });
  };

  // Prefer showing a cross-signed surviving diamond first if one exists, plus a direct downstream chain
  const firstCrossSpki = Array.from(survivingSpkis)[0] ?? Array.from(containerExposedSpkis)[0];
  if (firstCrossSpki) {
    const diamond = getSpkiDiamond(firstCrossSpki);
    for (const n of diamond.nodes.slice(0, 6)) addNode(n);
    for (const e of diamond.edges) {
      if (nodesMap.has(e.source) && nodesMap.has(e.target)) {
        addEdge(e.source, e.target, e.type);
      }
    }
  }

  // Add up to 3 active direct-child intermediates of this owner's roots if graph is still small
  if (nodesMap.size < 4) {
    const sampleRes = execCypher(
      `MATCH (o:CAOwner {name: $owner})<-[:OWNED_BY]-(r:CACert)
       WHERE r.record_type = 'Root'
       MATCH (c:CACert)-[:VERIFIED_SIGNED_BY]->(r)
       WHERE c.record_type = 'Intermediate' AND c.revoked = false AND c.not_after >= '2026-12-08T00:00:00Z'
       RETURN c, r
       LIMIT 4`,
      { owner: caOwner }
    );
    for (const row of sampleRes.rows) {
      const c = unwrapNode(row.c);
      const r = unwrapNode(row.r);
      addNode(c);
      addNode(r);
      addEdge(c.sha256, r.sha256, 'VERIFIED_SIGNED_BY');
    }
  }

  // Fallback: if owner has only intermediates or roots
  if (nodesMap.size === 0 && activeRoots.length > 0) {
    for (const r of activeRoots.slice(0, 3)) addNode(r);
  }

  return {
    ca_owner: caOwner,
    active_roots_count: activeRoots.length,
    downstream_intermediates_impacted: downstreamCount,
    surviving_cross_signed_spkis: survivingSpkis.size,
    container_exposed_cross_spkis: containerExposedSpkis.size,
    surviving_owners: Array.from(survivingOwners).sort(),
    sample_graph: {
      spki_sha256: firstCrossSpki ?? caOwner,
      subject_cn: `Kill-Switch Blast Radius · ${caOwner}`,
      owners: [caOwner, ...Array.from(survivingOwners).slice(0, 3)],
      nodes: Array.from(nodesMap.values()),
      edges: Array.from(edgesMap.values()),
      elapsed_ms: Number((performance.now() - t0).toFixed(2)),
    },
    elapsed_ms: Number((performance.now() - t0).toFixed(2)),
  };
}

// ---------------------------------------------------------------------------
// Custom Cypher Runner (Live Cypher Explorer)
// ---------------------------------------------------------------------------

const CYPHER_LITERAL_OR_COMMENT_RE =
  /\/\/[^\n]*|\/\*[\s\S]*?\*\/|'([^'\\]|\\.)*'|"([^"\\]|\\.)*"|`([^`]|``)*`/g;

const WRITE_CYPHER_RE =
  /\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|ALTER|INSERT|FOREACH|LOAD\s+CSV)\b/i;

function runCustomCypher(query: string, paramsJson: string | null): CustomCypherResult {
  if (!db) {
    return { columns: [], rows: [], elapsed_ms: 0, error: 'Relate WASM is not ready yet.' };
  }
  const cleaned = query.trim();
  if (!cleaned) {
    return { columns: [], rows: [], elapsed_ms: 0, error: 'Empty Cypher query.' };
  }
  const stripped = cleaned.replace(CYPHER_LITERAL_OR_COMMENT_RE, ' ');
  if (WRITE_CYPHER_RE.test(stripped)) {
    return {
      columns: [],
      rows: [],
      elapsed_ms: 0,
      error:
        'Read-only Cypher only: mutating clauses (CREATE, MERGE, DELETE, SET, REMOVE, DROP, etc.) are not permitted.',
    };
  }
  try {
    const raw = db.execute(cleaned, paramsJson && paramsJson.trim() ? paramsJson : null);
    const env = JSON.parse(raw) as WireEnvelope;
    return {
      columns: env.columns ?? [],
      rows: env.rows ?? [],
      elapsed_ms: Number((env.elapsed_ms ?? 0).toFixed(2)),
      error: env.error ?? null,
      stats: env.stats,
    };
  } catch (err) {
    return {
      columns: [],
      rows: [],
      elapsed_ms: 0,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

// ---------------------------------------------------------------------------
// Worker Message Handler
// ---------------------------------------------------------------------------

self.onmessage = async (event: MessageEvent) => {
  const { id, type, payload } = event.data as {
    id: number;
    type: string;
    payload: Record<string, unknown>;
  };

  try {
    if (type === 'INIT') {
      const stats = await initEngine(String(payload.baseUrl));
      self.postMessage({ id, ok: true, result: stats });
    } else if (type === 'AUDIT') {
      const result = await runAudit({
        bundle: payload.bundle as ParsedBundlePayload,
        hostname: (payload.hostname as string | null) ?? null,
        simDate: String(payload.simDate ?? '2026-12-08'),
        caaDomains: (payload.caaDomains as string[]) ?? [],
        whatIfRules: (payload.whatIfRules as WhatIfDistrustRule[]) ?? [],
        caaSource:
          (payload.caaSource as 'live_dns' | 'preset_example' | 'user_supplied' | undefined) ??
          'user_supplied',
        strictLeafExpiry:
          typeof payload.strictLeafExpiry === 'boolean' ? payload.strictLeafExpiry : null,
      });
      self.postMessage({ id, ok: true, result });
    } else if (type === 'GET_EXPLORER_DATA') {
      const result = getExplorerData();
      self.postMessage({ id, ok: true, result });
    } else if (type === 'GET_SPKI_DIAMOND') {
      const result = getSpkiDiamond(String(payload.spkiSha256 ?? ''));
      self.postMessage({ id, ok: true, result });
    } else if (type === 'SIMULATE_CA_KILL_SWITCH') {
      const result = simulateCaKillSwitch(String(payload.caOwner ?? ''));
      self.postMessage({ id, ok: true, result });
    } else if (type === 'CYPHER') {
      const result = runCustomCypher(
        String(payload.query ?? ''),
        (payload.paramsJson as string | null) ?? null
      );
      self.postMessage({ id, ok: true, result });
    } else {
      throw new Error(`Unknown worker action: ${type}`);
    }
  } catch (err) {
    self.postMessage({
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    });
  }
};
