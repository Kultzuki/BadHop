import * as dns from 'node:dns';
import * as net from 'node:net';
import * as tls from 'node:tls';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { SubjectAlternativeNameExtension, X509Certificate } from '@peculiar/x509';
import type { CaaRecord, LiveCaaLookup } from '../src/types/pki';

export interface FetchCertResponse extends LiveCaaLookup {
  host: string;
  pem_chain: string;
  cert_count: number;
  fetched_at: string;
}

class HttpError extends Error {
  statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.home.arpa', '.localdomain'];

export function sanitizeHostname(raw: string): string {
  let s = (raw || '').trim();
  if (!s) throw new HttpError(400, 'Please enter a website domain (for example, github.com).');

  // Strip protocol if pasted as URL
  s = s.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//, '');
  // Strip path, query, hash BEFORE userinfo so '@' in paths or query params is not misparsed
  s = s.split(/[/?#]/)[0] || '';
  // Strip optional userinfo if any
  const atIdx = s.lastIndexOf('@');
  if (atIdx !== -1) s = s.slice(atIdx + 1);
  // Strip port (ignore bracketed IPv6 which we reject anyway)
  if (!s.startsWith('[')) {
    s = s.split(':')[0] || '';
  }
  // Strip trailing dots and lowercase
  s = s.replace(/\.+$/, '').toLowerCase();

  if (!s || s.length > 253) {
    throw new HttpError(400, 'That does not look like a valid website domain.');
  }

  // Reject raw IP literals (v4 or v6)
  const unbracketed = s.replace(/^\[|\]$/g, '');
  if (net.isIP(unbracketed) !== 0) {
    throw new HttpError(403, 'Direct IP addresses are blocked for security. Enter a public domain name instead.');
  }

  if (s === 'localhost' || BLOCKED_SUFFIXES.some((suffix) => s.endsWith(suffix))) {
    throw new HttpError(403, 'Local and internal hostnames cannot be scanned from the public web.');
  }

  if (!HOSTNAME_RE.test(s)) {
    throw new HttpError(400, `Invalid website domain "${s}". Try a public domain like github.com.`);
  }

  return s;
}

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let val = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val;
}

function isPrivateIpv4Uint32(val: number): boolean {
  const a = (val >>> 24) & 0xff;
  const b = (val >>> 16) & 0xff;
  const c = (val >>> 8) & 0xff;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // 192.0.0.0/24, 192.0.2.0/24
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function isPrivateIpv4(ip: string): boolean {
  const val = parseIpv4ToUint32(ip);
  return val === null ? true : isPrivateIpv4Uint32(val);
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  let raw = ip.trim().toLowerCase();
  const zoneIdx = raw.indexOf('%');
  if (zoneIdx !== -1) raw = raw.slice(0, zoneIdx);
  if (!raw.includes(':')) return null;
  if (raw.includes('.')) {
    const lastColon = raw.lastIndexOf(':');
    const ipv4 = parseIpv4ToUint32(raw.slice(lastColon + 1));
    if (ipv4 === null) return null;
    raw = `${raw.slice(0, lastColon + 1)}${((ipv4 >>> 16) & 0xffff).toString(16)}:${(ipv4 & 0xffff).toString(16)}`;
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

export function isPrivateIp(ip: string): boolean {
  const v = net.isIP(ip);
  if (v === 4) return isPrivateIpv4(ip);
  if (v === 6) {
    const val = parseIpv6ToBigInt(ip);
    if (val === null) return true;
    const h0 = Number((val >> 112n) & 0xffffn);
    const p32 = val >> 96n;
    const p48 = val >> 80n;
    const p96 = val >> 32n;

    if (p96 === 0n) return true; // ::/96 (includes ::, ::1, and IPv4-compatible)
    if (p96 === 0xffffn) return isPrivateIpv4Uint32(Number(val & 0xffffffffn)); // ::ffff:0:0/96 (IPv4-mapped, dotted or hex)
    if (p96 === 0xffff00000000n) return true; // ::ffff:0:0:0/96 (IPv4-translated)
    if (p96 === 0x0064ff9b0000000000000000n) return true; // 64:ff9b::/96 (NAT64)
    if (p48 === 0x0064ff9b0001n) return true; // 64:ff9b:1::/48 (NAT64 local-use)
    if ((val >> 64n) === 0x0100000000000000n) return true; // 100::/64 (Discard-Only)
    if (p32 === 0x20010000n) return true; // 2001::/32 (Teredo)
    if (p32 === 0x20010db8n) return true; // 2001:db8::/32 (Documentation)
    if (h0 === 0x2002) return true; // 2002::/16 (6to4)
    if ((h0 & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA)
    if ((h0 & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
    if ((h0 & 0xffc0) === 0xfec0) return true; // fec0::/10 (site-local)
    if ((h0 & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)
    return false;
  }
  return true;
}

function derToPem(raw: Buffer): string {
  const b64 = raw.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----`;
}

const UNAVAILABLE_CAA: LiveCaaLookup = {
  caa_status: 'unavailable',
  caa_policy: 'unknown',
  caa_records: [],
  caa_domains: [],
};

function parseCaaRecord(record: dns.CaaRecord): CaaRecord {
  const property = Object.entries(record).find(([key, value]) =>
    key !== 'critical' && typeof value === 'string'
  );
  if (!property) throw new Error('Could not read a DNS CAA property.');
  const tag = property[0].toLowerCase();
  const raw = String(property[1]).trim();
  const separator = raw.indexOf(';');
  const domain = (separator === -1 ? raw : raw.slice(0, separator)).trim().toLowerCase();
  return {
    tag,
    domain,
    parameters: separator === -1 ? '' : raw.slice(separator + 1).trim(),
    critical: Boolean(record.critical & 0x80),
    raw,
  };
}

async function findCaaRecordSet(
  host: string,
  query: typeof dns.promises.resolveCaa
): Promise<CaaRecord[]> {
  const labels = host.split('.');
  // RFC 8659 stops at the first RRset, which can be at a top-level domain.
  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join('.');
    try {
      const records = await query(candidate);
      if (records.length > 0) return records.map(parseCaaRecord);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code || '';
      if (code !== 'ENODATA' && code !== 'ENOTFOUND' && code !== 'NODATA') throw err;
    }
  }
  return [];
}

const MAX_CAA_SANS = 10;
const CAA_LOOKUP_TIMEOUT_MS = 3000;

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timed out after ${ms}ms (${label}).`)), ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

export async function resolveCertificateCaa(
  dnsNames: string[],
  resolveCaa: typeof dns.promises.resolveCaa = dns.promises.resolveCaa
): Promise<LiveCaaLookup> {
  const normalizedAll = Array.from(
    new Set(dnsNames.map((name) => name.trim().toLowerCase().replace(/\.$/, '')).filter(Boolean))
  );
  // Filter out malformed/internal SANs (e.g. underscore or .local) so one unsupported SAN never
  // breaks CAA resolution for a valid host, and cap total SANs to prevent DNS amplification.
  const validTargets: Array<{ name: string; base: string; wildcard: boolean }> = [];
  for (const name of normalizedAll) {
    const wildcard = name.startsWith('*.');
    const base = wildcard ? name.slice(2) : name;
    try {
      if (sanitizeHostname(base) === base) {
        validTargets.push({ name, base, wildcard });
        if (validTargets.length >= MAX_CAA_SANS) break;
      }
    } catch {
      // Skip unsupported/internal SAN
    }
  }
  if (validTargets.length === 0) return UNAVAILABLE_CAA;

  const queries = new Map<string, Promise<dns.CaaRecord[]>>();
  const query = (host: string) => {
    const existing = queries.get(host);
    if (existing) return existing;
    const pending = withTimeout(resolveCaa(host), CAA_LOOKUP_TIMEOUT_MS, `CAA ${host}`);
    queries.set(host, pending);
    return pending;
  };

  const settled = await Promise.allSettled(
    validTargets.map(async ({ base, wildcard }) => {
      const records = await findCaaRecordSet(base, query);
      if (records.some((record) => record.critical && !['issue', 'issuewild', 'iodef'].includes(record.tag))) {
        throw new Error('Unrecognized critical DNS CAA property.');
      }
      const tag = wildcard && records.some((record) => record.tag === 'issuewild') ? 'issuewild' : 'issue';
      return { records, applicable: records.filter((record) => record.tag === tag) };
    })
  );

  // Fail closed on DNS lookup failures, timeouts, or unrecognized critical CAA properties
  if (settled.some((r) => r.status === 'rejected')) {
    return UNAVAILABLE_CAA;
  }

  const policies = settled.map(
    (r) => (r as PromiseFulfilledResult<{ records: CaaRecord[]; applicable: CaaRecord[] }>).value
  );
  const records = policies.flatMap((policy) => policy.records);
  const issuerSets = policies
    .filter((policy) => policy.applicable.length > 0)
    .map((policy) => new Set(policy.applicable.map((record) => record.domain).filter(Boolean)));
  const blocked = issuerSets.some((issuers) => issuers.size === 0);
  return {
    caa_status: records.length > 0 ? 'found' : 'none',
    caa_policy: blocked ? 'blocked' : issuerSets.length > 0 ? 'restricted' : 'unrestricted',
    caa_records: records,
    caa_domains: Array.from(issuerSets[0] ?? []).filter((domain) =>
      issuerSets.every((issuers) => issuers.has(domain))
    ),
  };
}

function fetchTlsChainFromIp(publicIp: string, servername: string): Promise<string[]> {
  return new Promise((resolve, reject) => {
    let settled = false;
    let wallTimer: ReturnType<typeof setTimeout> | null = null;
    const finish = (err: Error | null, pems?: string[]) => {
      if (settled) return;
      settled = true;
      if (wallTimer !== null) {
        clearTimeout(wallTimer);
        wallTimer = null;
      }
      try {
        socket.destroy();
      } catch {
        // ignore
      }
      if (err) reject(err);
      else resolve(pems || []);
    };

    wallTimer = setTimeout(() => {
      finish(new HttpError(504, `Timed out connecting to ${servername}:443 after 5 seconds.`));
    }, 5000);

    const socket = tls.connect(
      {
        host: publicIp,
        port: 443,
        servername,
        ca: [],
        rejectUnauthorized: false,
        timeout: 5000,
      },
      () => {
        try {
          const peer = socket.getPeerCertificate(true);
          if (!peer || !peer.raw || peer.raw.length === 0) {
            finish(new HttpError(502, `No TLS certificate was returned by ${servername}.`));
            return;
          }

          const pems: string[] = [];
          const seen = new Set<string>();
          let current: tls.DetailedPeerCertificate | undefined = peer;

          while (current && current.raw && current.raw.length > 0 && pems.length < 12) {
            const fp = current.fingerprint256 || current.raw.toString('hex');
            if (seen.has(fp)) break;
            seen.add(fp);
            pems.push(derToPem(current.raw));
            const next = current.issuerCertificate;
            if (!next || next === current) break;
            current = next;
          }

          finish(null, pems);
        } catch (err) {
          finish(
            new HttpError(
              502,
              `Could not read certificate chain from ${servername}: ${
                err instanceof Error ? err.message : String(err)
              }`
            )
          );
        }
      }
    );

    socket.setTimeout(5000, () => {
      finish(new HttpError(504, `Timed out connecting to ${servername}:443 after 5 seconds.`));
    });

    socket.on('error', (err) => {
      finish(
        new HttpError(
          502,
          `Could not connect to ${servername}:443 (${err.message || 'TLS handshake failed'}).`
        )
      );
    });
  });
}

export async function fetchLiveCertChain(rawHost: string): Promise<FetchCertResponse> {
  const host = sanitizeHostname(rawHost);

  let addresses: dns.LookupAddress[];
  try {
    addresses = await dns.promises.lookup(host, { all: true });
  } catch {
    throw new HttpError(400, `Could not find "${host}" in DNS. Double-check the website spelling.`);
  }

  if (!addresses || addresses.length === 0) {
    throw new HttpError(400, `No public IP addresses found for "${host}".`);
  }

  // Strict SSRF check: reject if ANY resolved address is private/internal
  for (const addr of addresses) {
    if (isPrivateIp(addr.address)) {
      throw new HttpError(
        403,
        `Blocked: "${host}" resolves to a private or reserved network address.`
      );
    }
  }

  // Prefer IPv4 first for maximum compatibility, fall back to first validated address
  const preferred = addresses.find((a) => a.family === 4) ?? addresses[0];

  const pems = await fetchTlsChainFromIp(preferred.address, host);
  if (pems.length === 0) {
    throw new HttpError(502, `No certificates received from ${host}:443.`);
  }

  let caaInfo = UNAVAILABLE_CAA;
  try {
    const leaf = new X509Certificate(pems[0]);
    const names = leaf.getExtension(SubjectAlternativeNameExtension)?.names.items ?? [];
    const dnsSans = names.filter((name) => name.type === 'dns').map((name) => name.value);
    caaInfo = await resolveCertificateCaa([host, ...dnsSans]);
  } catch {
    // Keep the captured chain available even when CAA could not be evaluated.
  }

  return {
    host,
    pem_chain: pems.join('\n'),
    ...caaInfo,
    cert_count: pems.length,
    fetched_at: new Date().toISOString(),
  };
}

export async function handleFetchCertHttp(req: IncomingMessage, res: ServerResponse): Promise<void> {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');

  if (req.method && req.method !== 'GET') {
    res.statusCode = 405;
    res.end(JSON.stringify({ error: 'Method not allowed. Use GET.' }));
    return;
  }

  try {
    const parsedUrl = new URL(req.url || '/', 'http://localhost');
    const rawHost = parsedUrl.searchParams.get('host') || '';
    const data = await fetchLiveCertChain(rawHost);
    res.statusCode = 200;
    res.end(JSON.stringify(data));
  } catch (err) {
    if (err instanceof HttpError) {
      res.statusCode = err.statusCode;
      res.end(JSON.stringify({ error: err.message }));
    } else {
      res.statusCode = 500;
      res.end(
        JSON.stringify({
          error: err instanceof Error ? err.message : 'Unexpected error fetching website certificate.',
        })
      );
    }
  }
}

// Vercel Node Serverless Function default export
export default async function handler(req: IncomingMessage, res: ServerResponse): Promise<void> {
  await handleFetchCertHttp(req, res);
}
