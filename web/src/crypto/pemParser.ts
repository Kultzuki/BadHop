import { AsnParser } from '@peculiar/asn1-schema';
import { id_ce_nameConstraints, NameConstraints } from '@peculiar/asn1-x509';
import * as x509 from '@peculiar/x509';
import type { CertMetadata, ParsedBundlePayload, VerifiedLocalEdge } from '../types/pki';

const EKU_NAMES: Record<string, string> = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
  '2.5.29.37.0': 'anyExtendedKeyUsage',
  '1.3.6.1.4.1.311.10.3.3': 'msSGC',
  '2.16.840.1.113730.4.1': 'nsSGC',
  '1.3.6.1.4.1.311.10.3.12': 'documentSigning',
  '1.3.6.1.5.5.7.3.36': 'documentSigning',
};

const CURVE_MAP: Record<string, string> = {
  'P-256': 'P-256',
  'p-256': 'P-256',
  secp256r1: 'P-256',
  prime256v1: 'P-256',
  'P-384': 'P-384',
  'p-384': 'P-384',
  secp384r1: 'P-384',
  'P-521': 'P-521',
  'p-521': 'P-521',
  secp521r1: 'P-521',
};

const PEM_MARKER_RE = /-----(BEGIN|END) (TRUSTED )?CERTIFICATE-----/g;

function stripTrustedCertAuxDer(derBytes: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> {
  if (derBytes.length < 2 || derBytes[0] !== 0x30) return derBytes;
  const lengthByte = derBytes[1];
  let total: number;
  if (lengthByte < 0x80) {
    total = 2 + lengthByte;
  } else {
    const numOctets = lengthByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || 2 + numOctets > derBytes.length) return derBytes;
    let contentLen = 0;
    for (let i = 0; i < numOctets; i++) {
      contentLen = (contentLen << 8) | derBytes[2 + i];
    }
    total = 2 + numOctets + contentLen;
  }
  return total <= derBytes.length ? derBytes.slice(0, total) : derBytes;
}

export function splitPemBlocksStrict(pemText: string): {
  blocks: string[];
  errors: string[];
} {
  if (!pemText) return { blocks: [], errors: [] };
  const normalized = pemText.replace(/\r\n/g, '\n');
  const blocks: string[] = [];
  const errors: string[] = [];
  let openStart: number | null = null;
  let openTrusted = false;
  PEM_MARKER_RE.lastIndex = 0;

  let m: RegExpExecArray | null;
  while ((m = PEM_MARKER_RE.exec(normalized)) !== null) {
    const kind = m[1];
    const isTrusted = Boolean(m[2]);
    if (kind === 'BEGIN') {
      if (openStart !== null) {
        errors.push('Truncated or unclosed PEM certificate block before next BEGIN');
      }
      openStart = m.index;
      openTrusted = isTrusted;
    } else {
      if (openStart === null) {
        errors.push('Unexpected END CERTIFICATE marker without matching BEGIN');
      } else if (isTrusted !== openTrusted) {
        errors.push('Mismatched BEGIN/END PEM certificate markers');
        openStart = null;
      } else {
        blocks.push(normalized.slice(openStart, m.index + m[0].length).trim());
        openStart = null;
      }
    }
  }
  if (openStart !== null) {
    errors.push('Truncated or unclosed PEM certificate block (missing END CERTIFICATE)');
  }
  return { blocks, errors };
}

export function splitPemBlocks(pemText: string): string[] {
  return splitPemBlocksStrict(pemText).blocks;
}

function requirePemBlocks(pemText: string, label: string): string[] {
  const { blocks, errors } = splitPemBlocksStrict(pemText);
  if (errors.length > 0) throw new Error(`${label}: ${errors[0]}`);
  if (blocks.length === 0) throw new Error(`${label}: no PEM certificates found.`);
  return blocks;
}

async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function normalizeHex(hex: string | undefined | null): string | null {
  if (!hex) return null;
  const cleaned = hex.replace(/[^0-9a-fA-F]/g, '').toLowerCase();
  return cleaned.length ? cleaned : null;
}

function normalizeSerialHex(serial: string): string {
  const cleaned = serial.replace(/[^0-9a-fA-F]/g, '').toLowerCase().replace(/^0+/, '');
  return cleaned || '0';
}

function extractNameCn(name: x509.Name, fallback: string): string {
  for (const field of ['CN', 'OU', 'O']) {
    const vals = name.getField(field);
    if (vals && vals.length > 0 && vals[0].trim()) {
      return vals[0].trim();
    }
  }
  return fallback;
}

function formatSigAlg(alg: Algorithm): string {
  const a = alg as { name?: string; hash?: { name?: string } };
  if (a.name && a.hash?.name) {
    return `${a.name}-${a.hash.name}`;
  }
  return a.name || 'Unknown';
}

function extractKeyInfo(pubKey: x509.PublicKey): {
  key_alg: string;
  key_curve: string | null;
  key_bits: number | null;
} {
  const alg = pubKey.algorithm as {
    name?: string;
    namedCurve?: string;
    modulusLength?: number;
  };
  const name = (alg.name || '').toUpperCase();
  if (name.includes('RSA')) {
    return {
      key_alg: 'RSA',
      key_curve: null,
      key_bits: alg.modulusLength ?? null,
    };
  }
  if (name.includes('ECDSA') || name.includes('EC')) {
    const curve = alg.namedCurve ? (CURVE_MAP[alg.namedCurve] ?? alg.namedCurve) : null;
    const bits =
      curve === 'P-256' ? 256 : curve === 'P-384' ? 384 : curve === 'P-521' ? 521 : null;
    return {
      key_alg: 'ECDSA',
      key_curve: curve,
      key_bits: bits,
    };
  }
  if (name.includes('ED25519')) {
    return { key_alg: 'Ed25519', key_curve: null, key_bits: 256 };
  }
  if (name.includes('ED448')) {
    return { key_alg: 'Ed448', key_curve: null, key_bits: 448 };
  }
  return { key_alg: alg.name || 'Other', key_curve: null, key_bits: null };
}

function parseNameConstraints(cert: x509.X509Certificate): {
  permitted_dns: string[];
  excluded_dns: string[];
  permitted_ip: string[];
  excluded_ip: string[];
} {
  try {
    const extension = cert.getExtension(id_ce_nameConstraints);
    const constraints = extension ? AsnParser.parse(extension.value, NameConstraints) : null;
    const permitted = Array.from(constraints?.permittedSubtrees ?? []);
    const excluded = Array.from(constraints?.excludedSubtrees ?? []);
    return {
      permitted_dns: permitted.flatMap(({ base }) => base.dNSName === undefined ? [] : [base.dNSName]),
      excluded_dns: excluded.flatMap(({ base }) => base.dNSName === undefined ? [] : [base.dNSName]),
      permitted_ip: permitted.flatMap(({ base }) => base.iPAddress === undefined ? [] : [base.iPAddress]),
      excluded_ip: excluded.flatMap(({ base }) => base.iPAddress === undefined ? [] : [base.iPAddress]),
    };
  } catch {
    return {
      permitted_dns: [],
      excluded_dns: [],
      permitted_ip: [],
      excluded_ip: [],
    };
  }
}

export interface ParsedClientCert {
  cert: x509.X509Certificate;
  meta: CertMetadata;
}

export async function parsePemCertClient(
  pemStr: string,
  role: 'Leaf' | 'Intermediate' | 'Root' = 'Intermediate'
): Promise<ParsedClientCert> {
  let cert: x509.X509Certificate;
  if (pemStr.includes('BEGIN TRUSTED CERTIFICATE')) {
    const b64 = pemStr
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('-----'))
      .join('');
    cert = new x509.X509Certificate(stripTrustedCertAuxDer(base64ToUint8Array(b64)));
  } else {
    cert = new x509.X509Certificate(pemStr);
  }
  const [sha256, spki_sha256, subject_dn_hash, issuer_dn_hash] = await Promise.all([
    sha256Hex(cert.rawData),
    sha256Hex(cert.publicKey.rawData),
    sha256Hex(cert.subjectName.toArrayBuffer()),
    sha256Hex(cert.issuerName.toArrayBuffer()),
  ]);

  const { key_alg, key_curve, key_bits } = extractKeyInfo(cert.publicKey);

  let is_ca = false;
  let has_key_usage = false;
  let key_cert_sign = false;
  let path_len_constraint: number | null = null;
  let ekus: string[] = [];
  let san_dns: string[] = [];
  let san_ips: string[] = [];
  let ski_hex: string | null = null;
  let aki_hex: string | null = null;
  let aki_serial_pinned = false;
  let aki_serial_hex: string | null = null;

  try {
    const bc = cert.getExtension(x509.BasicConstraintsExtension);
    if (bc) {
      is_ca = Boolean(bc.ca);
      path_len_constraint = typeof bc.pathLength === 'number' ? bc.pathLength : null;
    }
  } catch {
    // ignore
  }

  try {
    const ku = cert.getExtension(x509.KeyUsagesExtension);
    if (ku) {
      has_key_usage = true;
      key_cert_sign = Boolean(ku.usages & x509.KeyUsageFlags.keyCertSign);
    }
  } catch {
    // ignore
  }

  try {
    const ekuExt = cert.getExtension(x509.ExtendedKeyUsageExtension);
    if (ekuExt && Array.isArray(ekuExt.usages)) {
      ekus = ekuExt.usages.map((oid) => EKU_NAMES[String(oid)] ?? String(oid));
    }
  } catch {
    // ignore
  }

  try {
    const sanExt = cert.getExtension(x509.SubjectAlternativeNameExtension);
    if (sanExt?.names?.items) {
      san_dns = sanExt.names.items
        .filter((n) => n.type === 'dns' && n.value)
        .map((n) => n.value);
      san_ips = sanExt.names.items
        .filter((n) => n.type === 'ip' && n.value)
        .map((n) => n.value);
    }
  } catch {
    // ignore
  }

  try {
    const skiExt = cert.getExtension(x509.SubjectKeyIdentifierExtension);
    if (skiExt?.keyId) {
      ski_hex = normalizeHex(skiExt.keyId);
    }
  } catch {
    // ignore
  }

  try {
    const akiExt = cert.getExtension(x509.AuthorityKeyIdentifierExtension);
    if (akiExt) {
      if (akiExt.keyId) {
        aki_hex = normalizeHex(akiExt.keyId);
      }
      if (akiExt.certId?.serialNumber) {
        aki_serial_pinned = true;
        aki_serial_hex = normalizeSerialHex(akiExt.certId.serialNumber);
      }
    }
  } catch {
    // ignore
  }

  const { permitted_dns, excluded_dns, permitted_ip, excluded_ip } = parseNameConstraints(cert);

  const subject_cn = extractNameCn(cert.subjectName, sha256.slice(0, 12));
  const issuer_cn = extractNameCn(cert.issuerName, '');
  const isSelfIssued = subject_dn_hash === issuer_dn_hash;

  let record_type: 'Leaf' | 'Intermediate' | 'Root' = role;
  if (is_ca) {
    record_type = isSelfIssued ? 'Root' : 'Intermediate';
  }

  const is_p256_key = key_alg === 'ECDSA' && key_curve === 'P-256';
  // CRITICAL (AGENTS.md §3): NEVER flag a non-CA leaf key as is_p256_ca!
  const is_p256_ca = is_ca && is_p256_key;

  const meta: CertMetadata = {
    sha256,
    spki_sha256,
    subject_dn_hash,
    issuer_dn_hash,
    display_name: subject_cn,
    subject_cn,
    issuer_cn,
    serial_hex: normalizeSerialHex(cert.serialNumber),
    ca_owner: 'Unknown',
    record_type,
    key_alg,
    key_curve,
    key_bits,
    is_p256_key,
    is_p256_ca,
    not_before: cert.notBefore.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    not_after: cert.notAfter.toISOString().replace(/\.\d{3}Z$/, 'Z'),
    is_ca,
    has_key_usage,
    key_cert_sign,
    path_len_constraint,
    ekus,
    permitted_dns,
    excluded_dns,
    permitted_ip,
    excluded_ip,
    san_dns,
    san_ips,
    ski_hex,
    aki_hex,
    aki_serial_pinned,
    aki_serial_hex,
    sig_alg: formatSigAlg(cert.signatureAlgorithm),
    trust_chrome: false,
    trust_mozilla: false,
    trust_apple: false,
    trust_microsoft: false,
    chrome_distrust_after: null,
    mozilla_distrust_after: null,
    apple_distrust_after: null,
    ms_distrust_after: null,
    revoked: false,
    revocation_reason: null,
    in_mozilla_onecrl: false,
    in_firefox_preload: false,
    is_emudhra_oct2026: false,
    emudhra_weak_key_compromised: false,
    in_ccadb: false,
  };

  return { cert, meta };
}

export async function verifyCertSignatureClient(
  child: ParsedClientCert,
  parent: ParsedClientCert
): Promise<'VALID' | 'DN_MISMATCH' | 'INVALID_SIGNATURE' | 'UNSUPPORTED_SIG_ALG'> {
  // Strict byte-for-byte DER IssuerDN == SubjectDN check (AGENTS.md §3)
  if (child.meta.issuer_dn_hash !== parent.meta.subject_dn_hash) {
    return 'DN_MISMATCH';
  }

  try {
    const ok = await child.cert.verify({
      publicKey: parent.cert.publicKey,
      signatureOnly: true,
    });
    return ok ? 'VALID' : 'INVALID_SIGNATURE';
  } catch (err) {
    const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
    if (
      msg.includes('not supported') ||
      msg.includes('unsupported') ||
      msg.includes('unrecognized') ||
      msg.includes('algorithm') ||
      msg.includes('sha-1') ||
      msg.includes('md5')
    ) {
      return 'UNSUPPORTED_SIG_ALG';
    }
    return 'INVALID_SIGNATURE';
  }
}

export async function parseAndVerifyPemBundle(
  chainPem: string,
  customRootsPem?: string | null
): Promise<ParsedBundlePayload> {
  const chainBlocks = requirePemBlocks(chainPem, 'Certificate chain');
  const rootBlocks = customRootsPem?.trim()
    ? requirePemBlocks(customRootsPem, 'Custom root bundle')
    : [];
  const leafParsed = await parsePemCertClient(chainBlocks[0], 'Leaf');

  const sentMap = new Map<string, ParsedClientCert>();
  for (const blk of chainBlocks.slice(1)) {
    const pc = await parsePemCertClient(blk, 'Intermediate');
    if (pc.meta.sha256 === leafParsed.meta.sha256) continue;
    sentMap.set(pc.meta.sha256, pc);
  }

  const customRootMap = new Map<string, ParsedClientCert>();
  for (const [index, blk] of rootBlocks.entries()) {
    const rc = await parsePemCertClient(blk, 'Root').catch((cause: unknown) => {
      throw new Error(`Custom root bundle: could not parse certificate ${index + 1}.`, { cause });
    });
    rc.meta.record_type = 'Root';
    customRootMap.set(rc.meta.sha256, rc);
  }

  const verified_edges: VerifiedLocalEdge[] = [];
  const sig_errors: string[] = [];
  let unsupported_sig_alg = false;

  const sentList = Array.from(sentMap.values());
  const customRootList = Array.from(customRootMap.values());
  const allParents: ParsedClientCert[] = [...sentList, ...customRootList];

  // 1. Verify Leaf -> sent intermediates & custom roots
  for (const parent of allParents) {
    // Respect leaf AKI serial pinning
    if (
      leafParsed.meta.aki_serial_pinned &&
      leafParsed.meta.aki_serial_hex &&
      parent.meta.serial_hex !== leafParsed.meta.aki_serial_hex
    ) {
      continue;
    }
    const status = await verifyCertSignatureClient(leafParsed, parent);
    if (status === 'VALID') {
      verified_edges.push({
        child_sha256: leafParsed.meta.sha256,
        parent_sha256: parent.meta.sha256,
        status: 'VALID',
      });
    } else if (status === 'UNSUPPORTED_SIG_ALG') {
      unsupported_sig_alg = true;
      sig_errors.push(
        `Leaf '${leafParsed.meta.display_name}' uses unsupported signature algorithm '${leafParsed.meta.sig_alg}'.`
      );
      verified_edges.push({
        child_sha256: leafParsed.meta.sha256,
        parent_sha256: parent.meta.sha256,
        status: 'UNSUPPORTED_SIG_ALG',
      });
    }
  }

  // 2. Verify sent intermediate -> other sent intermediates & custom roots
  for (const child of sentList) {
    for (const parent of allParents) {
      if (child.meta.sha256 === parent.meta.sha256) continue;
      const status = await verifyCertSignatureClient(child, parent);
      if (status === 'VALID') {
        verified_edges.push({
          child_sha256: child.meta.sha256,
          parent_sha256: parent.meta.sha256,
          status: 'VALID',
        });
      } else if (status === 'UNSUPPORTED_SIG_ALG') {
        unsupported_sig_alg = true;
        sig_errors.push(
          `UNSUPPORTED_SIG_ALG verifying '${child.meta.display_name}' by '${parent.meta.display_name}'.`
        );
      }
    }
  }

  return {
    leaf: leafParsed.meta,
    leaf_raw_b64: arrayBufferToBase64(leafParsed.cert.rawData),
    sent_intermediates: sentList.map((p) => p.meta),
    custom_roots: customRootList.map((p) => p.meta),
    verified_edges,
    sig_errors,
    unsupported_sig_alg,
  };
}

function arrayBufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToUint8Array(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function verifyLeafDerWithSpkiB64(
  leafRawB64: string,
  spkiDerB64: string
): Promise<'VALID' | 'INVALID_SIGNATURE' | 'UNSUPPORTED_SIG_ALG'> {
  try {
    const leafBytes = base64ToUint8Array(leafRawB64);
    const spkiBytes = base64ToUint8Array(spkiDerB64);
    const leafCert = new x509.X509Certificate(leafBytes);
    const pubKey = new x509.PublicKey(spkiBytes);
    const ok = await leafCert.verify({ publicKey: pubKey, signatureOnly: true });
    return ok ? 'VALID' : 'INVALID_SIGNATURE';
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/not supported|unrecognized|algorithm/i.test(msg)) {
      return 'UNSUPPORTED_SIG_ALG';
    }
    return 'INVALID_SIGNATURE';
  }
}
