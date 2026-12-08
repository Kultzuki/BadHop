#!/usr/bin/env python3
"""
BadHop Deterministic Core Analysis Engine.

Uses relate-db + cycle-proof Cypher traversals against data/badhop.rl (real CCADB,
Mozilla Remote Settings Preloaded Intermediates, and Mozilla OneCRL data) to run:
  - Mode A: Strict Client-View Simulation across 5 selectable policy profiles
            (chrome_edge, windows_schannel, firefox, apple, custom_bundle)
            plus What-If Custom Distrust simulation.
  - Mode B: Remediation Discovery (LEAF_REISSUANCE_MANDATORY vs CHAIN_SWAP_POSSIBLE)
            and CAA Migration Readiness (ZERO_DNS_CHANGE_MIGRATION vs CAA_LOCK_IN_WARNING).
  - Cross-Owner Compromised-SPKI Leakage Audit (e.g. Oct 2026 eMudhra / Sectigo).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import re
import warnings
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import relate
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

ROOT_DIR = Path(__file__).resolve().parent.parent


def _resolve_default_db_path() -> Path:
    local = ROOT_DIR / "data" / "badhop.rl"
    if local.is_file():
        return local
    import sys

    shared = Path(sys.prefix) / "share" / "badhop" / "badhop.rl"
    if shared.is_file():
        return shared
    return local


DEFAULT_DB_PATH = _resolve_default_db_path()

# Policy cutoff dates (ISO YYYY-MM-DD)
WINDOWS_P256_ROOT_REMOVAL_DATE = "2027-02-23"
CHROME_P256_CA_DISTRUST_DATE = "2027-03-15"
POLICY_PROJECTION_BASELINE = datetime(2026, 12, 8, tzinfo=timezone.utc)

ALL_PROFILES: tuple[str, ...] = (
    "chrome_edge",
    "windows_schannel",
    "firefox",
    "apple",
    "custom_bundle",
)

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)

EKU_NAMES: dict[str, str] = {
    ExtendedKeyUsageOID.SERVER_AUTH.dotted_string: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING.dotted_string: "timeStamping",
    ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string: "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
    "1.3.6.1.4.1.311.10.3.3": "msSGC",
    "2.16.840.1.113730.4.1": "nsSGC",
    "1.3.6.1.4.1.311.10.3.12": "documentSigning",
    "1.3.6.1.5.5.7.3.36": "documentSigning",
}

CURVE_NAMES: dict[str, str] = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}


# ---------------------------------------------------------------------------
# Date & DNS helpers
# ---------------------------------------------------------------------------


def parse_iso_utc(date_str: str) -> datetime:
    """Parse YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ into a timezone-aware UTC datetime."""
    s = date_str.strip()
    if len(s) == 10 and s[4] == "-" and s[7] == "-":
        return datetime.strptime(s, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sim_date_ymd(sim_date: str) -> str:
    """Return YYYY-MM-DD string for date-only policy comparisons."""
    return parse_iso_utc(sim_date).strftime("%Y-%m-%d")


def sim_date_iso(sim_date: str) -> str:
    """Return YYYY-MM-DDTHH:MM:SSZ string for ISO timestamp comparisons."""
    return parse_iso_utc(sim_date).strftime("%Y-%m-%dT%H:%M:%SZ")


def _projects_leaf_renewal(
    not_before: datetime,
    not_after: datetime,
    sim_dt: datetime,
    check_leaf_expiry: bool | None,
) -> bool:
    if sim_dt <= not_after:
        return False
    if check_leaf_expiry is not None:
        return not check_leaf_expiry
    return not_before <= POLICY_PROJECTION_BASELINE <= not_after


def _normalize_dns_name(name: str) -> str:
    """Normalize a DNS hostname, SAN pattern, or Name Constraint with IDNA/punycode."""
    s = name.strip().rstrip(".").lower()
    if not s:
        return ""
    prefix = ""
    rest = s
    if rest.startswith("*."):
        prefix = "*."
        rest = rest[2:]
    elif rest.startswith("."):
        prefix = "."
        rest = rest[1:]
    if rest and not rest.isascii():
        try:
            rest = rest.encode("idna").decode("ascii").lower()
        except UnicodeError:
            pass
    return prefix + rest


def dns_matches_constraint(hostname: str, constraint: str) -> bool:
    """
    RFC 5280 §4.2.1.10 DNS Name Constraint matching.
    - Leading dot ('.example.com'): matches strict subdomains ('a.example.com') only.
    - No leading dot ('example.com'): matches exact ('example.com') or any subdomain
      ('a.example.com'), but NOT 'notexample.com'.
    """
    host = _normalize_dns_name(hostname)
    cons = _normalize_dns_name(constraint)
    if not host or not cons:
        return False
    if cons.startswith("."):
        return host.endswith(cons) and len(host) > len(cons)
    return host == cons or host.endswith("." + cons)


def dns_san_permitted_by_constraint(san_dns: str, constraint: str) -> bool:
    """
    RFC 5280 §4.2.1.10 permitted DNS subtree check for a SAN entry (including wildcards).
    A wildcard '*.example.com' is permitted by `constraint` ONLY if every single-label
    expansion '<label>.example.com' falls within `constraint`.
    """
    san = _normalize_dns_name(san_dns)
    cons = _normalize_dns_name(constraint)
    if not san or not cons:
        return False
    if not san.startswith("*."):
        return dns_matches_constraint(san, cons)
    base = san[2:]
    if not base:
        return False
    if cons.startswith("."):
        return base == cons[1:] or base.endswith(cons)
    return base == cons or base.endswith("." + cons)


def dns_san_excluded_by_constraint(san_dns: str, constraint: str) -> bool:
    """
    RFC 5280 §4.2.1.10 excluded DNS subtree check for a SAN entry (including wildcards).
    A wildcard '*.example.com' is excluded if ANY single-label expansion '<label>.example.com'
    overlaps `constraint` (e.g., '.example.com', 'example.com', or 'sub.example.com').
    """
    san = _normalize_dns_name(san_dns)
    cons = _normalize_dns_name(constraint)
    if not san or not cons:
        return False
    if not san.startswith("*."):
        return dns_matches_constraint(san, cons)
    base = san[2:]
    if not base:
        return False
    if dns_san_permitted_by_constraint(san, cons):
        return True
    if not cons.startswith(".") and cons.endswith("." + base):
        prefix = cons[: -(len(base) + 1)]
        if prefix and "." not in prefix:
            return True
    return False


def ip_matches_constraint(ip_str: str, cidr_str: str) -> bool:
    """RFC 5280 §4.2.1.10 IP address CIDR containment check (IPv4 & IPv6)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        net = ipaddress.ip_network(cidr_str.strip(), strict=False)
        return addr.version == net.version and addr in net
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# X.509 parsing & cryptographic verification
# ---------------------------------------------------------------------------

PEM_MARKER_RE = re.compile(r"-----(BEGIN|END) (TRUSTED )?CERTIFICATE-----")


def _strip_trusted_cert_aux_der(der_bytes: bytes) -> bytes:
    """Strip OpenSSL TRUSTED CERTIFICATE trailing CertAux TLV after the X.509 SEQUENCE."""
    if len(der_bytes) < 2 or der_bytes[0] != 0x30:
        return der_bytes
    length_byte = der_bytes[1]
    if length_byte < 0x80:
        total = 2 + length_byte
    else:
        num_octets = length_byte & 0x7F
        if num_octets == 0 or 2 + num_octets > len(der_bytes):
            return der_bytes
        content_len = int.from_bytes(der_bytes[2 : 2 + num_octets], "big")
        total = 2 + num_octets + content_len
    return der_bytes[:total] if total <= len(der_bytes) else der_bytes


def split_pem_blocks_strict(pem_text: str) -> tuple[list[str], list[str]]:
    """
    Sequentially scan PEM certificate markers (including RHEL/Fedora TRUSTED CERTIFICATE),
    tolerating surrounding non-PEM stdout (such as openssl s_client logs), while strictly
    detecting truncated/unclosed BEGIN blocks, nested BEGIN markers, or stray END markers.
    Returns (valid_blocks, parse_error_messages).
    """
    if not pem_text:
        return [], []
    blocks: list[str] = []
    errors: list[str] = []
    open_start: int | None = None
    open_trusted: bool = False

    for m in PEM_MARKER_RE.finditer(pem_text):
        kind = m.group(1)
        is_trusted = bool(m.group(2))
        if kind == "BEGIN":
            if open_start is not None:
                errors.append("Truncated or unclosed PEM certificate block before next BEGIN")
            open_start = m.start()
            open_trusted = is_trusted
        else:  # END
            if open_start is None:
                errors.append("Unexpected END CERTIFICATE marker without matching BEGIN")
            elif is_trusted != open_trusted:
                errors.append("Mismatched BEGIN/END PEM certificate markers")
                open_start = None
            else:
                blocks.append(pem_text[open_start : m.end()])
                open_start = None

    if open_start is not None:
        errors.append("Truncated or unclosed PEM certificate block (missing END CERTIFICATE)")

    return blocks, errors


def split_pem_blocks(pem_text: str) -> list[str]:
    """Extract all complete PEM certificate blocks from a string."""
    blocks, _ = split_pem_blocks_strict(pem_text)
    return blocks


class PemInputError(ValueError):
    """The supplied audit input does not contain a complete PEM chain or bundle."""


def _require_pem_blocks(pem_text: str, label: str) -> list[str]:
    blocks, errors = split_pem_blocks_strict(pem_text)
    if errors:
        raise PemInputError(f"{label}: {errors[0]}")
    if not blocks:
        raise PemInputError(f"{label}: no PEM certificates found.")
    return blocks


def _extract_cn(name: x509.Name, fallback: str = "") -> str:
    for oid in (
        NameOID.COMMON_NAME,
        NameOID.ORGANIZATIONAL_UNIT_NAME,
        NameOID.ORGANIZATION_NAME,
    ):
        attrs = name.get_attributes_for_oid(oid)
        if attrs and attrs[0].value:
            return str(attrs[0].value).strip()
    return fallback


@dataclass
class ParsedCert:
    cert: x509.Certificate
    meta: dict[str, Any]


def parse_pem_cert(pem_str: str, role: str = "Intermediate") -> ParsedCert:
    """Parse a single PEM certificate (including TRUSTED CERTIFICATE) into normalized metadata + x509 object."""
    if "BEGIN TRUSTED CERTIFICATE" in pem_str:
        b64_lines = [
            line.strip()
            for line in pem_str.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        ]
        raw_der = base64.b64decode("".join(b64_lines))
        cert = x509.load_der_x509_certificate(_strip_trusted_cert_aux_der(raw_der))
    else:
        cert = x509.load_pem_x509_certificate(pem_str.encode("utf-8"))
    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    sha256 = hashlib.sha256(der_bytes).hexdigest()

    subject_der = cert.subject.public_bytes()
    issuer_der = cert.issuer.public_bytes()
    subject_dn_hash = hashlib.sha256(subject_der).hexdigest()
    issuer_dn_hash = hashlib.sha256(issuer_der).hexdigest()

    pub = cert.public_key()
    spki_der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_sha256 = hashlib.sha256(spki_der).hexdigest()

    key_curve: str | None = None
    key_bits: int | None = None
    if isinstance(pub, rsa.RSAPublicKey):
        key_alg = "RSA"
        key_bits = pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_alg = "ECDSA"
        key_bits = pub.curve.key_size
        key_curve = CURVE_NAMES.get(pub.curve.name.lower(), pub.curve.name)
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_alg = "Ed25519"
        key_bits = 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_alg = "Ed448"
        key_bits = 448
    else:
        key_alg = "Other"

    is_ca = False
    has_key_usage = False
    key_cert_sign = False
    path_len_constraint: int | None = None
    ekus: list[str] = []
    permitted_dns: list[str] = []
    excluded_dns: list[str] = []
    permitted_ip: list[str] = []
    excluded_ip: list[str] = []
    san_dns: list[str] = []
    san_ips: list[str] = []
    ski_hex: str | None = None
    aki_hex: str | None = None
    aki_serial_pinned = False
    aki_serial_hex: str | None = None

    try:
        exts = cert.extensions
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        exts = None

    if exts is not None:
        try:
            bc = exts.get_extension_for_class(x509.BasicConstraints).value
            is_ca = bool(bc.ca)
            path_len_constraint = bc.path_length
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            ku = exts.get_extension_for_class(x509.KeyUsage).value
            has_key_usage = True
            key_cert_sign = bool(ku.key_cert_sign)
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            eku_ext = exts.get_extension_for_class(x509.ExtendedKeyUsage).value
            ekus = [EKU_NAMES.get(oid.dotted_string, oid.dotted_string) for oid in eku_ext]
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            nc = exts.get_extension_for_class(x509.NameConstraints).value
            if nc.permitted_subtrees:
                permitted_dns = [
                    gn.value for gn in nc.permitted_subtrees if isinstance(gn, x509.DNSName)
                ]
                permitted_ip = [
                    str(gn.value) for gn in nc.permitted_subtrees if isinstance(gn, x509.IPAddress)
                ]
            if nc.excluded_subtrees:
                excluded_dns = [
                    gn.value for gn in nc.excluded_subtrees if isinstance(gn, x509.DNSName)
                ]
                excluded_ip = [
                    str(gn.value) for gn in nc.excluded_subtrees if isinstance(gn, x509.IPAddress)
                ]
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            san = exts.get_extension_for_class(x509.SubjectAlternativeName).value
            san_dns = [str(d) for d in san.get_values_for_type(x509.DNSName)]
            san_ips = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            ski = exts.get_extension_for_class(x509.SubjectKeyIdentifier).value
            ski_hex = ski.digest.hex().lower()
        except (x509.ExtensionNotFound, ValueError):
            pass

        try:
            aki = exts.get_extension_for_class(x509.AuthorityKeyIdentifier).value
            if aki.key_identifier is not None:
                aki_hex = aki.key_identifier.hex().lower()
            if aki.authority_cert_serial_number is not None:
                aki_serial_pinned = True
                aki_serial_hex = format(aki.authority_cert_serial_number, "x")
        except (x509.ExtensionNotFound, ValueError):
            pass

    subject_cn = _extract_cn(cert.subject, sha256[:12])
    issuer_cn = _extract_cn(cert.issuer, "")
    is_self_issued = subject_dn_hash == issuer_dn_hash
    if is_ca:
        record_type = "Root" if is_self_issued else "Intermediate"
    else:
        record_type = role

    is_p256_key = key_alg == "ECDSA" and key_curve == "P-256"
    # CRITICAL: NEVER flag a non-CA leaf key as is_p256_ca (AGENTS.md §3)
    is_p256_ca = bool(is_ca) and is_p256_key

    sig_alg = cert.signature_algorithm_oid._name
    if sig_alg == "Unknown OID":
        sig_alg = cert.signature_algorithm_oid.dotted_string

    meta: dict[str, Any] = {
        "sha256": sha256,
        "spki_sha256": spki_sha256,
        "subject_dn_hash": subject_dn_hash,
        "issuer_dn_hash": issuer_dn_hash,
        "display_name": subject_cn,
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "serial_hex": format(cert.serial_number, "x"),
        "ca_owner": "Unknown",
        "record_type": record_type,
        "key_alg": key_alg,
        "key_curve": key_curve,
        "key_bits": key_bits,
        "is_p256_key": is_p256_key,
        "is_p256_ca": is_p256_ca,
        "not_before": cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "is_ca": is_ca,
        "has_key_usage": has_key_usage,
        "key_cert_sign": key_cert_sign,
        "path_len_constraint": path_len_constraint,
        "ekus": ekus,
        "permitted_dns": permitted_dns,
        "excluded_dns": excluded_dns,
        "permitted_ip": permitted_ip,
        "excluded_ip": excluded_ip,
        "san_dns": san_dns,
        "san_ips": san_ips,
        "ski_hex": ski_hex,
        "aki_hex": aki_hex,
        "aki_serial_pinned": aki_serial_pinned,
        "aki_serial_hex": aki_serial_hex,
        "sig_alg": sig_alg,
        "trust_chrome": False,
        "trust_mozilla": False,
        "trust_apple": False,
        "trust_microsoft": False,
        "chrome_distrust_after": None,
        "mozilla_distrust_after": None,
        "apple_distrust_after": None,
        "ms_distrust_after": None,
        "revoked": False,
        "revoked_global": False,
        "chrome_revoked": False,
        "windows_revoked": False,
        "apple_revoked": False,
        "revocation_reason": None,
        "in_mozilla_onecrl": False,
        "in_firefox_preload": False,
        "is_emudhra_oct2026": False,
        "emudhra_weak_key_compromised": False,
        "in_ccadb": False,
    }
    return ParsedCert(cert=cert, meta=meta)


def hostname_matches_leaf_san(
    hostname: str,
    san_dns: list[str],
    san_ips: list[str] | None = None,
) -> bool:
    """
    RFC 9525 leaf hostname / SAN verification:
      - IP literal matches normalized iPAddress SAN entries.
      - DNS name matches case-insensitive exact dNSName OR single-leftmost-label
        wildcard (*.example.com matches foo.example.com, NOT a.b.example.com and
        NOT bare example.com).
    """
    h = hostname.strip().rstrip(".").lower()
    if not h:
        return True
    try:
        target_ip = ipaddress.ip_address(h)
        for raw_ip in san_ips or []:
            try:
                if ipaddress.ip_address(raw_ip.strip()) == target_ip:
                    return True
            except ValueError:
                continue
        return False
    except ValueError:
        pass

    h = _normalize_dns_name(h)
    for raw_pattern in san_dns or []:
        p = _normalize_dns_name(raw_pattern)
        if not p:
            continue
        if h == p:
            return True
        if p.startswith("*."):
            base = p[2:]
            if "." in base and h.endswith("." + base):
                prefix = h[: -(len(base) + 1)]
                if prefix and "." not in prefix:
                    return True
    return False


def verify_cert_signature_with_spki_b64(child: x509.Certificate, spki_der_b64: str) -> str:
    """
    Cryptographically verify `child`'s signature against a parent's base64-encoded
    DER SubjectPublicKeyInfo (used for Firefox Remote Settings preloaded intermediates).
    Returns: "VALID", "INVALID_SIGNATURE", or "UNSUPPORTED_SIG_ALG".
    """
    try:
        pub = serialization.load_der_public_key(base64.b64decode(spki_der_b64))
    except Exception:
        return "INVALID_SIGNATURE"

    sig = child.signature
    tbs = child.tbs_certificate_bytes
    try:
        sig_hash = child.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return "UNSUPPORTED_SIG_ALG"
    except Exception:
        sig_hash = None

    try:
        if isinstance(pub, rsa.RSAPublicKey):
            if sig_hash is None:
                return "UNSUPPORTED_SIG_ALG"
            oid_name = child.signature_algorithm_oid._name.lower()
            if "pss" in oid_name:
                params = child.signature_algorithm_parameters
                if isinstance(params, padding.PSS):
                    pub.verify(sig, tbs, params, sig_hash)
                    return "VALID"
                return "UNSUPPORTED_SIG_ALG"
            pub.verify(sig, tbs, padding.PKCS1v15(), sig_hash)
            return "VALID"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if sig_hash is None:
                return "UNSUPPORTED_SIG_ALG"
            pub.verify(sig, tbs, ec.ECDSA(sig_hash))
            return "VALID"
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, tbs)
            return "VALID"
        if isinstance(pub, ed448.Ed448PublicKey):
            pub.verify(sig, tbs)
            return "VALID"
        return "UNSUPPORTED_SIG_ALG"
    except InvalidSignature:
        return "INVALID_SIGNATURE"
    except UnsupportedAlgorithm:
        return "UNSUPPORTED_SIG_ALG"
    except Exception:
        return "INVALID_SIGNATURE"


def verify_cert_signature(child: x509.Certificate, parent: x509.Certificate) -> str:
    """
    Verify byte-for-byte DER IssuerDN == SubjectDN AND cryptographic signature.
    Returns:
      - "VALID"
      - "DN_MISMATCH"
      - "INVALID_SIGNATURE"
      - "UNSUPPORTED_SIG_ALG"
    """
    if child.issuer.public_bytes() != parent.subject.public_bytes():
        return "DN_MISMATCH"

    try:
        child.verify_directly_issued_by(parent)
        return "VALID"
    except InvalidSignature:
        return "INVALID_SIGNATURE"
    except UnsupportedAlgorithm:
        return "UNSUPPORTED_SIG_ALG"
    except ValueError:
        pass
    except Exception:
        pass

    # Fallback verification for PSS / explicit hash handling
    pub = parent.public_key()
    sig = child.signature
    tbs = child.tbs_certificate_bytes
    try:
        sig_hash = child.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return "UNSUPPORTED_SIG_ALG"
    except Exception:
        sig_hash = None

    try:
        if isinstance(pub, rsa.RSAPublicKey):
            if sig_hash is None:
                return "UNSUPPORTED_SIG_ALG"
            oid_name = child.signature_algorithm_oid._name.lower()
            if "pss" in oid_name:
                params = child.signature_algorithm_parameters
                if isinstance(params, padding.PSS):
                    pub.verify(sig, tbs, params, sig_hash)
                    return "VALID"
                pub.verify(
                    sig,
                    tbs,
                    padding.PSS(mgf=padding.MGF1(sig_hash), salt_length=padding.PSS.AUTO),
                    sig_hash,
                )
                return "VALID"
            pub.verify(sig, tbs, padding.PKCS1v15(), sig_hash)
            return "VALID"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if sig_hash is None:
                return "UNSUPPORTED_SIG_ALG"
            pub.verify(sig, tbs, ec.ECDSA(sig_hash))
            return "VALID"
        if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(sig, tbs)
            return "VALID"
    except InvalidSignature:
        return "INVALID_SIGNATURE"
    except UnsupportedAlgorithm:
        return "UNSUPPORTED_SIG_ALG"
    except Exception:
        return "UNSUPPORTED_SIG_ALG"

    return "UNSUPPORTED_SIG_ALG"


# ---------------------------------------------------------------------------
# Node normalization & What-If Distrust
# ---------------------------------------------------------------------------


def _node_to_dict(node: Any) -> dict[str, Any]:
    """Convert a Relate Node (or dict) into a normalized certificate metadata dict."""
    raw = dict(node) if not isinstance(node, dict) else dict(node)
    return {
        "sha256": raw.get("sha256", ""),
        "spki_sha256": raw.get("spki_sha256", ""),
        "spki_der_b64": raw.get("spki_der_b64"),
        "subject_dn_hash": raw.get("subject_dn_hash", ""),
        "issuer_dn_hash": raw.get("issuer_dn_hash", ""),
        "display_name": raw.get("display_name") or raw.get("subject_cn") or "",
        "subject_cn": raw.get("subject_cn", ""),
        "issuer_cn": raw.get("issuer_cn", ""),
        "serial_hex": raw.get("serial_hex", ""),
        "ca_owner": raw.get("ca_owner", "Unknown"),
        "record_type": raw.get("record_type", "Intermediate"),
        "key_alg": raw.get("key_alg", "Other"),
        "key_curve": raw.get("key_curve"),
        "key_bits": raw.get("key_bits"),
        "is_p256_ca": bool(raw.get("is_p256_ca", False)),
        "not_before": raw.get("not_before", ""),
        "not_after": raw.get("not_after", ""),
        "is_ca": bool(raw.get("is_ca", False)),
        "has_key_usage": bool(raw.get("has_key_usage", False)),
        "key_cert_sign": bool(raw.get("key_cert_sign", False)),
        "path_len_constraint": raw.get("path_len_constraint"),
        "ekus": list(raw.get("ekus") or []),
        "permitted_dns": list(raw.get("permitted_dns") or []),
        "excluded_dns": list(raw.get("excluded_dns") or []),
        "permitted_ip": list(raw.get("permitted_ip") or []),
        "excluded_ip": list(raw.get("excluded_ip") or []),
        "san_dns": list(raw.get("san_dns") or []),
        "san_ips": list(raw.get("san_ips") or []),
        "ski_hex": raw.get("ski_hex"),
        "aki_hex": raw.get("aki_hex"),
        "trust_chrome": bool(raw.get("trust_chrome", False)),
        "trust_mozilla": bool(raw.get("trust_mozilla", False)),
        "trust_apple": bool(raw.get("trust_apple", False)),
        "trust_microsoft": bool(raw.get("trust_microsoft", False)),
        "chrome_distrust_after": raw.get("chrome_distrust_after"),
        "mozilla_distrust_after": raw.get("mozilla_distrust_after"),
        "apple_distrust_after": raw.get("apple_distrust_after"),
        "ms_distrust_after": raw.get("ms_distrust_after"),
        "revoked": bool(raw.get("revoked", False)),
        "revoked_global": bool(raw.get("revoked_global", raw.get("revoked", False))),
        "chrome_revoked": bool(raw.get("chrome_revoked", False)),
        "windows_revoked": bool(raw.get("windows_revoked", False)),
        "apple_revoked": bool(raw.get("apple_revoked", False)),
        "revocation_reason": raw.get("revocation_reason"),
        "in_mozilla_onecrl": bool(raw.get("in_mozilla_onecrl", False)),
        "in_firefox_preload": bool(raw.get("in_firefox_preload", False)),
        "is_emudhra_oct2026": bool(raw.get("is_emudhra_oct2026", False)),
        "emudhra_weak_key_compromised": bool(raw.get("emudhra_weak_key_compromised", False)),
        "in_ccadb": True,
    }


def _normalize_what_if(
    what_if_distrust: dict[str, Any] | list[dict[str, Any]] | None,
) -> list[dict[str, Any]]:
    if not what_if_distrust:
        return []
    if isinstance(what_if_distrust, dict):
        return [what_if_distrust]
    return list(what_if_distrust)


def _check_what_if(
    node: dict[str, Any],
    sim_ymd: str,
    what_if_rules: list[dict[str, Any]],
) -> str | None:
    """Return failure message if a CA node matches an active What-If Custom Distrust rule."""
    if node.get("record_type") == "Leaf" and not node.get("is_ca", False):
        return None
    owner = (node.get("ca_owner") or "").lower()
    spki = (node.get("spki_sha256") or "").lower()
    sha = (node.get("sha256") or "").lower()

    for rule in what_if_rules:
        eff = rule.get("effective_date")
        if eff and sim_ymd < sim_date_ymd(eff):
            continue
        owners = [o.lower() for o in (rule.get("ca_owners") or [])]
        if rule.get("ca_owner"):
            owners.append(str(rule["ca_owner"]).lower())
        spkis = [s.lower() for s in (rule.get("spki_sha256s") or [])]
        if rule.get("spki_sha256"):
            spkis.append(str(rule["spki_sha256"]).lower())
        shas = [s.lower() for s in (rule.get("cert_sha256s") or [])]
        if rule.get("cert_sha256"):
            shas.append(str(rule["cert_sha256"]).lower())

        if any(
            o and (owner == o or (owner.startswith(o) and owner[len(o)] in " ,.-("))
            for o in owners
        ):
            return f"What-If custom distrust triggered for CA Owner '{node.get('ca_owner')}'"
        if spki and spki in spkis:
            return f"What-If custom distrust triggered for SPKI {spki[:16]}..."
        if sha and sha in shas:
            return f"What-If custom distrust triggered for cert {sha[:16]}..."
    return None


# ---------------------------------------------------------------------------
# Core Engine
# ---------------------------------------------------------------------------


class BadHopEngine:
    """Deterministic Web PKI graph analyzer backed by Relate (data/badhop.rl)."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        *,
        allow_empty: bool = False,
    ) -> None:
        raw_path = str(db_path)
        if raw_path == ":memory:":
            self.db_path = Path(raw_path)
            self.db = relate.connect(":memory:")
            return

        self.db_path = Path(db_path)
        if not self.db_path.is_file():
            raise FileNotFoundError(f"BadHop database not found: {self.db_path}")

        self.db = relate.connect(str(self.db_path), read_only=True)
        if not allow_empty:
            row = self.db.execute("MATCH (c:CACert) RETURN count(c) AS n").fetchone()
            count = int(row["n"]) if row and row["n"] is not None else 0
            if count == 0:
                self.db.close()
                raise ValueError(f"BadHop database is empty (0 CACert nodes): {self.db_path}")

    def close(self) -> None:
        self.db.close()

    def __enter__(self) -> "BadHopEngine":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    # -- Relate DB lookup helpers --

    def get_cert_by_sha256(self, sha256: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "MATCH (c:CACert {sha256: $sha}) RETURN c LIMIT 1",
            {"sha": sha256.lower()},
        ).fetchone()
        return _node_to_dict(row["c"]) if row else None

    def get_spki_compromise_flags(self, spki_sha256: str) -> dict[str, Any]:
        """Check if ANY certificate sharing this SPKI is compromised/OneCRL-flagged."""
        rows = self.db.execute(
            """
            MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI {spki_sha256: $spki})
            RETURN c.in_mozilla_onecrl AS onecrl,
                   c.emudhra_weak_key_compromised AS emudhra_weak,
                   c.is_emudhra_oct2026 AS emudhra_oct,
                   c.ca_owner AS owner
            """,
            {"spki": spki_sha256.lower()},
        ).fetchall()
        return {
            "any_onecrl": any(bool(r["onecrl"]) for r in rows),
            "any_emudhra_weak": any(bool(r["emudhra_weak"]) for r in rows),
            "any_emudhra_oct": any(bool(r["emudhra_oct"]) for r in rows),
            "owners": sorted({str(r["owner"]) for r in rows if r["owner"]}),
        }

    def _enrich_uploaded_cert(self, parsed: ParsedCert) -> dict[str, Any]:
        """Merge CCADB trust/revocation/owner metadata from Relate into an uploaded cert."""
        meta = dict(parsed.meta)
        if meta["record_type"] == "Leaf" and not meta.get("is_ca", False):
            return meta
        db_cert = self.get_cert_by_sha256(meta["sha256"])
        if db_cert:
            # Keep parsed cryptographic/extension fields, enrich with CCADB/Mozilla metadata
            for k in (
                "display_name",
                "ca_owner",
                "trust_chrome",
                "trust_mozilla",
                "trust_apple",
                "trust_microsoft",
                "chrome_distrust_after",
                "mozilla_distrust_after",
                "apple_distrust_after",
                "ms_distrust_after",
                "revoked",
                "revoked_global",
                "chrome_revoked",
                "windows_revoked",
                "apple_revoked",
                "revocation_reason",
                "in_mozilla_onecrl",
                "in_firefox_preload",
                "is_emudhra_oct2026",
                "emudhra_weak_key_compromised",
                "is_p256_ca",
                "has_key_usage",
                "key_cert_sign",
                "spki_der_b64",
            ):
                if k in db_cert:
                    meta[k] = db_cert[k]
            if meta["record_type"] != "Leaf" or meta.get("is_ca", False):
                meta["record_type"] = db_cert["record_type"]
            meta["in_ccadb"] = True
        else:
            # Still check SPKI-level compromise flags even if exact cert isn't in CCADB
            flags = self.get_spki_compromise_flags(meta["spki_sha256"])
            if flags["any_emudhra_weak"]:
                meta["emudhra_weak_key_compromised"] = True
            if flags["any_emudhra_oct"]:
                meta["is_emudhra_oct2026"] = True
            if flags["any_onecrl"]:
                meta["in_mozilla_onecrl"] = True
        return meta

    # -- RFC 5280 + Policy path validator --

    def validate_path(
        self,
        path: list[dict[str, Any]],
        profile: str,
        sim_date: str,
        hostname: str | None = None,
        what_if_rules: list[dict[str, Any]] | None = None,
        custom_root_shas: set[str] | None = None,
        check_leaf_expiry: bool | None = None,
    ) -> dict[str, Any]:
        """
        Validate a candidate path [Leaf, C_1, ..., Root] under RFC 5280 and the
        specified client policy profile at sim_date.

        Returns {"valid": bool, "failing_hop_index": int|None, "failing_cert": str|None,
                 "reason_code": str|None, "reason_detail": str|None}.
        """
        is_standalone_root = (
            len(path) == 1
            and path[0].get("record_type") == "Root"
            and bool(path[0].get("is_ca", False))
        )
        if len(path) < 2 and not is_standalone_root:
            return {
                "valid": False,
                "failing_hop_index": 0,
                "failing_cert": path[0]["display_name"] if path else None,
                "reason_code": "INCOMPLETE_CHAIN",
                "reason_detail": "Path does not terminate at a trust anchor root.",
            }

        sim_dt = parse_iso_utc(sim_date)
        sim_ymd = sim_date_ymd(sim_date)
        rules = what_if_rules or []

        # 0. Cycle guard: unique spki_sha256 across all CA nodes in path
        seen_spkis: set[str] = set()
        for idx, node in enumerate(path[1:], start=1):
            spki = node.get("spki_sha256", "")
            if spki in seen_spkis:
                return {
                    "valid": False,
                    "failing_hop_index": idx,
                    "failing_cert": node["display_name"],
                    "reason_code": "CYCLE_DETECTED",
                    "reason_detail": f"SPKI {spki[:16]}... appears multiple times in path.",
                }
            seen_spkis.add(spki)

        # 1. Verify root is a trusted anchor in this profile
        root = path[-1]
        if not self._is_trusted_root(root, profile, custom_root_shas):
            return {
                "valid": False,
                "failing_hop_index": len(path) - 1,
                "failing_cert": root["display_name"],
                "reason_code": "UNTRUSTED_ROOT",
                "reason_detail": f"Root '{root['display_name']}' is not trusted in '{profile}'.",
            }

        # 2. Check every certificate in the path
        for idx, node in enumerate(path):
            is_leaf = idx == 0
            is_root = idx == len(path) - 1

            # 2a. Validity window at sim_date
            # For future policy simulations on currently-valid 90-day leaf certs,
            # auto-assume leaf renewal under the same issuing CA unless check_leaf_expiry=True.
            nb = parse_iso_utc(node["not_before"])
            na = parse_iso_utc(node["not_after"])
            enforce_validity = True
            if is_leaf and not node.get("is_ca", False):
                if check_leaf_expiry is False:
                    enforce_validity = False
                else:
                    enforce_validity = not _projects_leaf_renewal(nb, na, sim_dt, check_leaf_expiry)
            if enforce_validity:
                if sim_dt < nb:
                    return {
                        "valid": False,
                        "failing_hop_index": idx,
                        "failing_cert": node["display_name"],
                        "reason_code": "CERT_NOT_YET_VALID",
                        "reason_detail": (
                            f"'{node['display_name']}' is not valid until {node['not_before']} "
                            f"(simulated date: {sim_ymd})."
                        ),
                    }
                if sim_dt > na:
                    return {
                        "valid": False,
                        "failing_hop_index": idx,
                        "failing_cert": node["display_name"],
                        "reason_code": "CERT_EXPIRED",
                        "reason_detail": (
                            f"'{node['display_name']}' expired on {node['not_after']} "
                            f"(simulated date: {sim_ymd})."
                        ),
                    }

            # 2a-bis. RFC 9525 Leaf Hostname / SAN verification
            if is_leaf and not node.get("is_ca", False) and hostname and ("san_dns" in node or "san_ips" in node):
                san_dns = node.get("san_dns") or []
                san_ips = node.get("san_ips") or []
                if not hostname_matches_leaf_san(hostname, san_dns, san_ips):
                    san_summary = ", ".join(san_dns + san_ips) if (san_dns or san_ips) else "(no SAN entries)"
                    return {
                        "valid": False,
                        "failing_hop_index": idx,
                        "failing_cert": node["display_name"],
                        "reason_code": "LEAF_HOSTNAME_MISMATCH",
                        "reason_detail": (
                            f"This certificate was issued for {san_summary}, not '{hostname}'."
                        ),
                    }

            # 2b. BasicConstraints is_ca on all non-leaf nodes
            if not is_leaf and not node.get("is_ca", False):
                return {
                    "valid": False,
                    "failing_hop_index": idx,
                    "failing_cert": node["display_name"],
                    "reason_code": "NOT_A_CA",
                    "reason_detail": f"'{node['display_name']}' does not have BasicConstraints CA=TRUE.",
                }

            # 2b-bis. RFC 5280 §4.2.1.3 & §6.1.4(n) Intermediate keyCertSign
            if not is_leaf and not is_root and node.get("has_key_usage") and not node.get("key_cert_sign"):
                return {
                    "valid": False,
                    "failing_hop_index": idx,
                    "failing_cert": node["display_name"],
                    "reason_code": "MISSING_KEY_CERT_SIGN",
                    "reason_detail": (
                        f"Intermediate CA '{node['display_name']}' has a KeyUsage extension "
                        f"without keyCertSign (RFC 5280 §4.2.1.3)."
                    ),
                }

            # 2c. pathLenConstraint (RFC 5280 §6.1.4(l)-(m))
            # Count non-self-issued intermediate CA certificates strictly below node at index idx.
            if not is_leaf:
                plc = node.get("path_len_constraint")
                if plc is not None:
                    intermediates_below = sum(
                        1
                        for sub in path[:idx]
                        if sub.get("is_ca", False)
                        and sub.get("subject_dn_hash") != sub.get("issuer_dn_hash")
                    )
                    if intermediates_below > plc:
                        return {
                            "valid": False,
                            "failing_hop_index": idx,
                            "failing_cert": node["display_name"],
                            "reason_code": "PATH_LEN_CONSTRAINT_VIOLATED",
                            "reason_detail": (
                                f"'{node['display_name']}' enforces pathLenConstraint={plc}, "
                                f"but {intermediates_below} non-self-issued intermediate CA(s) sit below it."
                            ),
                        }

            # 2d. EKU contains serverAuth (or empty/unconstrained or anyExtendedKeyUsage)
            ekus = node.get("ekus") or []
            if ekus and "serverAuth" not in ekus and "anyExtendedKeyUsage" not in ekus:
                return {
                    "valid": False,
                    "failing_hop_index": idx,
                    "failing_cert": node["display_name"],
                    "reason_code": "EKU_MISSING_SERVER_AUTH",
                    "reason_detail": (
                        f"'{node['display_name']}' EKU {ekus} does not permit serverAuth."
                    ),
                }

            # 2e. RFC 5280 §6.1.3(b)-(c) Complete DNS & IP Name Constraints
            # Evaluate ancestor CA's permitted/excluded DNS & IP constraints against:
            #   - requested hostname/IP (if provided)
            #   - EVERY subordinate certificate below this CA (leaf AND all subordinate CAs!)
            if not is_leaf:
                permitted_dns = node.get("permitted_dns") or []
                excluded_dns = node.get("excluded_dns") or []
                permitted_ip = node.get("permitted_ip") or []
                excluded_ip = node.get("excluded_ip") or []
                if permitted_dns or excluded_dns or permitted_ip or excluded_ip:
                    if hostname:
                        host_is_ip = False
                        try:
                            ipaddress.ip_address(hostname.strip())
                            host_is_ip = True
                        except ValueError:
                            host_is_ip = False
                        if host_is_ip:
                            if permitted_ip and not any(ip_matches_constraint(hostname, p) for p in permitted_ip):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"IP '{hostname}' is not permitted by IP Name Constraints "
                                        f"{permitted_ip} on '{node['display_name']}'."
                                    ),
                                }
                            if excluded_ip and any(ip_matches_constraint(hostname, e) for e in excluded_ip):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"IP '{hostname}' is excluded by IP Name Constraints "
                                        f"{excluded_ip} on '{node['display_name']}'."
                                    ),
                                }
                        else:
                            if permitted_dns and not any(dns_matches_constraint(hostname, p) for p in permitted_dns):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_NOT_PERMITTED",
                                    "reason_detail": (
                                        f"Hostname '{hostname}' is not permitted by Name Constraints "
                                        f"{permitted_dns} on '{node['display_name']}'."
                                    ),
                                }
                            if excluded_dns and any(dns_matches_constraint(hostname, e) for e in excluded_dns):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_EXCLUDED",
                                    "reason_detail": (
                                        f"Hostname '{hostname}' is excluded by Name Constraints "
                                        f"{excluded_dns} on '{node['display_name']}'."
                                    ),
                                }

                    # Check ALL subordinate certificates below this ancestor CA (leaf + subordinate CAs)
                    for sub_idx in range(idx):
                        sub = path[sub_idx]
                        sub_dns = sub.get("san_dns") or []
                        sub_ips = sub.get("san_ips") or []
                        for san_name in sub_dns:
                            if permitted_dns and not any(dns_san_permitted_by_constraint(san_name, p) for p in permitted_dns):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"Subordinate cert '{sub['display_name']}' SAN '{san_name}' is not permitted "
                                        f"by Name Constraints {permitted_dns} on '{node['display_name']}'."
                                    ),
                                }
                            if excluded_dns and any(dns_san_excluded_by_constraint(san_name, e) for e in excluded_dns):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"Subordinate cert '{sub['display_name']}' SAN '{san_name}' is excluded "
                                        f"by Name Constraints {excluded_dns} on '{node['display_name']}'."
                                    ),
                                }
                        for san_ip in sub_ips:
                            if permitted_ip and not any(ip_matches_constraint(san_ip, p) for p in permitted_ip):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"Subordinate cert '{sub['display_name']}' IP SAN '{san_ip}' is not permitted "
                                        f"by IP Name Constraints {permitted_ip} on '{node['display_name']}'."
                                    ),
                                }
                            if excluded_ip and any(ip_matches_constraint(san_ip, e) for e in excluded_ip):
                                return {
                                    "valid": False,
                                    "failing_hop_index": idx,
                                    "failing_cert": node["display_name"],
                                    "reason_code": "NAME_CONSTRAINT_VIOLATION",
                                    "reason_detail": (
                                        f"Subordinate cert '{sub['display_name']}' IP SAN '{san_ip}' is excluded "
                                        f"by IP Name Constraints {excluded_ip} on '{node['display_name']}'."
                                    ),
                                }

            # 2f. Policy distrust & emergency revocation gates (CA nodes ONLY; never P-256 leaf)
            if not is_leaf or node.get("is_ca", False):
                policy_fail = self._check_ca_policy_gate(node, is_root, profile, sim_ymd)
                if policy_fail is not None:
                    code, detail = policy_fail
                    return {
                        "valid": False,
                        "failing_hop_index": idx,
                        "failing_cert": node["display_name"],
                        "reason_code": code,
                        "reason_detail": detail,
                    }

                what_if_msg = _check_what_if(node, sim_ymd, rules)
                if what_if_msg is not None:
                    return {
                        "valid": False,
                        "failing_hop_index": idx,
                        "failing_cert": node["display_name"],
                        "reason_code": "WHAT_IF_CUSTOM_DISTRUST",
                        "reason_detail": what_if_msg,
                    }

        return {
            "valid": True,
            "failing_hop_index": None,
            "failing_cert": None,
            "reason_code": None,
            "reason_detail": None,
        }

    def _is_trusted_root(
        self,
        node: dict[str, Any],
        profile: str,
        custom_root_shas: set[str] | None,
    ) -> bool:
        if profile == "chrome_edge":
            return node.get("record_type") == "Root" and bool(node.get("trust_chrome"))
        if profile == "windows_schannel":
            return node.get("record_type") == "Root" and bool(node.get("trust_microsoft"))
        if profile == "firefox":
            return node.get("record_type") == "Root" and bool(node.get("trust_mozilla"))
        if profile == "apple":
            return node.get("record_type") == "Root" and bool(node.get("trust_apple"))
        if profile == "custom_bundle":
            return bool(custom_root_shas and node.get("sha256") in custom_root_shas)
        return False

    def _check_ca_policy_gate(
        self,
        node: dict[str, Any],
        is_root: bool,
        profile: str,
        sim_ymd: str,
    ) -> tuple[str, str] | None:
        """
        Enforce client-specific distrust dates, P-256 phase-outs, and emergency revocations.
        NEVER bans P-256 leaf keys (only called on non-leaf CA nodes).
        """
        # custom_bundle has NO browser OneCRL/CRLSet blocks or browser P-256 distrust dates!
        if profile == "custom_bundle":
            return None

        is_p256_ca = bool(node.get("is_p256_ca", False))
        revoked_global = bool(node.get("revoked_global", node.get("revoked", False)))

        if profile == "chrome_edge":
            if sim_ymd >= CHROME_P256_CA_DISTRUST_DATE and is_p256_ca:
                return (
                    "CHROME_MAR2027_P256_CA_DISTRUST",
                    f"Chrome/Edge distrusts all ECDSA P-256 CAs starting {CHROME_P256_CA_DISTRUST_DATE} "
                    f"(zero grandfathering); '{node['display_name']}' uses P-256.",
                )
            cd = node.get("chrome_distrust_after")
            if cd and sim_ymd >= sim_date_ymd(cd):
                return (
                    "CHROME_DISTRUST_AFTER",
                    f"'{node['display_name']}' is distrusted by Chrome after {cd}.",
                )
            if node.get("emudhra_weak_key_compromised") or node.get("chrome_revoked") or revoked_global:
                return (
                    "CRLSET_OR_REVOKED",
                    f"'{node['display_name']}' is blocked via CRLSet/revocation "
                    f"({node.get('revocation_reason') or 'Compromised/Revoked CA'}).",
                )
            return None

        if profile == "windows_schannel":
            # Windows Feb 23, 2027 removes P-256 ROOTS ONLY (P-256 intermediates under
            # non-P-256 roots STILL PASS on Feb 23!).
            if sim_ymd >= WINDOWS_P256_ROOT_REMOVAL_DATE and is_p256_ca and is_root:
                return (
                    "WINDOWS_FEB2027_P256_ROOT_REMOVAL",
                    f"Windows Schannel removes ECDSA P-256 roots starting {WINDOWS_P256_ROOT_REMOVAL_DATE}; "
                    f"root '{node['display_name']}' uses P-256.",
                )
            md = node.get("ms_distrust_after")
            if md and sim_ymd >= sim_date_ymd(md):
                return (
                    "MICROSOFT_DISTRUST_AFTER",
                    f"'{node['display_name']}' is distrusted by Microsoft after {md}.",
                )
            if node.get("emudhra_weak_key_compromised") or node.get("windows_revoked") or revoked_global:
                return (
                    "WINDOWS_CTL_REVOKED",
                    f"'{node['display_name']}' is disallowed/revoked in Windows CTL "
                    f"({node.get('revocation_reason') or 'Compromised/Revoked CA'}).",
                )
            return None

        if profile == "firefox":
            md = node.get("mozilla_distrust_after")
            if md and sim_ymd >= sim_date_ymd(md):
                return (
                    "MOZILLA_DISTRUST_AFTER",
                    f"'{node['display_name']}' is distrusted by Mozilla after {md}.",
                )
            if node.get("in_mozilla_onecrl") or node.get("emudhra_weak_key_compromised") or revoked_global:
                return (
                    "MOZILLA_ONECRL_REVOKED",
                    f"'{node['display_name']}' is blocked by Mozilla OneCRL/revocation "
                    f"({node.get('revocation_reason') or 'OneCRL'}).",
                )
            return None

        if profile == "apple":
            ad = node.get("apple_distrust_after")
            if ad and sim_ymd >= sim_date_ymd(ad):
                return (
                    "APPLE_DISTRUST_AFTER",
                    f"'{node['display_name']}' is distrusted by Apple after {ad}.",
                )
            if node.get("emudhra_weak_key_compromised") or node.get("apple_revoked") or revoked_global:
                return (
                    "APPLE_REVOKED",
                    f"'{node['display_name']}' is revoked/blocked in Apple Trust Store "
                    f"({node.get('revocation_reason') or 'Compromised/Revoked CA'}).",
                )
            return None

        return None

    # -- Candidate path builders (Mode A) --

    def _query_relate_paths_from_sha(
        self,
        start_sha: str,
        allowed_intermediate_shas: list[str],
        allow_firefox_preload: bool = False,
    ) -> list[list[dict[str, Any]]]:
        """
        Cycle-proof Cypher traversal (*0..6, unique spki_sha256) from a CCADB CA cert
        to any CCADB Root, strictly restricting intermediate hops to sent certs
        (plus Firefox preloaded intermediates ONLY when allow_firefox_preload=True).
        """
        if allow_firefox_preload:
            cypher = """
            MATCH p = (start:CACert {sha256: $start_sha})-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
            WHERE r.record_type = 'Root'
              AND ALL(n IN nodes(p)[0..-1] WHERE n.sha256 IN $sent_shas OR n.in_firefox_preload = true)
            WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
            WHERE ALL(i IN range(0, size(spkis) - 1)
                  WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
            RETURN ns
            """
        else:
            cypher = """
            MATCH p = (start:CACert {sha256: $start_sha})-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
            WHERE r.record_type = 'Root'
              AND ALL(n IN nodes(p)[0..-1] WHERE n.sha256 IN $sent_shas)
            WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
            WHERE ALL(i IN range(0, size(spkis) - 1)
                  WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
            RETURN ns
            """
        rows = self.db.execute(
            cypher,
            {"start_sha": start_sha, "sent_shas": allowed_intermediate_shas},
        ).fetchall()
        return [[_node_to_dict(n) for n in r["ns"]] for r in rows]

    def _query_firefox_preloaded_issuers(
        self,
        leaf_meta: dict[str, Any],
        leaf_cert: x509.Certificate | None = None,
    ) -> list[dict[str, Any]]:
        """
        Find Firefox-preloaded CCADB intermediates matching the leaf's IssuerDN (+ AKI)
        AND cryptographically verify the leaf's signature against the candidate's SPKI!
        """
        rows = self.db.execute(
            """
            MATCH (c:CACert)
            WHERE c.in_firefox_preload = true
              AND c.subject_dn_hash = $issuer_dn_hash
            RETURN c
            """,
            {"issuer_dn_hash": leaf_meta["issuer_dn_hash"]},
        ).fetchall()
        candidates = [_node_to_dict(r["c"]) for r in rows]
        aki_hex = leaf_meta.get("aki_hex")
        if aki_hex:
            ski_matches = [c for c in candidates if c.get("ski_hex") == aki_hex]
            if ski_matches:
                candidates = ski_matches
        if leaf_meta.get("aki_serial_pinned") and leaf_meta.get("aki_serial_hex"):
            candidates = [
                c for c in candidates if c.get("serial_hex") == leaf_meta["aki_serial_hex"]
            ]
        if leaf_cert is not None:
            verified: list[dict[str, Any]] = []
            for c in candidates:
                spki_b64 = c.get("spki_der_b64")
                if not spki_b64:
                    continue
                if verify_cert_signature_with_spki_b64(leaf_cert, spki_b64) == "VALID":
                    verified.append(c)
            return verified
        return candidates

    def _build_local_paths_to_custom_roots(
        self,
        start_parsed: ParsedCert,
        sent_by_sha: dict[str, ParsedCert],
        sent_meta_by_sha: dict[str, dict[str, Any]],
        custom_roots: dict[str, ParsedCert],
        custom_root_metas: dict[str, dict[str, Any]],
        max_depth: int = 6,
    ) -> tuple[list[list[dict[str, Any]]], list[str]]:
        """
        DFS over uploaded intermediates -> custom bundle roots with strict DER DN +
        cryptographic signature verification and unique-SPKI cycle guard.
        """
        paths: list[list[dict[str, Any]]] = []
        sig_errors: list[str] = []

        def dfs(curr: ParsedCert, trail: list[dict[str, Any]], seen_spkis: set[str], depth: int) -> None:
            if depth > max_depth:
                return
            # Check if curr itself is a custom root
            if curr.meta["sha256"] in custom_roots:
                paths.append(list(trail))
                return
            # Check direct signature by any custom root
            for r_sha, r_parsed in custom_roots.items():
                if r_parsed.meta["spki_sha256"] in seen_spkis:
                    continue
                status = verify_cert_signature(curr.cert, r_parsed.cert)
                if status == "VALID":
                    paths.append(trail + [custom_root_metas[r_sha]])
                elif status == "UNSUPPORTED_SIG_ALG":
                    sig_errors.append(
                        f"UNSUPPORTED_SIG_ALG verifying '{curr.meta['display_name']}' by '{r_parsed.meta['display_name']}'"
                    )
            # Recurse through other sent intermediates
            for i_sha, i_parsed in sent_by_sha.items():
                if i_sha == curr.meta["sha256"]:
                    continue
                if i_parsed.meta["spki_sha256"] in seen_spkis:
                    continue
                status = verify_cert_signature(curr.cert, i_parsed.cert)
                if status == "VALID":
                    dfs(
                        i_parsed,
                        trail + [sent_meta_by_sha[i_sha]],
                        seen_spkis | {i_parsed.meta["spki_sha256"]},
                        depth + 1,
                    )
                elif status == "UNSUPPORTED_SIG_ALG":
                    sig_errors.append(
                        f"UNSUPPORTED_SIG_ALG verifying '{curr.meta['display_name']}' by '{i_parsed.meta['display_name']}'"
                    )

        start_meta = sent_meta_by_sha.get(start_parsed.meta["sha256"], start_parsed.meta)
        dfs(start_parsed, [start_meta], {start_parsed.meta["spki_sha256"]}, 0)
        return paths, sig_errors

    # -- Mode A main entrypoint --

    def audit_chain(
        self,
        leaf_pem: str,
        intermediates_pem: list[str] | str | None = None,
        hostname: str | None = None,
        custom_roots_pem: str | None = None,
        sim_date: str = "2026-12-08",
        caa_domains: list[str] | None = None,
        what_if_distrust: dict[str, Any] | list[dict[str, Any]] | None = None,
        profiles: list[str] | None = None,
        check_leaf_expiry: bool | None = None,
        strict_leaf_expiry: bool | None = None,
        caa_source: str = "user_supplied",
    ) -> dict[str, Any]:
        """
        Execute Mode A (Strict Client-View Simulation) across all selected profiles,
        followed automatically by Mode B (Remediation Discovery + CAA Migration Readiness)
        when any target store fails.
        """
        if strict_leaf_expiry is not None:
            check_leaf_expiry = strict_leaf_expiry
        custom_roots_pem = (custom_roots_pem or "").strip() or None
        # 1. Parse leaf + server-sent intermediates
        leaf_blocks = _require_pem_blocks(leaf_pem, "Certificate chain")
        try:
            leaf_parsed = parse_pem_cert(leaf_blocks[0], role="Leaf")
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise PemInputError("Certificate chain: could not parse the leaf certificate.") from exc
        leaf_meta = self._enrich_uploaded_cert(leaf_parsed)

        extra_blocks: list[str] = list(leaf_blocks[1:])
        supplied_intermediates = [intermediates_pem] if isinstance(intermediates_pem, str) else intermediates_pem or []
        for item in supplied_intermediates:
            if item.strip():
                extra_blocks.extend(_require_pem_blocks(item, "Intermediate certificates"))

        sent_by_sha: dict[str, ParsedCert] = {}
        sent_meta_by_sha: dict[str, dict[str, Any]] = {}
        for index, pem_blk in enumerate(extra_blocks, start=1):
            try:
                pc = parse_pem_cert(pem_blk, role="Intermediate")
            except (ValueError, UnsupportedAlgorithm) as exc:
                raise PemInputError(f"Certificate chain: could not parse intermediate {index}.") from exc
            sha = pc.meta["sha256"]
            if sha == leaf_meta["sha256"]:
                continue
            sent_by_sha[sha] = pc
            sent_meta_by_sha[sha] = self._enrich_uploaded_cert(pc)

        sent_shas = list(sent_by_sha.keys())

        # Parse custom root bundle if supplied
        custom_roots: dict[str, ParsedCert] = {}
        custom_root_metas: dict[str, dict[str, Any]] = {}
        if custom_roots_pem:
            root_blocks = _require_pem_blocks(custom_roots_pem, "Custom root bundle")
            for index, pem_blk in enumerate(root_blocks, start=1):
                try:
                    rc = parse_pem_cert(pem_blk, role="Root")
                except (ValueError, UnsupportedAlgorithm) as exc:
                    raise PemInputError(f"Custom root bundle: could not parse certificate {index}.") from exc
                rsha = rc.meta["sha256"]
                custom_roots[rsha] = rc
                rmeta = self._enrich_uploaded_cert(rc)
                rmeta["record_type"] = "Root"
                custom_root_metas[rsha] = rmeta
        custom_root_shas = set(custom_roots.keys())

        # 2. Cryptographically verify Leaf -> direct issuer(s) among sent certs (or custom roots)
        direct_issuers_sent: list[ParsedCert] = []
        unsupported_sig_alg = False
        sig_error_details: list[str] = []

        for sha, cand in sent_by_sha.items():
            # Respect AKI serial pinning if present on leaf
            if leaf_meta["aki_serial_pinned"] and leaf_meta["aki_serial_hex"]:
                if cand.meta["serial_hex"] != leaf_meta["aki_serial_hex"]:
                    continue
            status = verify_cert_signature(leaf_parsed.cert, cand.cert)
            if status == "VALID":
                direct_issuers_sent.append(cand)
            elif status == "UNSUPPORTED_SIG_ALG":
                unsupported_sig_alg = True
                sig_error_details.append(
                    f"Leaf '{leaf_meta['display_name']}' uses unsupported signature algorithm '{leaf_meta['sig_alg']}'."
                )

        # Also check if leaf is directly signed by a custom root (e.g., private/IoT bundle)
        direct_custom_roots: list[ParsedCert] = []
        for rsha, rc in custom_roots.items():
            status = verify_cert_signature(leaf_parsed.cert, rc.cert)
            if status == "VALID":
                direct_custom_roots.append(rc)
            elif status == "UNSUPPORTED_SIG_ALG":
                unsupported_sig_alg = True
                sig_error_details.append(
                    f"Leaf '{leaf_meta['display_name']}' uses unsupported signature algorithm '{leaf_meta['sig_alg']}'."
                )

        # 3. Evaluate each selected client profile strictly under Mode A
        target_profiles = list(profiles) if profiles else list(ALL_PROFILES)
        what_if_rules = _normalize_what_if(what_if_distrust)
        store_results: dict[str, dict[str, Any]] = {}

        # Collect nodes & edges for graph visualization
        graph_nodes: dict[str, dict[str, Any]] = {leaf_meta["sha256"]: self._graph_node(leaf_meta)}
        graph_edges: dict[tuple[str, str, str], dict[str, Any]] = {}

        for profile in target_profiles:
            if profile == "custom_bundle" and not custom_roots_pem:
                store_results[profile] = {
                    "profile": profile,
                    "verdict": "SKIPPED",
                    "reason_code": "NO_CUSTOM_BUNDLE_PROVIDED",
                    "reason_detail": "No custom root bundle PEM was provided for custom_bundle profile.",
                    "failing_hop_index": None,
                    "failing_cert": None,
                    "used_firefox_preload": False,
                    "selected_path": [],
                    "candidate_paths_checked": 0,
                }
                continue

            if unsupported_sig_alg and not direct_issuers_sent and not direct_custom_roots:
                store_results[profile] = {
                    "profile": profile,
                    "verdict": "FAIL",
                    "reason_code": "UNSUPPORTED_SIG_ALG",
                    "reason_detail": "; ".join(sig_error_details) or "Unsupported signature algorithm.",
                    "failing_hop_index": 0,
                    "failing_cert": leaf_meta["display_name"],
                    "used_firefox_preload": False,
                    "selected_path": [leaf_meta["sha256"]],
                    "candidate_paths_checked": 0,
                }
                continue

            candidate_paths: list[tuple[list[dict[str, Any]], bool]] = []  # (path, used_preload)

            if profile == "custom_bundle":
                # Strictly local verified chain to custom_roots (plus Relate paths ending in custom_roots)
                for rc in direct_custom_roots:
                    candidate_paths.append(([leaf_meta, custom_root_metas[rc.meta["sha256"]]], False))
                for di in direct_issuers_sent:
                    local_paths, local_sig_errs = self._build_local_paths_to_custom_roots(
                        di, sent_by_sha, sent_meta_by_sha, custom_roots, custom_root_metas
                    )
                    if local_sig_errs:
                        unsupported_sig_alg = True
                        sig_error_details.extend(local_sig_errs)
                    for lp in local_paths:
                        candidate_paths.append(([leaf_meta] + lp, False))
                    # Also check Relate paths from di to any root in custom_root_shas (using ONLY sent intermediates)
                    if sent_meta_by_sha[di.meta["sha256"]].get("in_ccadb"):
                        for rp in self._query_relate_paths_from_sha(
                            di.meta["sha256"], sent_shas, allow_firefox_preload=False
                        ):
                            if rp and rp[-1]["sha256"] in custom_root_shas:
                                candidate_paths.append(([leaf_meta] + rp, False))
                # Direct CCADB CA cert or standalone root audit against custom_bundle
                if not direct_issuers_sent and leaf_meta.get("is_ca"):
                    if leaf_meta["sha256"] in custom_root_shas:
                        candidate_paths.append(([leaf_meta], False))
                    elif leaf_meta.get("in_ccadb"):
                        allowed_with_leaf = sent_shas + [leaf_meta["sha256"]]
                        for rp in self._query_relate_paths_from_sha(
                            leaf_meta["sha256"], allowed_with_leaf, allow_firefox_preload=False
                        ):
                            if len(rp) >= 2 and rp[-1]["sha256"] in custom_root_shas:
                                candidate_paths.append(([leaf_meta] + rp[1:], False))
            else:
                allow_preload = profile == "firefox"
                # 3a. Paths starting from server-sent direct issuers
                for di in direct_issuers_sent:
                    di_meta = sent_meta_by_sha[di.meta["sha256"]]
                    if di_meta.get("in_ccadb"):
                        relate_paths = self._query_relate_paths_from_sha(
                            di.meta["sha256"], sent_shas, allow_firefox_preload=allow_preload
                        )
                        for rp in relate_paths:
                            used_pre = any(
                                n["sha256"] not in sent_by_sha for n in rp[:-1]
                            )
                            candidate_paths.append(([leaf_meta] + rp, used_pre))
                    else:
                        # Uploaded intermediate not in CCADB: build local chain among sent certs,
                        # and if top cert is in CCADB, continue from there in Relate.
                        local_trails = self._build_uploaded_trails(di, sent_by_sha, sent_meta_by_sha)
                        for trail in local_trails:
                            top = trail[-1]
                            if top.get("in_ccadb"):
                                for rp in self._query_relate_paths_from_sha(
                                    top["sha256"], sent_shas, allow_firefox_preload=allow_preload
                                ):
                                    used_pre = any(n["sha256"] not in sent_by_sha for n in rp[:-1])
                                    candidate_paths.append(([leaf_meta] + trail[:-1] + rp, used_pre))
                            elif top.get("record_type") == "Root":
                                candidate_paths.append(([leaf_meta] + trail, False))

                # 3a-bis. If the uploaded leaf is itself a CCADB CA cert or standalone root
                # and no server-sent parent was provided, traverse directly from it in Relate
                # (or evaluate a standalone root as its own 1-node trust-anchor path).
                if not direct_issuers_sent and leaf_meta.get("is_ca"):
                    if leaf_meta.get("record_type") == "Root":
                        candidate_paths.append(([leaf_meta], False))
                    if leaf_meta.get("in_ccadb"):
                        allowed_with_leaf = sent_shas + [leaf_meta["sha256"]]
                        for rp in self._query_relate_paths_from_sha(
                            leaf_meta["sha256"], allowed_with_leaf, allow_firefox_preload=allow_preload
                        ):
                            if len(rp) >= 2:
                                used_pre = any(
                                    n["sha256"] not in allowed_with_leaf for n in rp[1:-1]
                                )
                                candidate_paths.append(([leaf_meta] + rp[1:], used_pre))

                # 3b. Firefox ONLY: if server omitted direct issuer, check Mozilla Remote Settings preloaded intermediates
                # with strict cryptographic signature verification against the preloaded intermediate's SPKI!
                if allow_preload and not direct_issuers_sent and not (leaf_meta.get("is_ca") and leaf_meta.get("in_ccadb")):
                    preloaded_issuers = self._query_firefox_preloaded_issuers(
                        leaf_meta, leaf_cert=leaf_parsed.cert
                    )
                    for pi in preloaded_issuers:
                        for rp in self._query_relate_paths_from_sha(
                            pi["sha256"], sent_shas, allow_firefox_preload=True
                        ):
                            candidate_paths.append(([leaf_meta] + rp, True))

            # Deduplicate candidate paths by tuple of sha256s
            deduped: list[tuple[list[dict[str, Any]], bool]] = []
            seen_path_keys: set[tuple[str, ...]] = set()
            for p, up in candidate_paths:
                key = tuple(n["sha256"] for n in p)
                if key not in seen_path_keys:
                    seen_path_keys.add(key)
                    deduped.append((p, up))

            # Record graph nodes/edges for visualization
            for p, up in deduped:
                for n in p:
                    if n["sha256"] not in graph_nodes:
                        graph_nodes[n["sha256"]] = self._graph_node(n)
                for a, b in zip(p, p[1:]):
                    etype = "SIGNED_BY_PRELOAD" if (up and b["sha256"] not in sent_by_sha and b["record_type"] != "Root") else "VERIFIED_SIGNED_BY"
                    ekey = (a["sha256"], b["sha256"], etype)
                    if ekey not in graph_edges:
                        graph_edges[ekey] = {
                            "source": a["sha256"],
                            "target": b["sha256"],
                            "type": etype,
                        }

            # Evaluate candidate paths
            passing_path: list[dict[str, Any]] | None = None
            passing_used_preload = False
            best_failure: dict[str, Any] | None = None
            best_failure_path: list[dict[str, Any]] = []

            for p, up in deduped:
                res = self.validate_path(
                    path=p,
                    profile=profile,
                    sim_date=sim_date,
                    hostname=hostname,
                    what_if_rules=what_if_rules,
                    custom_root_shas=custom_root_shas if profile == "custom_bundle" else None,
                    check_leaf_expiry=check_leaf_expiry,
                )
                if res["valid"]:
                    # Prefer non-preload path if both exist
                    if passing_path is None or (passing_used_preload and not up):
                        passing_path = p
                        passing_used_preload = up
                else:
                    # Prefer failures on paths whose root IS trusted in this store over UNTRUSTED_ROOT
                    if best_failure is None or (
                        best_failure["reason_code"] == "UNTRUSTED_ROOT"
                        and res["reason_code"] != "UNTRUSTED_ROOT"
                    ):
                        best_failure = res
                        best_failure_path = p

            if passing_path is not None:
                store_results[profile] = {
                    "profile": profile,
                    "verdict": "PASS",
                    "reason_code": "OK_VIA_FIREFOX_PRELOAD" if passing_used_preload else "OK",
                    "reason_detail": (
                        "Valid chain built using Mozilla Remote Settings preloaded intermediate "
                        "(missing from server TLS handshake)."
                        if passing_used_preload
                        else "Valid chain to trusted root."
                    ),
                    "failing_hop_index": None,
                    "failing_cert": None,
                    "used_firefox_preload": passing_used_preload,
                    "selected_path": [self._path_hop_summary(n) for n in passing_path],
                    "candidate_paths_checked": len(deduped),
                }
            elif best_failure is not None:
                store_results[profile] = {
                    "profile": profile,
                    "verdict": "FAIL",
                    "reason_code": best_failure["reason_code"],
                    "reason_detail": best_failure["reason_detail"],
                    "failing_hop_index": best_failure["failing_hop_index"],
                    "failing_cert": best_failure["failing_cert"],
                    "used_firefox_preload": False,
                    "selected_path": [self._path_hop_summary(n) for n in best_failure_path],
                    "candidate_paths_checked": len(deduped),
                }
            else:
                reason_code = "MISSING_INTERMEDIATE" if not direct_issuers_sent else "NO_TRUSTED_PATH"
                reason_detail = (
                    f"Server did not send intermediate issuing '{leaf_meta['display_name']}' "
                    f"(expected issuer: '{leaf_meta['issuer_cn']}')."
                    if not direct_issuers_sent
                    else f"No verified path from server-sent chain to any trusted root in '{profile}'."
                )
                store_results[profile] = {
                    "profile": profile,
                    "verdict": "FAIL",
                    "reason_code": reason_code,
                    "reason_detail": reason_detail,
                    "failing_hop_index": 0,
                    "failing_cert": leaf_meta["display_name"],
                    "used_firefox_preload": False,
                    "selected_path": [self._path_hop_summary(leaf_meta)],
                    "candidate_paths_checked": 0,
                }

        # Check for Firefox-preload fragility (Firefox passes via preload while strict stores fail due to missing intermediate)
        ff_res = store_results.get("firefox")
        strict_missing = [
            p
            for p, r in store_results.items()
            if p != "firefox" and r["verdict"] == "FAIL" and r["reason_code"] == "MISSING_INTERMEDIATE"
        ]
        if ff_res and ff_res["verdict"] == "PASS" and ff_res["used_firefox_preload"] and strict_missing:
            overall_verdict = "WARN_MISSING_INTERMEDIATE_FRAGILE"
            ff_res["fragility_warning"] = "WARN_MISSING_INTERMEDIATE_FRAGILE"
        elif any(r["verdict"] == "FAIL" for r in store_results.values()):
            overall_verdict = "FAIL"
        else:
            overall_verdict = "PASS"

        # 4. Mode B — Remediation Discovery & CAA Migration Readiness
        failing_stores = [p for p, r in store_results.items() if r["verdict"] == "FAIL"]
        remediation: dict[str, Any] | None = None
        if failing_stores:
            primary_i1 = sent_meta_by_sha[direct_issuers_sent[0].meta["sha256"]] if direct_issuers_sent else None
            remediation = self._run_mode_b_remediation(
                leaf_meta=leaf_meta,
                leaf_cert=leaf_parsed.cert,
                direct_issuer=primary_i1,
                failing_stores=failing_stores,
                store_results=store_results,
                sim_date=sim_date,
                hostname=hostname,
                caa_domains=caa_domains,
                caa_source=caa_source,
                what_if_rules=what_if_rules,
                custom_root_shas=custom_root_shas if custom_roots_pem else None,
                check_leaf_expiry=check_leaf_expiry,
            )

        is_policy_projection = not leaf_meta["is_ca"] and _projects_leaf_renewal(
            parse_iso_utc(leaf_meta["not_before"]),
            parse_iso_utc(leaf_meta["not_after"]),
            parse_iso_utc(sim_date),
            check_leaf_expiry,
        )
        return {
            "sim_date": sim_date_ymd(sim_date),
            "hostname": hostname,
            "overall_verdict": overall_verdict,
            "is_policy_projection": is_policy_projection,
            "leaf": {
                "sha256": leaf_meta["sha256"],
                "subject_cn": leaf_meta["subject_cn"],
                "issuer_cn": leaf_meta["issuer_cn"],
                "key_alg": leaf_meta["key_alg"],
                "key_curve": leaf_meta["key_curve"],
                "key_bits": leaf_meta["key_bits"],
                "is_ca": leaf_meta["is_ca"],
                "is_p256_key": leaf_meta["is_p256_key"],
                "not_before": leaf_meta["not_before"],
                "not_after": leaf_meta["not_after"],
                "san_dns": leaf_meta["san_dns"],
                "aki_serial_pinned": leaf_meta["aki_serial_pinned"],
                "aki_serial_hex": leaf_meta["aki_serial_hex"],
                "sig_alg": leaf_meta["sig_alg"],
            },
            "server_sent_intermediates": [
                self._path_hop_summary(m) for m in sent_meta_by_sha.values()
            ],
            "stores": store_results,
            "remediation": remediation,
            "graph": {
                "nodes": list(graph_nodes.values()),
                "edges": list(graph_edges.values()),
            },
        }

    def _build_uploaded_trails(
        self,
        start: ParsedCert,
        sent_by_sha: dict[str, ParsedCert],
        sent_meta_by_sha: dict[str, dict[str, Any]],
        max_depth: int = 6,
    ) -> list[list[dict[str, Any]]]:
        """Build verified trails strictly within server-sent intermediates."""
        trails: list[list[dict[str, Any]]] = []

        def dfs(curr: ParsedCert, trail: list[dict[str, Any]], seen_spkis: set[str], depth: int) -> None:
            trails.append(list(trail))
            if depth >= max_depth:
                return
            for sha, nxt in sent_by_sha.items():
                if sha == curr.meta["sha256"] or nxt.meta["spki_sha256"] in seen_spkis:
                    continue
                if verify_cert_signature(curr.cert, nxt.cert) == "VALID":
                    dfs(nxt, trail + [sent_meta_by_sha[sha]], seen_spkis | {nxt.meta["spki_sha256"]}, depth + 1)

        dfs(start, [sent_meta_by_sha[start.meta["sha256"]]], {start.meta["spki_sha256"]}, 0)
        return trails

    # -- Mode B: Remediation Discovery & CAA Migration Readiness --

    def _run_mode_b_remediation(
        self,
        leaf_meta: dict[str, Any],
        direct_issuer: dict[str, Any] | None,
        failing_stores: list[str],
        store_results: dict[str, dict[str, Any]],
        sim_date: str,
        hostname: str | None,
        caa_domains: list[str] | None,
        what_if_rules: list[dict[str, Any]],
        custom_root_shas: set[str] | None,
        leaf_cert: x509.Certificate | None = None,
        check_leaf_expiry: bool | None = None,
        caa_source: str = "user_supplied",
    ) -> dict[str, Any]:
        sim_dt = parse_iso_utc(sim_date)
        sim_ymd = sim_date_ymd(sim_date)

        # Case -2: Leaf hostname mismatch (RFC 9525) — chain swap can never fix wrong SANs
        if any(
            store_results[s].get("reason_code") == "LEAF_HOSTNAME_MISMATCH"
            for s in failing_stores
        ):
            return {
                "verdict": "LEAF_REISSUANCE_MANDATORY",
                "reason_code": "LEAF_HOSTNAME_MISMATCH",
                "explanation": (
                    f"The leaf certificate does not cover '{hostname}'. Swapping intermediate "
                    f"chain files cannot change a leaf certificate's Subject Alternative Names — "
                    f"a new leaf certificate covering '{hostname}' must be issued."
                ),
                "alternate_cross_certs": [],
                "caa_migration": self.check_caa_migration_readiness(
                    caa_domains,
                    sim_date,
                    current_owner=direct_issuer.get("ca_owner") if direct_issuer else None,
                    caa_source=caa_source,
                ),
            }

        # Case -1: Leaf expiry / not-yet-valid (when not covered by Policy Projection)
        if not leaf_meta.get("is_ca", False):
            leaf_nb = parse_iso_utc(leaf_meta["not_before"])
            leaf_na = parse_iso_utc(leaf_meta["not_after"])
            projects_renewal = _projects_leaf_renewal(leaf_nb, leaf_na, sim_dt, check_leaf_expiry)
            if sim_dt > leaf_na and not projects_renewal:
                return {
                    "verdict": "LEAF_REISSUANCE_MANDATORY",
                    "reason_code": "LEAF_EXPIRED",
                    "explanation": (
                        f"Leaf certificate '{leaf_meta['display_name']}' expired on {leaf_meta['not_after']} "
                        f"(evaluated on {sim_ymd}). Swapping intermediate chain files cannot "
                        f"extend an expired leaf certificate's validity window — a new leaf certificate must be issued."
                    ),
                    "alternate_cross_certs": [],
                    "caa_migration": self.check_caa_migration_readiness(
                        caa_domains,
                        sim_date,
                        current_owner=direct_issuer.get("ca_owner") if direct_issuer else None,
                        caa_source=caa_source,
                    ),
                }
            if sim_dt < leaf_nb:
                return {
                    "verdict": "LEAF_REISSUANCE_MANDATORY",
                    "reason_code": "LEAF_NOT_YET_VALID",
                    "explanation": (
                        f"Leaf certificate '{leaf_meta['display_name']}' is not valid until {leaf_meta['not_before']} "
                        f"(evaluated on {sim_ymd}). Swapping intermediate chain files cannot "
                        f"make a not-yet-valid leaf certificate valid."
                    ),
                    "alternate_cross_certs": [],
                    "caa_migration": self.check_caa_migration_readiness(
                        caa_domains,
                        sim_date,
                        current_owner=direct_issuer.get("ca_owner") if direct_issuer else None,
                        caa_source=caa_source,
                    ),
                }

        # Case 0: Server omitted direct intermediate — verify signature AND re-evaluate full resulting
        # chain against ALL failing target stores at sim_date before recommending CHAIN_SWAP_POSSIBLE!
        if direct_issuer is None:
            preloaded = self._query_firefox_preloaded_issuers(leaf_meta, leaf_cert=leaf_cert)
            if preloaded:
                eval_stores = [s for s in store_results if store_results[s]["verdict"] != "SKIPPED"]
                restored_candidates: list[dict[str, Any]] = []
                for pi in preloaded:
                    rel_paths = self._query_relate_paths_from_sha(
                        pi["sha256"], [pi["sha256"]], allow_firefox_preload=True
                    )
                    for rp in rel_paths:
                        cand_path = [leaf_meta] + rp
                        stores_fixed: list[str] = []
                        stores_passing: list[str] = []
                        for st in eval_stores:
                            vres = self.validate_path(
                                path=cand_path,
                                profile=st,
                                sim_date=sim_date,
                                hostname=hostname,
                                what_if_rules=what_if_rules,
                                custom_root_shas=custom_root_shas if st == "custom_bundle" else None,
                                check_leaf_expiry=check_leaf_expiry,
                            )
                            if vres["valid"]:
                                stores_passing.append(st)
                                if st in failing_stores:
                                    stores_fixed.append(st)
                        if all(fs in stores_fixed for fs in failing_stores):
                            restored_candidates.append(
                                {
                                    "sha256": pi["sha256"],
                                    "display_name": pi["display_name"],
                                    "issuer_cn": pi["issuer_cn"],
                                    "ca_owner": pi["ca_owner"],
                                    "key_alg": pi["key_alg"],
                                    "key_curve": pi["key_curve"],
                                    "stores_fixed": stores_fixed,
                                    "stores_passing": stores_passing,
                                    "chain": [self._path_hop_summary(n) for n in rp],
                                }
                            )
                            break

                if restored_candidates:
                    return {
                        "verdict": "CHAIN_SWAP_POSSIBLE",
                        "subtype": "SEND_MISSING_INTERMEDIATE",
                        "explanation": (
                            f"Server omitted the direct issuing intermediate '{restored_candidates[0]['display_name']}'. "
                            f"Firefox masked this failure via Remote Settings preloading, but Chrome, Windows, "
                            f"Apple, and CLI clients fail. Configure your TLS server to send the full chain "
                            f"(fullchain.pem) — verified to restore all failing stores on {sim_ymd}."
                        ),
                        "alternate_cross_certs": restored_candidates,
                        "caa_migration": None,
                    }

                pi0 = preloaded[0]
                return {
                    "verdict": "LEAF_REISSUANCE_MANDATORY",
                    "reason_code": "MISSING_INTERMEDIATE_AND_TAINTED",
                    "explanation": (
                        f"Your server is missing intermediate '{pi0['display_name']}', AND "
                        f"'{pi0['display_name']}' ({pi0['key_alg']}"
                        f"{' ' + pi0['key_curve'] if pi0.get('key_curve') else ''}) itself fails policy "
                        f"on {sim_ymd} (for example, Chrome/Edge blocks P-256 CAs starting 2027-03-15). "
                        f"Simply adding '{pi0['display_name']}' fixes Windows/Apple today, but you must "
                        f"issue a new certificate under a clean P-384/RSA CA before March 15, 2027."
                    ),
                    "alternate_cross_certs": [],
                    "caa_migration": self.check_caa_migration_readiness(
                        caa_domains,
                        sim_date,
                        current_owner=pi0.get("ca_owner"),
                        caa_source=caa_source,
                    ),
                }
            return {
                "verdict": "LEAF_REISSUANCE_MANDATORY",
                "explanation": (
                    "Direct issuing intermediate is missing from the server-sent chain and could not "
                    "be cryptographically verified against any preloaded intermediate in CCADB. "
                    "Re-issue or supply the valid intermediate certificate."
                ),
                "alternate_cross_certs": [],
                "caa_migration": self.check_caa_migration_readiness(
                    caa_domains, sim_date, caa_source=caa_source
                ),
            }

        # Case 1: Leaf AKI pins authorityCertSerialNumber -> cross-signing CANNOT help
        if leaf_meta.get("aki_serial_pinned"):
            return {
                "verdict": "LEAF_REISSUANCE_MANDATORY",
                "reason_code": "AKI_SERIAL_PINNED",
                "explanation": (
                    f"Leaf certificate's AuthorityKeyIdentifier pins authorityCertSerialNumber "
                    f"(0x{leaf_meta.get('aki_serial_hex')}), locking validation to the exact issuing "
                    f"certificate serial. Cross-signing or swapping the intermediate chain cannot "
                    f"satisfy a serial-pinned AKI; a new leaf certificate MUST be issued."
                ),
                "alternate_cross_certs": [],
                "caa_migration": self.check_caa_migration_readiness(
                    caa_domains,
                    sim_date,
                    current_owner=direct_issuer.get("ca_owner"),
                    caa_source=caa_source,
                ),
            }

        # Case 2: Inspect whether direct issuer I_1 itself violates policy/validity or uses P-256
        i1_taint_reasons: list[str] = []
        nb = parse_iso_utc(direct_issuer["not_before"])
        na = parse_iso_utc(direct_issuer["not_after"])
        if sim_dt > na:
            i1_taint_reasons.append(f"direct issuer '{direct_issuer['display_name']}' is expired ({direct_issuer['not_after']})")
        elif sim_dt < nb:
            i1_taint_reasons.append(f"direct issuer '{direct_issuer['display_name']}' is not yet valid ({direct_issuer['not_before']})")

        if direct_issuer.get("is_p256_ca"):
            i1_taint_reasons.append(
                f"direct issuer '{direct_issuer['display_name']}' uses an ECDSA P-256 CA key "
                f"(distrusted by Chrome/Edge starting {CHROME_P256_CA_DISTRUST_DATE}; cross-signing cannot remediate a P-256 direct issuer)"
            )

        for st in failing_stores:
            gate = self._check_ca_policy_gate(direct_issuer, is_root=False, profile=st, sim_ymd=sim_ymd)
            if gate is not None:
                i1_taint_reasons.append(f"[{st}] {gate[1]}")
            wif = _check_what_if(direct_issuer, sim_ymd, what_if_rules)
            if wif is not None:
                i1_taint_reasons.append(f"[{st}] {wif}")

        if i1_taint_reasons:
            return {
                "verdict": "LEAF_REISSUANCE_MANDATORY",
                "reason_code": "DIRECT_ISSUER_TAINTED",
                "explanation": (
                    f"Direct issuing intermediate '{direct_issuer['display_name']}' "
                    f"({direct_issuer['key_alg']}{' ' + direct_issuer['key_curve'] if direct_issuer.get('key_curve') else ''}) "
                    f"itself violates policy: {'; '.join(i1_taint_reasons)}. "
                    f"Because the leaf's cryptographic signature is permanently bound to this intermediate's "
                    f"public key (SPKI), cross-signing cannot rescue a tainted direct issuer — "
                    f"leaf re-issuance under a clean RSA/P-384 intermediate is mandatory."
                ),
                "alternate_cross_certs": [],
                "caa_migration": self.check_caa_migration_readiness(
                    caa_domains,
                    sim_date,
                    current_owner=direct_issuer.get("ca_owner"),
                    caa_source=caa_source,
                ),
            }

        # Case 3: Direct issuer I_1 is clean (RSA/P-384, valid, not serial-pinned).
        # Query Relate for alternate cross-certificates sharing I_1's (SubjectDN, SPKI)
        # (including I_1 chaining through an alternate cross-signed parent in CCADB)
        # that chain to a valid root under the failing stores!
        rows = self.db.execute(
            """
            MATCH (s:SPKI {spki_sha256: $i1_spki})<-[:HAS_SPKI]-(alt:CACert)
            WHERE alt.subject_dn_hash = $i1_subject_dn_hash
            MATCH p = (alt)-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
            WHERE r.record_type = 'Root'
            WITH alt, nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
            WHERE ALL(i IN range(0, size(spkis) - 1)
                  WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
            RETURN alt, ns
            """,
            {
                "i1_spki": direct_issuer["spki_sha256"],
                "i1_subject_dn_hash": direct_issuer["subject_dn_hash"],
            },
        ).fetchall()

        # Evaluate each candidate alternate path across failing stores (and passing stores)
        eval_stores = [s for s in store_results if store_results[s]["verdict"] != "SKIPPED"]
        previously_passing = [s for s in eval_stores if store_results[s]["verdict"] == "PASS"]
        valid_alternates: list[dict[str, Any]] = []
        seen_alt_keys: set[tuple[str, ...]] = set()

        for row in rows:
            alt_node = _node_to_dict(row["alt"])
            ns = [_node_to_dict(n) for n in row["ns"]]
            cand_path = [leaf_meta] + ns
            pkey = tuple(n["sha256"] for n in cand_path)
            if pkey in seen_path_keys_or_empty(seen_alt_keys):
                continue
            seen_alt_keys.add(pkey)

            stores_fixed: list[str] = []
            stores_passing: list[str] = []
            for st in eval_stores:
                vres = self.validate_path(
                    path=cand_path,
                    profile=st,
                    sim_date=sim_date,
                    hostname=hostname,
                    what_if_rules=what_if_rules,
                    custom_root_shas=custom_root_shas if st == "custom_bundle" else None,
                    check_leaf_expiry=check_leaf_expiry,
                )
                if vres["valid"]:
                    stores_passing.append(st)
                    if st in failing_stores:
                        stores_fixed.append(st)

            if all(fs in stores_fixed for fs in failing_stores) and all(
                ps in stores_passing for ps in previously_passing
            ):
                valid_alternates.append(
                    {
                        "sha256": alt_node["sha256"],
                        "display_name": alt_node["display_name"],
                        "issuer_cn": alt_node["issuer_cn"],
                        "ca_owner": alt_node["ca_owner"],
                        "key_alg": alt_node["key_alg"],
                        "key_curve": alt_node["key_curve"],
                        "not_after": alt_node["not_after"],
                        "stores_fixed": stores_fixed,
                        "stores_passing": stores_passing,
                        "chain": [self._path_hop_summary(n) for n in ns],
                    }
                )

        if valid_alternates:
            # Sort by most failing stores fixed, then most total stores passing, then shortest chain
            valid_alternates.sort(
                key=lambda a: (-len(a["stores_fixed"]), -len(a["stores_passing"]), len(a["chain"]))
            )
            best = valid_alternates[0]
            return {
                "verdict": "CHAIN_SWAP_POSSIBLE",
                "reason_code": "ALTERNATE_CROSS_CERT_FOUND",
                "explanation": (
                    f"Direct issuer '{direct_issuer['display_name']}' is clean "
                    f"({direct_issuer['key_alg']}{' ' + direct_issuer['key_curve'] if direct_issuer.get('key_curve') else ''}) "
                    f"and leaf AKI is not serial-pinned. CCADB holds an alternate cross-certificate "
                    f"for the exact same (SubjectDN, SPKI) issued by '{best['issuer_cn']}' "
                    f"({best['sha256'][:16]}...), fixing {', '.join(best['stores_fixed'])} with ZERO leaf re-issuance!"
                ),
                "alternate_cross_certs": valid_alternates[:5],
                "caa_migration": None,
            }

        return {
            "verdict": "LEAF_REISSUANCE_MANDATORY",
            "reason_code": "NO_CLEAN_CROSS_SIGN_AVAILABLE",
            "explanation": (
                f"Direct issuer '{direct_issuer['display_name']}' is clean, but no valid alternate "
                f"cross-certificate exists in CCADB that satisfies {', '.join(failing_stores)} "
                f"on {sim_ymd}. Re-issuing the leaf certificate under a clean chain is required."
            ),
            "alternate_cross_certs": [],
            "caa_migration": self.check_caa_migration_readiness(
                caa_domains,
                sim_date,
                current_owner=direct_issuer.get("ca_owner"),
                caa_source=caa_source,
            ),
        }

    def check_caa_migration_readiness(
        self,
        caa_domains: list[str] | None,
        sim_date: str,
        current_owner: str | None = None,
        caa_source: str = "user_supplied",
    ) -> dict[str, Any]:
        """
        Query Relate's AllCAAIdentifiersReportCSVV2 graph:
        (d:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(o:CAOwner)<-[:OWNED_BY]-(ca:CACert)
        and validate EVERY node along the full candidate path (ca)-[:VERIFIED_SIGNED_BY*0..5]->(r)
        against expiry, revocation, OneCRL, P-256 CA ban, and target store trust at sim_date.
        """
        sim_iso = sim_date_iso(sim_date)
        sim_ymd = sim_date_ymd(sim_date)
        normalized_domains = [d.strip().lower() for d in (caa_domains or []) if d and d.strip()]

        if not normalized_domains:
            return {
                "status": "CAA_NOT_PROVIDED",
                "caa_source": caa_source,
                "queried_caa_domains": [],
                "authorized_clean_intermediates": [],
                "recommended_alternatives": self._recommend_clean_caa_alternatives(sim_iso),
            }

        rows = self.db.execute(
            """
            MATCH (d:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(o:CAOwner)<-[:OWNED_BY]-(ca:CACert)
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
                   ns
            """,
            {"domains": normalized_domains, "sim_iso": sim_iso},
        ).fetchall()

        clean_options: list[dict[str, Any]] = []
        seen_shas: set[str] = set()
        for r in rows:
            ekus = list(r["ekus"] or [])
            if ekus and "serverAuth" not in ekus and "anyExtendedKeyUsage" not in ekus:
                continue
            # Also verify distrust dates on every node in path
            path_nodes = [_node_to_dict(n) for n in r["ns"]]
            if any(
                (n.get("chrome_distrust_after") and sim_ymd >= sim_date_ymd(n["chrome_distrust_after"]))
                or (n.get("mozilla_distrust_after") and sim_ymd >= sim_date_ymd(n["mozilla_distrust_after"]))
                or (n.get("ms_distrust_after") and sim_ymd >= sim_date_ymd(n["ms_distrust_after"]))
                or (n.get("apple_distrust_after") and sim_ymd >= sim_date_ymd(n["apple_distrust_after"]))
                for n in path_nodes
            ):
                continue
            sha = r["sha256"]
            if sha in seen_shas:
                continue
            seen_shas.add(sha)
            clean_options.append(
                {
                    "caa_domain": r["caa_domain"],
                    "ca_owner": r["ca_owner"],
                    "sha256": sha,
                    "display_name": r["display_name"],
                    "key_alg": r["key_alg"],
                    "key_curve": r["key_curve"],
                    "key_bits": r["key_bits"],
                    "not_after": r["not_after"],
                    "root_name": r["root_name"],
                }
            )

        if clean_options:
            source_note = (
                "Verify full RFC 8659 issuance policy (including issuewild, accounturi, or validationmethods parameters) before re-issuing."
                if caa_source == "live_dns"
                else "Based on example/supplied CAA tags — verify live DNS CAA records before switching."
            )
            return {
                "status": "ZERO_DNS_CHANGE_MIGRATION",
                "caa_source": caa_source,
                "queried_caa_domains": normalized_domains,
                "explanation": (
                    f"Candidate clean non-P-256 (RSA/P-384) TLS intermediates match CAA tags "
                    f"({', '.join(normalized_domains)}) across full verified chains ({len(clean_options)} found). "
                    f"{source_note}"
                ),
                "authorized_clean_intermediates": clean_options[:10],
                "recommended_alternatives": [],
            }

        return {
            "status": "CAA_LOCK_IN_WARNING",
            "caa_source": caa_source,
            "queried_caa_domains": normalized_domains,
            "explanation": (
                f"The graph has no matching non-P-256 TLS chain for the supplied CAA issuer identifiers "
                f"on {sim_ymd}. Confirm the provider's issuance options before editing DNS."
            ),
            "authorized_clean_intermediates": [],
            "recommended_alternatives": self._recommend_clean_caa_alternatives(sim_iso),
        }

    def _recommend_clean_caa_alternatives(self, sim_iso: str) -> list[dict[str, Any]]:
        rows = self.db.execute(
            """
            MATCH (d:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(o:CAOwner)<-[:OWNED_BY]-(ca:CACert)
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
                   ca.ekus AS ekus
            """,
            {"sim_iso": sim_iso},
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            ekus = list(r["ekus"] or [])
            if ekus and "serverAuth" not in ekus and "anyExtendedKeyUsage" not in ekus:
                continue
            d = dict(r)
            d.pop("ekus", None)
            out.append(d)
            if len(out) >= 6:
                break
        return out

    # -- Cross-Owner Compromised-SPKI Leakage Query --

    def audit_compromised_spki(
        self,
        spki_sha256: str | None = None,
        cert_sha256: str | None = None,
        custom_roots_pem: str | None = None,
        sim_date: str | None = "2026-12-08",
    ) -> dict[str, Any]:
        """
        Find all cross-certificates issued by OTHER CAOwners for compromised/revoked SPKIs
        (defaulting to Oct 2026 eMudhra weak-key compromised SPKIs) and check whether a
        given Linux/Docker ca-certificates.crt bundle still trusts any date-valid path to them.
        """
        sim_dt = parse_iso_utc(sim_date) if sim_date else None
        if cert_sha256 and not spki_sha256:
            c = self.get_cert_by_sha256(cert_sha256)
            if not c:
                return {
                    "found": False,
                    "error": f"No CA certificate with sha256 '{cert_sha256}' found in BadHop database.",
                    "total_cross_owner_compromised_spkis": 0,
                    "custom_bundle_checked": bool(custom_roots_pem),
                    "custom_bundle_root_count": 0,
                    "custom_bundle_exposed": False,
                    "exposed_chain_count": 0,
                    "exposed_chains": [],
                    "leaked_spkis": [],
                }
            spki_sha256 = c["spki_sha256"]

        if spki_sha256:
            rows = self.db.execute(
                """
                MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI {spki_sha256: $spki})<-[:HAS_SPKI]-(other:CACert)
                WHERE c.ca_owner <> other.ca_owner
                RETURN s.spki_sha256 AS spki_sha256,
                       s.subject_cn AS subject_cn,
                       s.key_alg AS key_alg,
                       s.key_curve AS key_curve,
                       c, other
                """,
                {"spki": spki_sha256.lower()},
            ).fetchall()
        else:
            rows = self.db.execute(
                """
                MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)<-[:HAS_SPKI]-(other:CACert)
                WHERE c.emudhra_weak_key_compromised = true
                  AND c.ca_owner <> other.ca_owner
                RETURN s.spki_sha256 AS spki_sha256,
                       s.subject_cn AS subject_cn,
                       s.key_alg AS key_alg,
                       s.key_curve AS key_curve,
                       c, other
                """
            ).fetchall()

        custom_root_shas: set[str] = set()
        if custom_roots_pem:
            for blk in split_pem_blocks(custom_roots_pem):
                try:
                    rc = parse_pem_cert(blk, role="Root")
                    custom_root_shas.add(rc.meta["sha256"])
                except Exception:
                    continue

        # Group by SPKI
        by_spki: dict[str, dict[str, Any]] = {}
        for row in rows:
            spki = row["spki_sha256"]
            if spki not in by_spki:
                by_spki[spki] = {
                    "spki_sha256": spki,
                    "subject_cn": row["subject_cn"],
                    "key_alg": row["key_alg"],
                    "key_curve": row["key_curve"],
                    "certs_by_sha": {},
                }
            for node_obj in (row["c"], row["other"]):
                nd = _node_to_dict(node_obj)
                by_spki[spki]["certs_by_sha"][nd["sha256"]] = nd

        leaked_spkis: list[dict[str, Any]] = []
        exposed_chains: list[dict[str, Any]] = []
        expired_or_inactive_paths: list[dict[str, Any]] = []

        for spki, entry in sorted(by_spki.items()):
            certs = list(entry["certs_by_sha"].values())
            owners = sorted({c["ca_owner"] for c in certs})
            cert_reports: list[dict[str, Any]] = []

            for c in certs:
                # Trace verified paths to roots for each cross-signed certificate
                path_rows = self.db.execute(
                    """
                    MATCH p = (c:CACert {sha256: $sha})-[:VERIFIED_SIGNED_BY*1..5]->(r:CACert)
                    WHERE r.record_type = 'Root'
                    WITH nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
                    WHERE ALL(i IN range(0, size(spkis) - 1)
                          WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
                    RETURN ns
                    """,
                    {"sha": c["sha256"]},
                ).fetchall()

                root_paths: list[list[dict[str, Any]]] = [
                    [_node_to_dict(n) for n in pr["ns"]] for pr in path_rows
                ]
                bundle_matched_roots: list[str] = []
                for rp in root_paths:
                    r_node = rp[-1]
                    if custom_root_shas and r_node["sha256"] in custom_root_shas:
                        chain_entry = {
                            "spki_sha256": spki,
                            "subject_cn": c["display_name"],
                            "cert_sha256": c["sha256"],
                            "ca_owner": c["ca_owner"],
                            "trusted_bundle_root": r_node["display_name"],
                            "trusted_bundle_root_sha256": r_node["sha256"],
                            "chain": [self._path_hop_summary(n) for n in rp],
                        }
                        if sim_dt is not None:
                            all_valid_on_date = all(
                                parse_iso_utc(n["not_before"]) <= sim_dt <= parse_iso_utc(n["not_after"])
                                for n in rp
                            )
                        else:
                            all_valid_on_date = True

                        if all_valid_on_date:
                            bundle_matched_roots.append(r_node["display_name"])
                            exposed_chains.append(chain_entry)
                        else:
                            expired_or_inactive_paths.append(chain_entry)

                cert_reports.append(
                    {
                        "sha256": c["sha256"],
                        "display_name": c["display_name"],
                        "ca_owner": c["ca_owner"],
                        "issuer_cn": c["issuer_cn"],
                        "in_mozilla_onecrl": c["in_mozilla_onecrl"],
                        "revoked": c["revoked"],
                        "emudhra_weak_key_compromised": c["emudhra_weak_key_compromised"],
                        "roots": sorted({rp[-1]["display_name"] for rp in root_paths}),
                        "exposed_in_custom_bundle": bool(bundle_matched_roots),
                        "exposed_bundle_roots": sorted(set(bundle_matched_roots)),
                    }
                )

            leaked_spkis.append(
                {
                    "spki_sha256": spki,
                    "subject_cn": entry["subject_cn"],
                    "key_alg": entry["key_alg"],
                    "key_curve": entry["key_curve"],
                    "owners": owners,
                    "certificates": cert_reports,
                }
            )

        return {
            "total_cross_owner_compromised_spkis": len(leaked_spkis),
            "custom_bundle_checked": bool(custom_roots_pem),
            "custom_bundle_root_count": len(custom_root_shas),
            "custom_bundle_exposed": bool(exposed_chains),
            "exposed_chain_count": len(exposed_chains),
            "leaked_spkis": leaked_spkis,
            "exposed_chains": exposed_chains,
        }

    # -- Formatting helpers --

    @staticmethod
    def _path_hop_summary(node: dict[str, Any]) -> dict[str, Any]:
        return {
            "sha256": node["sha256"],
            "spki_sha256": node["spki_sha256"],
            "display_name": node["display_name"],
            "record_type": node["record_type"],
            "ca_owner": node["ca_owner"],
            "key_alg": node["key_alg"],
            "key_curve": node.get("key_curve"),
            "key_bits": node.get("key_bits"),
            "is_p256_ca": bool(node.get("is_p256_ca", False)),
            "not_after": node["not_after"],
            "in_firefox_preload": bool(node.get("in_firefox_preload", False)),
            "in_mozilla_onecrl": bool(node.get("in_mozilla_onecrl", False)),
            "emudhra_weak_key_compromised": bool(node.get("emudhra_weak_key_compromised", False)),
        }

    @staticmethod
    def _graph_node(node: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": node["sha256"],
            "label": node["display_name"],
            "record_type": node["record_type"],
            "ca_owner": node["ca_owner"],
            "key_alg": node["key_alg"],
            "key_curve": node.get("key_curve"),
            "is_p256_ca": bool(node.get("is_p256_ca", False)),
            "spki_sha256": node["spki_sha256"],
            "in_firefox_preload": bool(node.get("in_firefox_preload", False)),
            "in_mozilla_onecrl": bool(node.get("in_mozilla_onecrl", False)),
            "revoked": bool(node.get("revoked", False)),
        }


def seen_path_keys_or_empty(s: set[tuple[str, ...]]) -> set[tuple[str, ...]]:
    return s


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description="BadHop Core Analysis Engine CLI")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to badhop.rl")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Run Mode A + Mode B audit on a PEM chain")
    p_audit.add_argument("--chain", required=True, help="Path to PEM file (leaf + intermediates)")
    p_audit.add_argument("--hostname", default=None, help="Target TLS hostname for Name Constraints")
    p_audit.add_argument("--custom-roots", default=None, help="Path to custom root bundle PEM")
    p_audit.add_argument("--sim-date", default="2026-12-08", help="Simulation date (YYYY-MM-DD)")
    p_audit.add_argument("--caa", nargs="*", default=None, help="Authorized CAA domain tags")

    p_leak = sub.add_parser("compromised-spki", help="Audit cross-owner compromised SPKI leakage")
    p_leak.add_argument("--spki", default=None, help="Specific SPKI SHA-256 (default: Oct 2026 eMudhra)")
    p_leak.add_argument("--custom-roots", default=None, help="Path to custom root bundle PEM")

    args = parser.parse_args()
    with BadHopEngine(args.db) as engine:
        if args.cmd == "audit":
            chain_pem = Path(args.chain).read_text(encoding="utf-8")
            custom_pem = (
                Path(args.custom_roots).read_text(encoding="utf-8") if args.custom_roots else None
            )
            result = engine.audit_chain(
                leaf_pem=chain_pem,
                hostname=args.hostname,
                custom_roots_pem=custom_pem,
                sim_date=args.sim_date,
                caa_domains=args.caa,
            )
            print(json.dumps(result, indent=2))
        elif args.cmd == "compromised-spki":
            custom_pem = (
                Path(args.custom_roots).read_text(encoding="utf-8") if args.custom_roots else None
            )
            result = engine.audit_compromised_spki(
                spki_sha256=args.spki,
                custom_roots_pem=custom_pem,
            )
            print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
