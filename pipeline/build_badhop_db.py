#!/usr/bin/env python3
"""
Build the BadHop Web PKI graph database from live official public datasets:
  - CCADB (crtsh/ccadb_data + CCADB CAA & Mozilla Included reports)
  - Mozilla Remote Settings Preloaded Intermediates
  - Mozilla OneCRL Revocations

Outputs:
  1. data/badhop.rl                       (Relate single-file graph database)
  2. web/public/data/badhop-graph.json.gz (Compact JSON seed for @relate/relate-wasm)
  3. data/stats.json                      (Verifiable summary counts)
"""

from __future__ import annotations

import argparse
import base64
import csv
import glob
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request
import warnings
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import relate
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, padding, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

ROOT_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT_DIR / ".cache" / "ccadb"
REPO_DIR = CACHE_DIR / "repo"

DATA_DIR = ROOT_DIR / "data"
RL_PATH = DATA_DIR / "badhop.rl"
STATS_PATH = DATA_DIR / "stats.json"
WASM_SEED_PATH = ROOT_DIR / "web" / "public" / "data" / "badhop-graph.json.gz"

CCADB_REPO_URL = "https://github.com/crtsh/ccadb_data.git"
CAA_CSV_URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCAAIdentifiersReportCSVV2"
MOZILLA_INCLUDED_URL = (
    "https://ccadb.my.salesforce-sites.com/mozilla/IncludedCACertificateReportPEMCSV"
)
CHROME_TLS_CSV_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=ChromeTLSServerAuthenticationCSV"
)
MICROSOFT_TLS_CSV_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=MicrosoftTLSServerAuthenticationCSV"
)
MOZILLA_TLS_CSV_URL = (
    "https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=MozillaTLSServerAuthenticationCSV"
)
MOZILLA_INTERMEDIATES_URL = (
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state"
    "/collections/intermediates/records"
)
MOZILLA_ONECRL_URL = (
    "https://firefox.settings.services.mozilla.com/v1/buckets/security-state"
    "/collections/onecrl/records"
)

# Reference cutoff for active/unexpired vs recently revoked (2025-2027)
ACTIVE_CUTOFF_ISO = "2026-12-08T00:00:00Z"
RECENT_CUTOFF_ISO = "2025-01-01T00:00:00Z"

EKU_NAMES: dict[str, str] = {
    ExtendedKeyUsageOID.SERVER_AUTH.dotted_string: "serverAuth",
    ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string: "clientAuth",
    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string: "codeSigning",
    ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string: "emailProtection",
    ExtendedKeyUsageOID.TIME_STAMPING.dotted_string: "timeStamping",
    ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string: "OCSPSigning",
    "1.3.6.1.4.1.311.10.3.3": "msSGC",
    "2.16.840.1.113730.4.1": "nsSGC",
    "1.3.6.1.4.1.311.10.3.12": "documentSigning",
    "1.3.6.1.5.5.7.3.36": "documentSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}

CURVE_NAMES: dict[str, str] = {
    "secp256r1": "P-256",
    "prime256v1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
}

# Oct 2026 compromised eMudhra intermediate CNs (Bug 2083382 & Sectigo cross-signs)
EMUDHRA_OCT2026_CNS = {
    "EM DV TLS CA - G2A",
    "EM OV TLS CA - G2A",
    "EM EV TLS CA - G2A",
    "EM DV TLS CA - G2B",
    "EM OV TLS CA - G2B",
    "EM EV TLS CA - G2B",
    "EM DV TLS CA - G2C",
    "EM OV TLS CA - G2C",
    "EM EV TLS CA - G2C",
    "EM DV TLS CA - G3A",
    "EM OV TLS CA - G3A",
    "EM EV TLS CA - G3A",
    "EM DV TLS CA - G3B",
    "EM OV TLS CA - G3B",
    "EM EV TLS CA - G3B",
    "EM DV TLS CA - G3C",
    "EM OV TLS CA - G3C",
    "EM EV TLS CA - G3C",
}


def download_file(url: str, dest: Path, refresh: bool = False) -> None:
    if dest.exists() and dest.stat().st_size > 0 and not refresh:
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {url} -> {dest.relative_to(ROOT_DIR)}")
    req = urllib.request.Request(url, headers={"User-Agent": "BadHop/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    dest.write_bytes(data)


def ensure_datasets(refresh: bool = False) -> dict[str, Path]:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    if not REPO_DIR.exists():
        print(f"Cloning {CCADB_REPO_URL} -> {REPO_DIR.relative_to(ROOT_DIR)}")
        subprocess.run(
            ["git", "clone", "--depth", "1", CCADB_REPO_URL, str(REPO_DIR)],
            check=True,
        )
    elif refresh:
        print(f"Refreshing {REPO_DIR.relative_to(ROOT_DIR)}")
        subprocess.run(["git", "-C", str(REPO_DIR), "pull", "--ff-only"], check=True)

    caa_path = CACHE_DIR / "AllCAAIdentifiersReportCSVV2.csv"
    moz_inc_path = CACHE_DIR / "mozilla_included.csv"
    chrome_tls_path = CACHE_DIR / "chrome_tls.csv"
    ms_tls_path = CACHE_DIR / "microsoft_tls.csv"
    moz_tls_path = CACHE_DIR / "mozilla_tls.csv"
    moz_int_path = CACHE_DIR / "mozilla_intermediates.json"
    moz_onecrl_path = CACHE_DIR / "mozilla_onecrl.json"

    download_file(CAA_CSV_URL, caa_path, refresh=refresh)
    download_file(MOZILLA_INCLUDED_URL, moz_inc_path, refresh=refresh)
    download_file(CHROME_TLS_CSV_URL, chrome_tls_path, refresh=refresh)
    download_file(MICROSOFT_TLS_CSV_URL, ms_tls_path, refresh=refresh)
    download_file(MOZILLA_TLS_CSV_URL, moz_tls_path, refresh=refresh)
    download_file(MOZILLA_INTERMEDIATES_URL, moz_int_path, refresh=refresh)
    download_file(MOZILLA_ONECRL_URL, moz_onecrl_path, refresh=refresh)

    return {
        "v5": REPO_DIR / "data" / "AllCertificateRecordsCSVFormatV5",
        "pem_dir": REPO_DIR / "cmd" / "ski_spki" / "data",
        "caa": caa_path,
        "mozilla_included": moz_inc_path,
        "chrome_tls": chrome_tls_path,
        "microsoft_tls": ms_tls_path,
        "mozilla_tls": moz_tls_path,
        "mozilla_intermediates": moz_int_path,
        "mozilla_onecrl": moz_onecrl_path,
    }


def load_mozilla_intermediates(path: Path) -> set[str]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    shas: set[str] = set()
    for rec in payload.get("data", []):
        der_hash = rec.get("derHash")
        if der_hash:
            try:
                shas.add(base64.b64decode(der_hash).hex().lower())
            except Exception:
                pass
    return shas


def load_mozilla_onecrl(
    path: Path,
) -> tuple[set[tuple[str, int]], set[tuple[str, str]], set[str], set[tuple[str, int]]]:
    """
    Returns:
      - issuer_serial_set: {(issuer_dn_sha256, serial_int)} for enabled OneCRL entries
      - subject_spki_set:  {(subject_dn_sha256, spki_sha256)} for enabled OneCRL entries
      - emudhra_spkis:     {spki_sha256} from Bug 2083382 entries
      - emudhra_iss_ser:   {(issuer_dn_sha256, serial_int)} from Bug 2083382 entries
    """
    payload = json.loads(path.read_text(encoding="utf-8"))
    issuer_serial_set: set[tuple[str, int]] = set()
    subject_spki_set: set[tuple[str, str]] = set()
    emudhra_spkis: set[str] = set()
    emudhra_iss_ser: set[tuple[str, int]] = set()

    for rec in payload.get("data", []):
        if not rec.get("enabled", True):
            continue
        is_bug_2083382 = "2083382" in str(rec.get("details", {}).get("bug", ""))

        if "issuerName" in rec and "serialNumber" in rec:
            try:
                issuer_der = base64.b64decode(rec["issuerName"])
                serial_bytes = base64.b64decode(rec["serialNumber"])
                issuer_hash = hashlib.sha256(issuer_der).hexdigest()
                serial_int = int.from_bytes(serial_bytes, "big")
                issuer_serial_set.add((issuer_hash, serial_int))
                if is_bug_2083382:
                    emudhra_iss_ser.add((issuer_hash, serial_int))
            except Exception:
                pass

        if "subject" in rec and "pubKeyHash" in rec:
            try:
                subj_der = base64.b64decode(rec["subject"])
                spki_hex = base64.b64decode(rec["pubKeyHash"]).hex().lower()
                subj_hash = hashlib.sha256(subj_der).hexdigest()
                subject_spki_set.add((subj_hash, spki_hex))
                if is_bug_2083382:
                    emudhra_spkis.add(spki_hex)
            except Exception:
                pass

    return issuer_serial_set, subject_spki_set, emudhra_spkis, emudhra_iss_ser


def _normalize_csv_date(raw: str) -> str | None:
    """Normalize CCADB date strings (YYYY.MM.DD, YYYY-MM-DD, M/D/YYYY) to YYYY-MM-DD."""
    s = raw.strip()
    if not s:
        return None
    s_dash = s.replace(".", "-")
    for fmt in ("%Y-%m-%d", "%m/%d/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(s_dash, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def load_mozilla_distrust_dates(
    path: Path,
    mozilla_tls_path: Path | None = None,
) -> dict[str, str]:
    distrust: dict[str, str] = {}
    for p in (path, mozilla_tls_path):
        if not p or not p.exists():
            continue
        with p.open(newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                dt = _normalize_csv_date(row.get("Distrust for TLS After Date") or "")
                sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
                if dt and sha and sha not in distrust:
                    distrust[sha] = dt
    return distrust


def load_chrome_distrust_dates(path: Path) -> dict[str, str]:
    """Load Chrome Root Store sct_not_after_sec constraints from ChromeTLSServerAuthenticationCSV."""
    distrust: dict[str, str] = {}
    if not path.exists():
        return distrust
    with path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
            raw_sec = (row.get("sct_not_after_sec") or "").strip()
            if sha and raw_sec:
                try:
                    dt = datetime.fromtimestamp(int(raw_sec), tz=timezone.utc).strftime("%Y-%m-%d")
                    distrust[sha] = dt
                except (ValueError, OverflowError, OSError):
                    pass
    return distrust


def load_microsoft_distrust_dates(path: Path) -> dict[str, str]:
    """Load Microsoft TLS distrust/NotBefore dates from MicrosoftTLSServerAuthenticationCSV."""
    distrust: dict[str, str] = {}
    if not path.exists():
        return distrust
    with path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
            if not sha:
                continue
            dis_dt = _normalize_csv_date(row.get("Microsoft Disabled Date") or "")
            nb_dt = _normalize_csv_date(row.get("Microsoft Not Before Date") or "")
            nb_ekus = (row.get("Microsoft Not Before EKU List") or "").strip()
            if dis_dt:
                distrust[sha] = dis_dt
            elif nb_dt and (not nb_ekus or "Server Authentication" in nb_ekus):
                distrust[sha] = nb_dt
    return distrust


def load_pem_index(pem_dir: Path) -> dict[str, str]:
    pems: dict[str, str] = {}
    for csv_path in sorted(
        glob.glob(str(pem_dir / "AllCertificatePEMsCSVFormat_NotBeforeYear_*"))
    ):
        with open(csv_path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
                pem = (row.get("X.509 Certificate (PEM)") or "").strip().strip("'")
                if sha and pem and "BEGIN CERTIFICATE" in pem:
                    pems[sha] = pem
    return pems


def extract_ou(name: x509.Name) -> str | None:
    attrs = name.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    if attrs and attrs[0].value:
        return str(attrs[0].value).strip()
    return None


def compute_display_name(cert_name_csv: str, subject_cn: str, subject_ou: str | None) -> str:
    """
    Prefer CCADB Certificate Name, falling back to Subject OU / Subject CN.
    When CCADB Certificate Name is a bare brand name like 'GlobalSign' and
    Subject OU carries the specific root name (e.g. 'GlobalSign ECC Root CA - R4'),
    use Subject OU so roots are unambiguous in CLI/UI.
    """
    base = cert_name_csv.strip() or subject_cn.strip()
    if subject_ou and base.lower() == "globalsign" and len(subject_ou) > len(base):
        return subject_ou
    return base or (subject_ou or "")


def extract_cn(name: x509.Name, fallback: str) -> str:
    for oid in (
        NameOID.COMMON_NAME,
        NameOID.ORGANIZATIONAL_UNIT_NAME,
        NameOID.ORGANIZATION_NAME,
    ):
        attrs = name.get_attributes_for_oid(oid)
        if attrs and attrs[0].value:
            return str(attrs[0].value).strip()
    return fallback.strip()


def parse_optional_date(row: dict[str, str], keys: tuple[str, ...]) -> str | None:
    for k in keys:
        val = (row.get(k) or "").strip()
        if val:
            return val.replace(".", "-")
    return None


def verify_signature(child: x509.Certificate, parent: x509.Certificate) -> bool:
    """Cryptographically verify child's signature using parent's public key."""
    # First check exact DER DN byte-for-byte match (already pre-filtered by sha256)
    if child.issuer.public_bytes() != parent.subject.public_bytes():
        return False

    # Fast path: cryptography's built-in RFC 5280 signature verifier
    try:
        child.verify_directly_issued_by(parent)
        return True
    except (InvalidSignature, ValueError):
        pass
    except Exception:
        pass

    # Fallback for edge-case signature algorithms (e.g., RSA-PSS / legacy)
    pub = parent.public_key()
    sig = child.signature
    tbs = child.tbs_certificate_bytes
    try:
        sig_hash = child.signature_hash_algorithm
    except Exception:
        sig_hash = None

    try:
        if isinstance(pub, rsa.RSAPublicKey):
            if sig_hash is None:
                return False
            oid_name = child.signature_algorithm_oid._name
            if "pss" in oid_name.lower() or "rsassapss" in oid_name.lower():
                params = child.signature_algorithm_parameters
                if isinstance(params, padding.PSS):
                    pub.verify(sig, tbs, params, sig_hash)
                    return True
                pub.verify(
                    sig,
                    tbs,
                    padding.PSS(
                        mgf=padding.MGF1(sig_hash),
                        salt_length=padding.PSS.AUTO,
                    ),
                    sig_hash,
                )
                return True
            pub.verify(sig, tbs, padding.PKCS1v15(), sig_hash)
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            if sig_hash is None:
                return False
            pub.verify(sig, tbs, ec.ECDSA(sig_hash))
            return True
        if isinstance(pub, ed25519.Ed25519PublicKey):
            pub.verify(sig, tbs)
            return True
        if isinstance(pub, ed448.Ed448PublicKey):
            pub.verify(sig, tbs)
            return True
    except (InvalidSignature, Exception):
        return False
    return False


def parse_certificates(
    v5_path: Path,
    pems: dict[str, str],
    firefox_preload_shas: set[str],
    onecrl_issuer_serial: set[tuple[str, int]],
    onecrl_subject_spki: set[tuple[str, str]],
    emudhra_onecrl_spkis: set[str],
    emudhra_onecrl_iss_ser: set[tuple[str, int]],
    mozilla_distrust_dates: dict[str, str],
    chrome_distrust_dates: dict[str, str] | None = None,
    ms_distrust_dates: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, x509.Certificate]]:
    """Parse real DER bytes for all active, unexpired, and recently revoked CAs."""
    chrome_distrust_dates = chrome_distrust_dates or {}
    ms_distrust_dates = ms_distrust_dates or {}
    # Deduplicate V5 rows by SHA-256 fingerprint (keep richest row if duplicated)
    rows_by_sha: dict[str, dict[str, str]] = {}
    with v5_path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
            if not sha or sha not in pems:
                continue
            existing = rows_by_sha.get(sha)
            if existing is None:
                rows_by_sha[sha] = row
            else:
                # Prefer Root record or Included status if duplicate SHA exists
                if (
                    row.get("Certificate Record Type") == "Root Certificate"
                    and existing.get("Certificate Record Type") != "Root Certificate"
                ):
                    rows_by_sha[sha] = row

    parsed_certs: list[dict[str, Any]] = []
    cert_objs: dict[str, x509.Certificate] = {}
    parse_errors = 0

    for sha, row in rows_by_sha.items():
        pem_str = pems[sha]
        try:
            cert = x509.load_pem_x509_certificate(pem_str.encode("ascii"))
        except Exception:
            parse_errors += 1
            continue

        der_bytes = cert.public_bytes(serialization.Encoding.DER)
        computed_sha256 = hashlib.sha256(der_bytes).hexdigest()

        not_before = cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        not_after = cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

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

        record_type = (
            "Root"
            if row.get("Certificate Record Type", "").strip() == "Root Certificate"
            else "Intermediate"
        )
        ca_owner = (row.get("CA Owner") or "").strip() or "Unknown"
        sub_ca_owner = (row.get("Subordinate CA Owner") or "").strip()
        cert_name_csv = (row.get("Certificate Name") or "").strip()
        parent_name_csv = (row.get("Parent Certificate Name") or "").strip()

        subject_cn = extract_cn(cert.subject, cert_name_csv)
        subject_ou = extract_ou(cert.subject)
        display_name = compute_display_name(cert_name_csv, subject_cn, subject_ou)
        issuer_cn = extract_cn(cert.issuer, parent_name_csv)
        serial_int = cert.serial_number
        serial_hex = format(serial_int, "x")

        # Mozilla OneCRL & Firefox preload checks
        in_firefox_preload = computed_sha256 in firefox_preload_shas
        in_mozilla_onecrl = (issuer_dn_hash, serial_int) in onecrl_issuer_serial or (
            subject_dn_hash,
            spki_sha256,
        ) in onecrl_subject_spki

        rev_status_csv = (row.get("Revocation Status") or "").strip()
        revoked_global = rev_status_csv in ("Revoked", "Parent Cert Revoked")
        chrome_revoked = (row.get("Chrome Status") or "").strip() == "Blocked"
        ms_status_csv = (row.get("Microsoft Status") or "").strip()
        windows_revoked = ms_status_csv in ("Disabled", "NotBefore")
        apple_revoked = (row.get("Apple Status") or "").strip() == "Blocked"
        # Do NOT conflate Mozilla-only OneCRL revocations into global revocation
        revoked = revoked_global
        if revoked_global:
            revocation_reason: str | None = rev_status_csv
        elif in_mozilla_onecrl:
            revocation_reason = "Mozilla OneCRL"
        elif ms_status_csv == "NotBefore":
            revocation_reason = "Microsoft NotBefore"
        else:
            revocation_reason = None

        # Exact Oct 2026 weak P-384 key compromise (Bug 2083382 SPKIs & their Sectigo cross-signs)
        emudhra_weak_key_compromised = (
            spki_sha256 in emudhra_onecrl_spkis
            or (issuer_dn_hash, serial_int) in emudhra_onecrl_iss_ser
        )

        # Broader Oct/Nov 2026 eMudhra / emSign incident & distrusted intermediates
        is_emudhra_oct2026 = emudhra_weak_key_compromised or (
            (revoked_global or in_mozilla_onecrl)
            and subject_cn in EMUDHRA_OCT2026_CNS
            and (
                "emudhra" in ca_owner.lower()
                or "emudhra" in sub_ca_owner.lower()
            )
        )

        # Trust bits for TLS serverAuth roots
        has_tls_root_trust = record_type == "Root" and (
            "Server Authentication" in (row.get("Trust Bits for Root Cert") or "")
            or (row.get("TLS Capable") or "").strip().lower() == "true"
        )
        trust_chrome = has_tls_root_trust and row.get("Chrome Status", "").strip() == "Included"
        trust_mozilla = has_tls_root_trust and row.get("Mozilla Status", "").strip() == "Included"
        trust_apple = has_tls_root_trust and row.get("Apple Status", "").strip() == "Included"
        trust_microsoft = (
            has_tls_root_trust and row.get("Microsoft Status", "").strip() == "Included"
        )

        # Selection filter: keep all unexpired, recently revoked (2025-2027),
        # trusted roots, Firefox preloaded intermediates, and Oct 2026 eMudhra certs.
        is_unexpired = not_after >= ACTIVE_CUTOFF_ISO
        is_recent_revoked = (
            revoked_global or in_mozilla_onecrl or chrome_revoked or windows_revoked or apple_revoked
        ) and not_after >= RECENT_CUTOFF_ISO
        is_recent_or_trusted_root = record_type == "Root" and (
            trust_chrome
            or trust_mozilla
            or trust_apple
            or trust_microsoft
            or not_after >= RECENT_CUTOFF_ISO
        )
        if not (
            is_unexpired
            or is_recent_revoked
            or is_recent_or_trusted_root
            or in_firefox_preload
            or is_emudhra_oct2026
        ):
            continue

        # Key metadata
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
        else:
            key_alg = "Other"

        is_p256_ca = key_alg == "ECDSA" and key_curve == "P-256"

        # RFC 5280 Extensions (guard against malformed unrelated extensions like empty SAN)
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
            except (x509.ExtensionNotFound, ValueError):
                pass

        # Distrust dates (from store-specific CCADB TLS reports + V5 fallback;
        # note: Apple publishes Blocked/Removed statuses rather than a distrust-date column in CCADB)
        chrome_distrust_after = chrome_distrust_dates.get(
            computed_sha256
        ) or parse_optional_date(row, ("Chrome Distrust After", "Chrome SCTNotAfter"))
        mozilla_distrust_after = mozilla_distrust_dates.get(
            computed_sha256
        ) or parse_optional_date(row, ("Distrust for TLS After Date", "Mozilla Distrust After"))
        apple_distrust_after = parse_optional_date(row, ("Apple Distrust After",))
        ms_distrust_after = ms_distrust_dates.get(
            computed_sha256
        ) or parse_optional_date(row, ("Microsoft Distrust After",))

        # Compact base64 DER SPKI only for Firefox-preloaded intermediates (zero raw PEM blobs)
        spki_der_b64 = (
            base64.b64encode(spki_der).decode("ascii") if in_firefox_preload else None
        )

        parsed_certs.append(
            {
                "sha256": computed_sha256,
                "spki_sha256": spki_sha256,
                "spki_der_b64": spki_der_b64,
                "subject_dn_hash": subject_dn_hash,
                "issuer_dn_hash": issuer_dn_hash,
                "display_name": display_name,
                "subject_cn": subject_cn,
                "issuer_cn": issuer_cn,
                "serial_hex": serial_hex,
                "ca_owner": ca_owner,
                "record_type": record_type,
                "key_alg": key_alg,
                "key_curve": key_curve,
                "key_bits": key_bits,
                "is_p256_ca": is_p256_ca,
                "not_before": not_before,
                "not_after": not_after,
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
                "trust_chrome": trust_chrome,
                "trust_mozilla": trust_mozilla,
                "trust_apple": trust_apple,
                "trust_microsoft": trust_microsoft,
                "chrome_distrust_after": chrome_distrust_after,
                "mozilla_distrust_after": mozilla_distrust_after,
                "apple_distrust_after": apple_distrust_after,
                "ms_distrust_after": ms_distrust_after,
                "revoked": revoked,
                "revoked_global": revoked_global,
                "chrome_revoked": chrome_revoked,
                "windows_revoked": windows_revoked,
                "apple_revoked": apple_revoked,
                "revocation_reason": revocation_reason,
                "in_mozilla_onecrl": in_mozilla_onecrl,
                "in_firefox_preload": in_firefox_preload,
                "is_emudhra_oct2026": is_emudhra_oct2026,
                "emudhra_weak_key_compromised": emudhra_weak_key_compromised,
            }
        )
        cert_objs[computed_sha256] = cert

    if parse_errors:
        print(f"Warning: skipped {parse_errors} unparseable PEM records")
    return parsed_certs, cert_objs


def build_verified_edges(
    certs: list[dict[str, Any]],
    cert_objs: dict[str, x509.Certificate],
) -> list[dict[str, str]]:
    """
    Build cryptographically verified (:CACert)-[:VERIFIED_SIGNED_BY {sig_alg}]->(:CACert) edges.
    Requires byte-for-byte DER IssuerDN == SubjectDN AND passing cryptographic signature check.
    Skips self-loops on roots per RFC 5280 §6.1.
    """
    by_subject_dn: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in certs:
        by_subject_dn[c["subject_dn_hash"]].append(c)

    edges: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()

    for child in certs:
        child_sha = child["sha256"]
        candidates = by_subject_dn.get(child["issuer_dn_hash"])
        if not candidates:
            continue

        child_obj = cert_objs[child_sha]
        sig_alg = child_obj.signature_algorithm_oid._name

        for parent in candidates:
            parent_sha = parent["sha256"]
            # Skip self-loops on roots (RFC 5280 §6.1)
            if parent_sha == child_sha:
                continue
            if (child_sha, parent_sha) in seen_pairs:
                continue
            parent_obj = cert_objs[parent_sha]
            if verify_signature(child_obj, parent_obj):
                seen_pairs.add((child_sha, parent_sha))
                edges.append(
                    {
                        "child": child_sha,
                        "parent": parent_sha,
                        "sig_alg": sig_alg,
                    }
                )

    return edges


def load_caa_mappings(
    caa_path: Path, certs: list[dict[str, Any]]
) -> tuple[list[str], list[tuple[str, str]]]:
    """
    Link CA Owners to CAA domains using Subject Key Identifier (Hex) from
    AllCAAIdentifiersReportCSVV2 matched against parsed certificate SKIs.
    """
    ski_to_owners: dict[str, set[str]] = defaultdict(set)
    cn_to_owners: dict[str, set[str]] = defaultdict(set)
    for c in certs:
        if c["ski_hex"]:
            ski_to_owners[c["ski_hex"]].add(c["ca_owner"])
        if c["subject_cn"]:
            cn_to_owners[c["subject_cn"].lower()].add(c["ca_owner"])

    domains_set: set[str] = set()
    owner_domain_pairs: set[tuple[str, str]] = set()

    with caa_path.open(newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            ski = (row.get("Subject Key Identifier (Hex)") or "").strip().replace(":", "").lower()
            ic_name = (row.get("Intermediate Certificate") or "").strip().lower()
            raw_doms = (row.get("Recognized CAA Domains") or "").strip()
            if not raw_doms:
                continue
            doms = [
                d.strip().lower()
                for d in raw_doms.replace(";", ",").split(",")
                if d.strip()
            ]
            owners = ski_to_owners.get(ski) or cn_to_owners.get(ic_name)
            if not owners:
                continue
            for d in doms:
                domains_set.add(d)
                for o in owners:
                    owner_domain_pairs.add((o, d))

    return sorted(domains_set), sorted(owner_domain_pairs)


def build_spkis(certs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    spkis: dict[str, dict[str, Any]] = {}
    for c in certs:
        spki_id = c["spki_sha256"]
        if spki_id not in spkis:
            spkis[spki_id] = {
                "spki_sha256": spki_id,
                "subject_dn_hash": c["subject_dn_hash"],
                "subject_cn": c["subject_cn"],
                "key_alg": c["key_alg"],
                "key_curve": c["key_curve"],
                "key_bits": c["key_bits"],
                "is_p256_ca": c["is_p256_ca"],
            }
    return list(spkis.values())


def batched(items: list[Any], size: int = 500):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def write_relate_db(
    rl_path: Path,
    certs: list[dict[str, Any]],
    spkis: list[dict[str, Any]],
    owners: list[str],
    caa_domains: list[str],
    signed_by_edges: list[dict[str, str]],
    caa_edges: list[tuple[str, str]],
) -> None:
    rl_path.parent.mkdir(parents=True, exist_ok=True)
    # Keep the .rl suffix so Relate opens it in single-file mode (not directory mode)
    tmp_path = rl_path.with_name(f".{rl_path.stem}.tmp.rl")
    if tmp_path.exists():
        tmp_path.unlink()

    db = relate.connect(str(tmp_path))
    committed = False
    try:
        # Indexes
        for idx_cypher in [
            "CREATE INDEX idx_cacert_sha256 FOR (c:CACert) ON (c.sha256)",
            "CREATE INDEX idx_cacert_spki FOR (c:CACert) ON (c.spki_sha256)",
            "CREATE INDEX idx_spki_sha256 FOR (s:SPKI) ON (s.spki_sha256)",
            "CREATE INDEX idx_caowner_name FOR (o:CAOwner) ON (o.name)",
            "CREATE INDEX idx_caadomain_domain FOR (d:CAADomain) ON (d.domain)",
        ]:
            db.execute(idx_cypher)

        # (:CAOwner)
        for batch in batched([{"name": o} for o in owners], 500):
            db.execute("UNWIND $rows AS r CREATE (:CAOwner {name: r.name})", {"rows": batch})

        # (:CAADomain)
        for batch in batched([{"domain": d} for d in caa_domains], 500):
            db.execute(
                "UNWIND $rows AS r CREATE (:CAADomain {domain: r.domain})",
                {"rows": batch},
            )

        # (:SPKI)
        for batch in batched(spkis, 500):
            db.execute(
                """
                UNWIND $rows AS r
                CREATE (:SPKI {
                    spki_sha256: r.spki_sha256,
                    subject_dn_hash: r.subject_dn_hash,
                    subject_cn: r.subject_cn,
                    key_alg: r.key_alg,
                    key_curve: r.key_curve,
                    key_bits: r.key_bits,
                    is_p256_ca: r.is_p256_ca
                })
                """,
                {"rows": batch},
            )

        # (:CACert)
        for batch in batched(certs, 250):
            db.execute(
                """
                UNWIND $rows AS r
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
                })
                """,
                {"rows": batch},
            )

        # (:CACert)-[:HAS_SPKI]->(:SPKI)
        has_spki_rows = [
            {"sha256": c["sha256"], "spki_sha256": c["spki_sha256"]} for c in certs
        ]
        for batch in batched(has_spki_rows, 500):
            db.execute(
                """
                UNWIND $rows AS r
                MATCH (c:CACert {sha256: r.sha256})
                MATCH (s:SPKI {spki_sha256: r.spki_sha256})
                CREATE (c)-[:HAS_SPKI]->(s)
                """,
                {"rows": batch},
            )

        # (:CACert)-[:OWNED_BY]->(:CAOwner)
        owned_by_rows = [{"sha256": c["sha256"], "owner": c["ca_owner"]} for c in certs]
        for batch in batched(owned_by_rows, 500):
            db.execute(
                """
                UNWIND $rows AS r
                MATCH (c:CACert {sha256: r.sha256})
                MATCH (o:CAOwner {name: r.owner})
                CREATE (c)-[:OWNED_BY]->(o)
                """,
                {"rows": batch},
            )

        # (:CAOwner)-[:AUTHORIZED_FOR_CAA]->(:CAADomain)
        caa_rows = [{"owner": o, "domain": d} for o, d in caa_edges]
        for batch in batched(caa_rows, 500):
            db.execute(
                """
                UNWIND $rows AS r
                MATCH (o:CAOwner {name: r.owner})
                MATCH (d:CAADomain {domain: r.domain})
                CREATE (o)-[:AUTHORIZED_FOR_CAA]->(d)
                """,
                {"rows": batch},
            )

        # (:CACert)-[:VERIFIED_SIGNED_BY {sig_alg}]->(:CACert)
        for batch in batched(signed_by_edges, 500):
            db.execute(
                """
                UNWIND $rows AS r
                MATCH (child:CACert {sha256: r.child})
                MATCH (parent:CACert {sha256: r.parent})
                CREATE (child)-[:VERIFIED_SIGNED_BY {sig_alg: r.sig_alg}]->(parent)
                """,
                {"rows": batch},
            )

        db.commit()
        committed = True
    finally:
        db.close()
        if committed:
            os.replace(tmp_path, rl_path)
        elif tmp_path.exists():
            tmp_path.unlink()


def write_wasm_seed(
    seed_path: Path,
    certs: list[dict[str, Any]],
    spkis: list[dict[str, Any]],
    owners: list[str],
    caa_domains: list[str],
    signed_by_edges: list[dict[str, str]],
    caa_edges: list[tuple[str, str]],
) -> None:
    seed_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "certs": certs,
        "spkis": spkis,
        "owners": owners,
        "caa_domains": caa_domains,
        "edges": {
            "signed_by": [[e["child"], e["parent"], e["sig_alg"]] for e in signed_by_edges],
            "authorized_for_caa": [[o, d] for o, d in caa_edges],
        },
    }
    raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    tmp_path = seed_path.with_suffix(seed_path.suffix + ".tmp")
    try:
        with gzip.open(tmp_path, "wb", compresslevel=9) as gz:
            gz.write(raw_json)
        os.replace(tmp_path, seed_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def verify_and_collect_stats(rl_path: Path, seed_path: Path) -> dict[str, Any]:
    db = relate.connect(str(rl_path), read_only=True)
    try:
        def scalar(cypher: str) -> Any:
            rows = list(db.execute(cypher))
            return list(rows[0].values())[0] if rows else 0

        cacert_count = scalar("MATCH (c:CACert) RETURN count(c)")
        spki_count = scalar("MATCH (s:SPKI) RETURN count(s)")
        ca_owner_count = scalar("MATCH (o:CAOwner) RETURN count(o)")
        caa_domain_count = scalar("MATCH (d:CAADomain) RETURN count(d)")
        verified_signed_by_count = scalar(
            "MATCH ()-[r:VERIFIED_SIGNED_BY]->() RETURN count(r)"
        )
        has_spki_count = scalar("MATCH ()-[r:HAS_SPKI]->() RETURN count(r)")
        owned_by_count = scalar("MATCH ()-[r:OWNED_BY]->() RETURN count(r)")
        authorized_for_caa_count = scalar(
            "MATCH ()-[r:AUTHORIZED_FOR_CAA]->() RETURN count(r)"
        )

        # P-256 Roots (trusted in at least one store) & all P-256 Roots
        p256_roots_rows = list(
            db.execute(
                """
                MATCH (c:CACert)
                WHERE c.record_type = 'Root' AND c.is_p256_ca = true
                RETURN c.display_name AS name, c.subject_cn AS cn, c.ca_owner AS owner, c.sha256 AS sha,
                       c.trust_chrome AS chrome, c.trust_mozilla AS moz,
                       c.trust_apple AS apple, c.trust_microsoft AS ms
                ORDER BY c.display_name
                """
            )
        )
        p256_trusted_roots = [
            r
            for r in p256_roots_rows
            if r["chrome"] or r["moz"] or r["apple"] or r["ms"]
        ]

        # P-256 Intermediates (total vs active unexpired non-revoked TLS-capable)
        p256_intermediates_count = scalar(
            """
            MATCH (c:CACert)
            WHERE c.record_type = 'Intermediate' AND c.is_p256_ca = true
            RETURN count(c)
            """
        )
        active_unexpired_tls_p256_intermediates = scalar(
            f"""
            MATCH (c:CACert)
            WHERE c.record_type = 'Intermediate' AND c.is_p256_ca = true
              AND c.revoked = false
              AND c.not_after >= '{ACTIVE_CUTOFF_ISO}'
              AND ('serverAuth' IN c.ekus OR size(c.ekus) = 0)
            RETURN count(c)
            """
        )
        p256_gts_rows = list(
            db.execute(
                """
                MATCH (c:CACert)
                WHERE c.record_type = 'Intermediate' AND c.is_p256_ca = true
                  AND c.ca_owner CONTAINS 'Google'
                RETURN c.subject_cn AS cn, c.not_after AS not_after, c.revoked AS revoked
                ORDER BY c.subject_cn
                """
            )
        )

        # Cross-signed SPKIs (>= 2 CACert nodes) and cross-owner SPKIs (>= 2 CAOwner issuers)
        cross_signed_spkis_count = scalar(
            """
            MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)
            WITH s, count(DISTINCT c) AS cert_cnt
            WHERE cert_cnt >= 2
            RETURN count(s)
            """
        )
        cross_owner_spkis_count = scalar(
            """
            MATCH (c:CACert)-[:HAS_SPKI]->(s:SPKI)
            MATCH (c)-[:OWNED_BY]->(o:CAOwner)
            WITH s, count(DISTINCT o) AS owner_cnt
            WHERE owner_cnt >= 2
            RETURN count(s)
            """
        )

        # Oct 2026 eMudhra / Sectigo compromise
        emudhra_rows = list(
            db.execute(
                """
                MATCH (c:CACert)
                WHERE c.is_emudhra_oct2026 = true
                RETURN c.display_name AS name, c.ca_owner AS owner, c.issuer_cn AS issuer,
                       c.revoked AS revoked, c.in_mozilla_onecrl AS onecrl,
                       c.emudhra_weak_key_compromised AS weak_key
                ORDER BY c.ca_owner, c.display_name
                """
            )
        )
        emudhra_weak_key_count = sum(1 for r in emudhra_rows if r["weak_key"])
        emudhra_weak_key_sectigo_count = sum(
            1
            for r in emudhra_rows
            if r["weak_key"] and "sectigo" in (r["owner"] or "").lower()
        )
        emudhra_sectigo_count = sum(
            1 for r in emudhra_rows if "sectigo" in (r["owner"] or "").lower()
        )
        emudhra_onecrl_count = sum(1 for r in emudhra_rows if r["onecrl"])

        mozilla_onecrl_flagged_count = scalar(
            "MATCH (c:CACert) WHERE c.in_mozilla_onecrl = true RETURN count(c)"
        )
        firefox_preloaded_count = scalar(
            "MATCH (c:CACert) WHERE c.in_firefox_preload = true RETURN count(c)"
        )

        stats = {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "active_cutoff_utc": ACTIVE_CUTOFF_ISO,
            "nodes": {
                "CACert": cacert_count,
                "SPKI": spki_count,
                "CAOwner": ca_owner_count,
                "CAADomain": caa_domain_count,
            },
            "edges": {
                "VERIFIED_SIGNED_BY": verified_signed_by_count,
                "HAS_SPKI": has_spki_count,
                "OWNED_BY": owned_by_count,
                "AUTHORIZED_FOR_CAA": authorized_for_caa_count,
            },
            "p256": {
                "roots_total": len(p256_roots_rows),
                "roots_trusted_any_store": len(p256_trusted_roots),
                "trusted_root_names": [
                    f"{r['name']} ({r['owner']})" for r in p256_trusted_roots
                ],
                "intermediates_total": p256_intermediates_count,
                "active_unexpired_tls_p256_intermediates": active_unexpired_tls_p256_intermediates,
                "google_trust_services_p256_intermediates": [
                    r["cn"] for r in p256_gts_rows
                ],
            },
            "cross_signing": {
                "spkis_with_ge_2_certs": cross_signed_spkis_count,
                "spkis_with_ge_2_owners": cross_owner_spkis_count,
            },
            "incidents_and_mozilla": {
                "emudhra_weak_key_compromised_total": emudhra_weak_key_count,
                "emudhra_weak_key_compromised_sectigo_cross_signs": emudhra_weak_key_sectigo_count,
                "emudhra_oct2026_certs_total": len(emudhra_rows),
                "emudhra_oct2026_sectigo_cross_signs": emudhra_sectigo_count,
                "emudhra_oct2026_in_onecrl": emudhra_onecrl_count,
                "mozilla_onecrl_flagged_total": mozilla_onecrl_flagged_count,
                "firefox_preloaded_intermediates_total": firefox_preloaded_count,
            },
            "artifacts": {
                "badhop_rl_bytes": rl_path.stat().st_size,
                "badhop_rl_mb": round(rl_path.stat().st_size / (1024 * 1024), 2),
                "badhop_graph_json_gz_bytes": seed_path.stat().st_size,
                "badhop_graph_json_gz_mb": round(
                    seed_path.stat().st_size / (1024 * 1024), 2
                ),
            },
        }
        return stats
    finally:
        db.close()


def print_report(stats: dict[str, Any]) -> None:
    print("\n" + "=" * 72)
    print("BADHOP GRAPH BUILD VERIFICATION REPORT")
    print("=" * 72)
    n = stats["nodes"]
    e = stats["edges"]
    a = stats["artifacts"]
    print(f"Nodes : CACert={n['CACert']:,}  SPKI={n['SPKI']:,}  CAOwner={n['CAOwner']:,}  CAADomain={n['CAADomain']:,}")
    print(f"Edges : VERIFIED_SIGNED_BY={e['VERIFIED_SIGNED_BY']:,}  HAS_SPKI={e['HAS_SPKI']:,}  OWNED_BY={e['OWNED_BY']:,}  AUTHORIZED_FOR_CAA={e['AUTHORIZED_FOR_CAA']:,}")
    print(f"Sizes : data/badhop.rl = {a['badhop_rl_mb']:.2f} MB ({a['badhop_rl_bytes']:,} bytes)")
    print(f"        web/public/data/badhop-graph.json.gz = {a['badhop_graph_json_gz_mb']:.2f} MB ({a['badhop_graph_json_gz_bytes']:,} bytes)")

    p = stats["p256"]
    print(f"\nP-256 Roots (all={p['roots_total']}, trusted in >=1 store={p['roots_trusted_any_store']}):")
    for name in p["trusted_root_names"]:
        print(f"  - {name}")
    print(
        f"P-256 Intermediates: total={p['intermediates_total']:,}, "
        f"active_unexpired_tls={p['active_unexpired_tls_p256_intermediates']:,}"
    )
    print(f"  Google Trust Services P-256 intermediates ({len(p['google_trust_services_p256_intermediates'])}): {', '.join(p['google_trust_services_p256_intermediates'][:12])}")

    cs = stats["cross_signing"]
    print(f"\nCross-Signed SPKIs: >=2 CACerts = {cs['spkis_with_ge_2_certs']:,}, >=2 CAOwners = {cs['spkis_with_ge_2_owners']:,}")

    inc = stats["incidents_and_mozilla"]
    print(f"\nOct 2026 eMudhra/Sectigo Incident:")
    print(f"  Weak-key compromised (Bug 2083382): {inc['emudhra_weak_key_compromised_total']:,} ({inc['emudhra_weak_key_compromised_sectigo_cross_signs']:,} Sectigo cross-signs)")
    print(f"  Broader Oct 2026 eMudhra distrust : {inc['emudhra_oct2026_certs_total']:,} ({inc['emudhra_oct2026_sectigo_cross_signs']:,} Sectigo cross-signs)")
    print(f"  Flagged certs in Mozilla OneCRL   : {inc['emudhra_oct2026_in_onecrl']:,}")
    print(f"Mozilla Endpoints:")
    print(f"  Total OneCRL-flagged CACerts   : {inc['mozilla_onecrl_flagged_total']:,}")
    print(f"  Total Firefox preloaded CAs    : {inc['firefox_preloaded_intermediates_total']:,}")
    print("=" * 72 + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build BadHop PKI graph database.")
    parser.add_argument(
        "--refresh",
        action="store_true",
        help="Re-download / git pull cached CCADB and Mozilla datasets.",
    )
    args = parser.parse_args()

    t0 = time.time()
    paths = ensure_datasets(refresh=args.refresh)

    print("Loading Mozilla Remote Settings & distrust metadata...")
    firefox_preload_shas = load_mozilla_intermediates(paths["mozilla_intermediates"])
    (
        onecrl_issuer_serial,
        onecrl_subject_spki,
        emudhra_onecrl_spkis,
        emudhra_onecrl_iss_ser,
    ) = load_mozilla_onecrl(paths["mozilla_onecrl"])
    mozilla_distrust_dates = load_mozilla_distrust_dates(
        paths["mozilla_included"], paths["mozilla_tls"]
    )
    chrome_distrust_dates = load_chrome_distrust_dates(paths["chrome_tls"])
    ms_distrust_dates = load_microsoft_distrust_dates(paths["microsoft_tls"])
    print(
        f"  Loaded distrust dates: Chrome={len(chrome_distrust_dates)}, "
        f"Mozilla={len(mozilla_distrust_dates)}, Microsoft={len(ms_distrust_dates)}"
    )

    print("Loading CCADB PEM index...")
    pems = load_pem_index(paths["pem_dir"])
    print(f"  Loaded {len(pems):,} PEM certificates from yearly CCADB files.")
    if not pems:
        raise RuntimeError(
            f"No PEM certificates found in {paths['pem_dir']}. Aborting to avoid overwriting {RL_PATH}."
        )

    print("Parsing DER certificates with cryptography...")
    certs, cert_objs = parse_certificates(
        paths["v5"],
        pems,
        firefox_preload_shas,
        onecrl_issuer_serial,
        onecrl_subject_spki,
        emudhra_onecrl_spkis,
        emudhra_onecrl_iss_ser,
        mozilla_distrust_dates,
        chrome_distrust_dates=chrome_distrust_dates,
        ms_distrust_dates=ms_distrust_dates,
    )
    print(f"  Parsed {len(certs):,} active/unexpired/recent CA certificates.")
    if not certs:
        raise RuntimeError(
            f"0 certificates parsed from {paths['v5']}. Aborting to avoid overwriting {RL_PATH}."
        )

    print("Verifying cryptographic signatures for :VERIFIED_SIGNED_BY edges...")
    t_sig = time.time()
    signed_by_edges = build_verified_edges(certs, cert_objs)
    print(
        f"  Verified {len(signed_by_edges):,} cryptographic issuer edges in {time.time() - t_sig:.1f}s."
    )

    spkis = build_spkis(certs)
    owners = sorted({c["ca_owner"] for c in certs})
    caa_domains, caa_edges = load_caa_mappings(paths["caa"], certs)
    print(
        f"  Built {len(spkis):,} SPKIs, {len(owners):,} CAOwners, "
        f"{len(caa_domains):,} CAADomains ({len(caa_edges):,} AUTHORIZED_FOR_CAA edges)."
    )

    print(f"Writing Relate database -> {RL_PATH.relative_to(ROOT_DIR)}")
    t_db = time.time()
    write_relate_db(
        RL_PATH, certs, spkis, owners, caa_domains, signed_by_edges, caa_edges
    )
    print(f"  Wrote {RL_PATH.relative_to(ROOT_DIR)} in {time.time() - t_db:.1f}s.")

    print(f"Writing WASM JSON seed -> {WASM_SEED_PATH.relative_to(ROOT_DIR)}")
    write_wasm_seed(
        WASM_SEED_PATH, certs, spkis, owners, caa_domains, signed_by_edges, caa_edges
    )

    print("Running verification queries against data/badhop.rl...")
    stats = verify_and_collect_stats(RL_PATH, WASM_SEED_PATH)
    STATS_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATS_PATH.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")

    print_report(stats)
    print(f"Done in {time.time() - t0:.1f}s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
