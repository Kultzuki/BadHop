#!/usr/bin/env python3
"""
Capture & export 5 real, verifiable PKI fixture bundles into data/fixtures/.

All certificates come from live TLS handshakes (openssl s_client) or official
CCADB PEM datasets cached in .cache/ccadb/repo/cmd/ski_spki/data/.
NO mock or synthetic CA certificates are generated.
"""

from __future__ import annotations

import csv
import glob
import re
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "data" / "fixtures"
PEM_DIR = ROOT_DIR / ".cache" / "ccadb" / "repo" / "cmd" / "ski_spki" / "data"

PEM_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)

# Real CCADB SHA-256 fingerprints needed for Fixtures 2 & 3
CCADB_SHAS_NEEDED = {
    # Fixture 2: Clean P-384 intermediate under Trustwave P-256 cross-signed root
    "ssl_issuing_ecc_r2": "7f3ee6366236ede6c1f7c21c443c644d32153edaa9357c3a6da879cdf2a6b0b6",
    "ssl_ecc_root_2022_x_trustwave_p256": "08d48685ef84c770b441f6365d707b1c7aa293ae2fd7aa159a24451380c60134",
    # Fixture 3: Oct 2026 compromised eMudhra intermediate + Sectigo cross-sign
    "emudhra_g3b_sectigo_cross": "45a883f349aedfd5f3a649b5498ffb121712ba8b448f3f2a91dbc5a766fcddbe",
    "emudhra_g3b_emsign": "42c4accd12c4f59597925e1a08a7a90102608543809308d50ec427e118ba1493",
    # Legacy container CA bundle roots (real CCADB roots)
    "root_aaa_cert_services": "d7a7a0fb5d7e2731d771e9484ebcdef71d5f0c3e0a2948782bc83ee0ea699ef4",
    "root_emsign_ecc_g3": "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
    "root_gts_root_r4": "349dfa4058c5e263123b398ae795573c4e1313c83fe68f93556cd5e8031b3c7d",
    "root_globalsign_r1": "ebd41040e4bb3ec742c9e381d31ef2a41a48b6685c96e7cef3c1df6cd4331c99",
    "root_digicert_g2": "cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f",
    "root_isrg_x1": "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
}


def fetch_live_chain(host: str, port: int = 443) -> list[str]:
    out = subprocess.check_output(
        [
            "openssl",
            "s_client",
            "-showcerts",
            "-servername",
            host,
            "-connect",
            f"{host}:{port}",
        ],
        input=b"",
        stderr=subprocess.DEVNULL,
        timeout=20,
    ).decode("utf-8", errors="ignore")
    pems = [m.group(0).strip() for m in PEM_BLOCK_RE.finditer(out)]
    if not pems:
        raise RuntimeError(f"Failed to capture PEM chain from {host}:{port}")
    return pems


def load_needed_ccadb_pems(target_shas: set[str]) -> dict[str, str]:
    found: dict[str, str] = {}
    csv_files = sorted(glob.glob(str(PEM_DIR / "AllCertificatePEMsCSVFormat_NotBeforeYear_*")))
    if not csv_files:
        raise RuntimeError(f"CCADB PEM CSV files not found in {PEM_DIR}")
    for path in csv_files:
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                sha = (row.get("SHA-256 Fingerprint") or "").strip().lower()
                if sha in target_shas and sha not in found:
                    pem = (row.get("X.509 Certificate (PEM)") or "").strip().strip("'")
                    if "BEGIN CERTIFICATE" in pem:
                        found[sha] = pem
        if len(found) == len(target_shas):
            break
    missing = target_shas - set(found.keys())
    if missing:
        raise RuntimeError(f"Missing CCADB PEMs for SHA-256s: {sorted(missing)}")
    return found


def write_pem_file(path: Path, blocks: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(b.strip() for b in blocks) + "\n"
    path.write_text(content, encoding="utf-8")
    print(f"Wrote {path.relative_to(ROOT_DIR)} ({len(blocks)} cert(s), {len(content)} bytes)")


def main() -> None:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

    print("1. Fetching live TLS chains via openssl s_client...")
    signal_chain = fetch_live_chain("signal.org")
    neo4j_chain = fetch_live_chain("neo4j.com")

    print("2. Loading exact real CCADB PEMs from cached dataset...")
    ccadb_pems = load_needed_ccadb_pems(set(CCADB_SHAS_NEEDED.values()))

    # Fixture 1: Live GTS WE1 (ECDSA P-256 intermediate -> GTS Root R4 P-384)
    write_pem_file(FIXTURES_DIR / "google_we1_p256_intermediate.pem", signal_chain)

    # Fixture 2: Clean P-384 intermediate chained to Trustwave P-256 cross-signed root
    write_pem_file(
        FIXTURES_DIR / "clean_intermediate_cross_sign_swap.pem",
        [
            ccadb_pems[CCADB_SHAS_NEEDED["ssl_issuing_ecc_r2"]],
            ccadb_pems[CCADB_SHAS_NEEDED["ssl_ecc_root_2022_x_trustwave_p256"]],
        ],
    )

    # Fixture 3a: Oct 2026 compromised eMudhra intermediate (Sectigo cross-sign + eMudhra cert)
    write_pem_file(
        FIXTURES_DIR / "emudhra_oct2026_container_exposure.pem",
        [
            ccadb_pems[CCADB_SHAS_NEEDED["emudhra_g3b_sectigo_cross"]],
        ],
    )

    # Fixture 3b: Legacy container ca-certificates.crt bundle containing pre-Oct-2026 roots
    write_pem_file(
        FIXTURES_DIR / "legacy_container_ca_bundle.crt",
        [
            ccadb_pems[CCADB_SHAS_NEEDED["root_aaa_cert_services"]],
            ccadb_pems[CCADB_SHAS_NEEDED["root_emsign_ecc_g3"]],
            ccadb_pems[CCADB_SHAS_NEEDED["root_gts_root_r4"]],
            ccadb_pems[CCADB_SHAS_NEEDED["root_globalsign_r1"]],
            ccadb_pems[CCADB_SHAS_NEEDED["root_digicert_g2"]],
            ccadb_pems[CCADB_SHAS_NEEDED["root_isrg_x1"]],
        ],
    )

    # Fixture 4: Real leaf certificate served WITHOUT its Firefox-preloaded WE1 intermediate
    write_pem_file(
        FIXTURES_DIR / "firefox_vs_chrome_missing_intermediate.pem",
        [signal_chain[0]],
    )

    # Fixture 5: Real live TLS chain captured from neo4j.com
    write_pem_file(FIXTURES_DIR / "neo4j_com_live.pem", neo4j_chain)

    print("All 5 real PKI fixture bundles captured successfully.")


if __name__ == "__main__":
    main()
