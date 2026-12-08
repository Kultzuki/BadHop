#!/usr/bin/env python3
"""
BadHop CLI — Deterministic Web PKI Graph Analyzer powered by Relate (data/badhop.rl).

Subcommands:
  - badhop audit        Audit a PEM certificate chain (Mode A + Mode B)
  - badhop live         Perform a live TLS handshake and audit the server-sent chain
  - badhop blast-radius Global P-256 & Oct 2026 eMudhra SPKI leakage blast radius
  - badhop bundle-audit Offline audit of a Linux/Docker/IoT CA root bundle
  - badhop mcp          Start the BadHop stdio MCP server
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cli.badhop_engine import (
    CHROME_P256_CA_DISTRUST_DATE,
    DEFAULT_DB_PATH,
    POLICY_PROJECTION_BASELINE,
    BadHopEngine,
    PemInputError,
    WINDOWS_P256_ROOT_REMOVAL_DATE,
    parse_iso_utc,
    parse_pem_cert,
    sim_date_iso,
    sim_date_ymd,
    split_pem_blocks_strict,
)

BASELINE_POLICY_DATE_ISO = POLICY_PROJECTION_BASELINE.strftime("%Y-%m-%dT%H:%M:%SZ")

STORE_LABELS: dict[str, str] = {
    "chrome_edge": "Chrome / Edge",
    "windows_schannel": "Windows Schannel",
    "firefox": "Firefox (NSS + Preload)",
    "apple": "Apple (macOS / iOS)",
    "custom_bundle": "Custom CA Bundle",
}


# ---------------------------------------------------------------------------
# Shared domain helpers (used by both CLI and MCP server)
# ---------------------------------------------------------------------------


def parse_caa_arg(caa_values: list[str] | str | None) -> list[str]:
    """Parse comma-separated or list-based CAA domain arguments."""
    if not caa_values:
        return []
    if isinstance(caa_values, str):
        caa_values = [caa_values]
    out: list[str] = []
    for item in caa_values:
        for part in item.split(","):
            cleaned = part.strip().lower()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def parse_host_port(target: str, default_port: int = 443) -> tuple[str, int]:
    """Parse 'hostname', 'hostname:port', 'ipv6', or '[ipv6]:port' with strict validation."""
    t = target.strip()
    if t.startswith("https://"):
        t = t[len("https://") :]
    elif t.startswith("http://"):
        t = t[len("http://") :]
    for sep in ("/", "?", "#"):
        if sep in t:
            t = t.split(sep, 1)[0]
    if not t:
        raise ValueError("Empty target host.")

    host: str
    port: int = default_port

    if t.startswith("["):
        end_idx = t.find("]")
        if end_idx == -1:
            raise ValueError(f"Unclosed IPv6 bracket in target '{target}'.")
        host = t[1:end_idx]
        rest = t[end_idx + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Invalid port separator in target '{target}'.")
            port_s = rest[1:]
            if not port_s.isdigit():
                raise ValueError(f"Invalid port '{port_s}' in target '{target}'.")
            port = int(port_s)
    else:
        # Check if bare IPv4 or IPv6 literal first
        is_bare_ip = False
        try:
            ipaddress.ip_address(t)
            is_bare_ip = True
        except ValueError:
            is_bare_ip = False

        if is_bare_ip:
            host = t
        elif ":" in t:
            if t.count(":") > 1:
                raise ValueError(
                    f"Invalid IPv6 or host:port target '{target}'. Wrap IPv6 with port as '[ipv6]:port'."
                )
            host, port_s = t.rsplit(":", 1)
            if not port_s.isdigit():
                raise ValueError(f"Invalid port '{port_s}' in target '{target}'.")
            port = int(port_s)
        else:
            host = t

    if not host or host.startswith("-") or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid hostname '{host}'.")
    if not (1 <= port <= 65535):
        raise ValueError(f"Port {port} out of valid range (1-65535).")
    return host, port


def _format_utc_date(iso_str: str | None) -> str | None:
    """Format an ISO-8601 UTC timestamp as e.g. 'Jan 27, 2027'."""
    if not iso_str:
        return None
    try:
        dt = parse_iso_utc(iso_str)
        return f"{dt.strftime('%b')} {dt.day}, {dt.year}"
    except Exception:
        return iso_str[:10]


def compute_policy_projection(audit_result: dict[str, Any], sim_date: str) -> dict[str, Any]:
    """
    Determine whether the future-date simulation used Policy Projection
    (evaluating CA chain survival assuming normal 90-day leaf auto-renewal).
    """
    sim_dt = parse_iso_utc(sim_date)
    sim_ymd = sim_date_ymd(sim_date)
    baseline_dt = parse_iso_utc(BASELINE_POLICY_DATE_ISO)
    leaf = audit_result.get("leaf") or {}
    nb_s = leaf.get("not_before")
    na_s = leaf.get("not_after")
    leaf_exp_fmt = _format_utc_date(na_s) or (na_s[:10] if na_s else "unknown")

    leaf_expired_by_sim = bool(na_s and sim_dt > parse_iso_utc(na_s))
    if nb_s and na_s and not leaf.get("is_ca") and leaf_expired_by_sim:
        nb = parse_iso_utc(nb_s)
        na = parse_iso_utc(na_s)
        if audit_result.get("is_policy_projection", nb <= baseline_dt <= na):
            return {
                "active": True,
                "mode": "POLICY_PROJECTION_90D_LEAF_RENEWAL",
                "sim_date": sim_ymd,
                "baseline_date": BASELINE_POLICY_DATE_ISO[:10],
                "leaf_not_after": na_s,
                "leaf_not_after_display": leaf_exp_fmt,
                "leaf_would_expire_before_sim_date": True,
                "explanation": (
                    f"Policy projection for {sim_ymd}. The observed certificate expires {leaf_exp_fmt}. "
                    "This projection assumes renewal under the same CA chain."
                ),
            }

    return {
        "active": False,
        "mode": "STRICT_POINT_IN_TIME",
        "sim_date": sim_ymd,
        "baseline_date": BASELINE_POLICY_DATE_ISO[:10],
        "leaf_not_after": na_s,
        "leaf_not_after_display": leaf_exp_fmt,
        "leaf_would_expire_before_sim_date": leaf_expired_by_sim,
        "explanation": (
            f"Strict point-in-time evaluation on {sim_ymd} (Current cert expires {leaf_exp_fmt}; "
            f"leaf certificate validity window enforced directly)."
        ),
    }


def build_plain_english_verdict(
    result: dict[str, Any],
    proj: dict[str, Any],
) -> dict[str, str | None]:
    """Build accurate plain-English headline, summary, and optional Windows note for CLI output."""
    leaf = result["leaf"]
    stores = result["stores"]
    host = result.get("hostname") or leaf.get("subject_cn") or "This website"
    leaf_expiry = proj.get("leaf_not_after_display") or _format_utc_date(leaf.get("not_after")) or "unknown"
    expiry = parse_iso_utc(leaf["not_after"]) if leaf.get("not_after") else None

    chrome_st = stores.get("chrome_edge") or {}
    win_st = stores.get("windows_schannel") or {}
    if result.get("overall_verdict") == "FAIL":
        if chrome_st.get("reason_code") == "CHROME_MAR2027_P256_CA_DISTRUST":
            authority = chrome_st.get("failing_cert") or "a CA in the observed chain"
            windows_note = None
            if win_st.get("verdict") == "PASS" and win_st.get("selected_path"):
                root = win_st["selected_path"][-1]["display_name"]
                windows_note = f"The Windows path found in this check ends at {root} and passes the February 23, 2027 P-256 root policy."
            if expiry and expiry < parse_iso_utc(CHROME_P256_CA_DISTRUST_DATE):
                return {
                    "headline": "Renewal Warning: Chain Fails Mar 15, 2027 Policy",
                    "summary": (
                        f"{host}'s observed certificate expires {leaf_expiry}. Its chain uses a P-256 CA ({authority}). "
                        "If the renewal still chains through a P-256 CA, Chrome and Edge would reject that chain starting March 15, 2027."
                    ),
                    "windows_note": windows_note,
                    "style": "bold yellow",
                }
            return {
                "headline": "Observed Chain Fails Mar 15, 2027 Policy",
                "summary": (
                    f"{host}'s observed certificate expires {leaf_expiry}. Chrome and Edge would reject "
                    f"this chain under the March 15, 2027 policy because {authority} uses P-256."
                ),
                "windows_note": windows_note,
                "style": "bold red",
            }
        if win_st.get("reason_code") == "WINDOWS_FEB2027_P256_ROOT_REMOVAL":
            root = win_st.get("failing_cert") or "a P-256 root"
            if expiry and expiry < parse_iso_utc(WINDOWS_P256_ROOT_REMOVAL_DATE):
                return {
                    "headline": "Renewal Warning: Chain Fails Feb 23, 2027 Policy",
                    "summary": (
                        f"{host}'s observed certificate expires {leaf_expiry}. If the renewal still chains to "
                        f"the P-256 root {root}, Windows would reject that path starting February 23, 2027."
                    ),
                    "windows_note": None,
                    "style": "bold yellow",
                }
            return {
                "headline": "Observed Chain Fails Feb 23, 2027 Policy",
                "summary": (
                    f"{host}'s observed certificate expires {leaf_expiry}. Windows would reject this path under "
                    f"the February 23, 2027 policy because its trust anchor ({root}) uses P-256."
                ),
                "windows_note": None,
                "style": "bold red",
            }

    return {"headline": None, "summary": None, "windows_note": None, "style": None}


def fetch_live_tls_chain(
    hostname: str,
    port: int = 443,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """
    Perform a live TLS handshake against hostname:port without verification and
    return the full server-sent certificate chain (leaf + intermediates) as PEM.
    Uses Python 3.13's ssl.SSLSocket.get_unverified_chain() with an OpenSSL fallback.
    """
    pem_certs: list[str] = []
    tls_version: str | None = None
    cipher_name: str | None = None
    method = "python_ssl"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()
                cinfo = ssock.cipher()
                cipher_name = cinfo[0] if cinfo else None

                if hasattr(ssock, "get_unverified_chain"):
                    chain_der = ssock.get_unverified_chain() or []
                    for der_bytes in chain_der:
                        pem_certs.append(ssl.DER_cert_to_PEM_cert(der_bytes))
                else:
                    peer_der = ssock.getpeercert(binary_form=True)
                    if peer_der:
                        pem_certs.append(ssl.DER_cert_to_PEM_cert(peer_der))
    except Exception as exc:
        # Fallback to openssl s_client if Python ssl failed or lacked chain support
        pem_certs = _fetch_chain_via_openssl(hostname, port, timeout)
        if not pem_certs:
            raise RuntimeError(f"TLS handshake to {hostname}:{port} failed: {exc}") from exc
        method = "openssl_s_client"

    # If Python < 3.13 only returned leaf, attempt OpenSSL fallback to capture intermediates
    if len(pem_certs) <= 1 and not hasattr(ssl.SSLSocket, "get_unverified_chain"):
        openssl_certs = _fetch_chain_via_openssl(hostname, port, timeout)
        if len(openssl_certs) > len(pem_certs):
            pem_certs = openssl_certs
            method = "openssl_s_client"

    if not pem_certs:
        raise RuntimeError(f"No certificates returned by {hostname}:{port}.")

    return {
        "hostname": hostname,
        "port": port,
        "tls_version": tls_version,
        "cipher": cipher_name,
        "method": method,
        "chain_length": len(pem_certs),
        "pem_chain": "\n".join(pem_certs),
    }


def _fetch_chain_via_openssl(hostname: str, port: int, timeout: float) -> list[str]:
    """Fallback: fetch server-sent certificate chain via `openssl s_client -showcerts`."""
    if not hostname or hostname.startswith("-") or any(ch.isspace() for ch in hostname):
        return []
    is_ip = False
    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    connect_arg = f"[{hostname}]:{port}" if ":" in hostname else f"{hostname}:{port}"
    cmd = ["openssl", "s_client", "-showcerts"]
    if not is_ip:
        cmd.extend(["-servername", hostname])
    cmd.extend(["-connect", connect_arg])

    try:
        proc = subprocess.run(
            cmd,
            input=b"",
            capture_output=True,
            timeout=timeout,
            check=False,
        )
        stdout = proc.stdout.decode("utf-8", errors="replace")
        blocks, errors = split_pem_blocks_strict(stdout)
        return [] if errors else blocks
    except Exception:
        return []


def run_blast_radius_query(engine: BadHopEngine, sim_date: str = "2027-03-15") -> dict[str, Any]:
    """
    Run Cypher queries against data/badhop.rl summarizing:
      1. Global P-256 roots (total, store-trusted, Chrome/Windows impact)
      2. Affected active P-256 intermediates grouped by CA Owner on sim_date
      3. Oct 2026 eMudhra cross-owner SPKI leakage (Sectigo cross-signs)
    """
    sim_iso = sim_date_iso(sim_date)
    sim_ymd = sim_date_ymd(sim_date)

    # 1. Global P-256 roots
    root_rows = engine.db.execute(
        """
        MATCH (r:CACert)
        WHERE r.record_type = 'Root' AND r.is_p256_ca = true
        RETURN r.sha256 AS sha256,
               r.display_name AS display_name,
               r.ca_owner AS ca_owner,
               r.trust_chrome AS trust_chrome,
               r.trust_microsoft AS trust_microsoft,
               r.trust_mozilla AS trust_mozilla,
               r.trust_apple AS trust_apple,
               r.not_after AS not_after,
               r.revoked AS revoked
        ORDER BY r.ca_owner, r.display_name
        """
    ).fetchall()
    p256_roots = [dict(r) for r in root_rows]
    trusted_p256_roots = [
        r
        for r in p256_roots
        if r["trust_chrome"] or r["trust_microsoft"] or r["trust_mozilla"] or r["trust_apple"]
    ]

    # 2. Affected active P-256 intermediates by CA Owner (unexpired on sim_date, not revoked)
    inter_rows = engine.db.execute(
        """
        MATCH (c:CACert)
        WHERE c.record_type = 'Intermediate'
          AND c.is_p256_ca = true
          AND c.revoked = false
          AND c.in_mozilla_onecrl = false
          AND c.not_before <= $sim_iso
          AND c.not_after >= $sim_iso
        RETURN c.ca_owner AS ca_owner,
               c.display_name AS display_name,
               c.sha256 AS sha256,
               c.not_after AS not_after,
               c.ekus AS ekus
        ORDER BY c.ca_owner, c.display_name
        """,
        {"sim_iso": sim_iso},
    ).fetchall()

    by_owner: dict[str, dict[str, Any]] = {}
    total_active_tls_p256 = 0
    for r in inter_rows:
        ekus = list(r["ekus"] or [])
        if ekus and "serverAuth" not in ekus and "anyExtendedKeyUsage" not in ekus:
            continue
        total_active_tls_p256 += 1
        owner = r["ca_owner"] or "Unknown"
        if owner not in by_owner:
            by_owner[owner] = {
                "ca_owner": owner,
                "active_p256_intermediates": 0,
                "sample_names": [],
            }
        by_owner[owner]["active_p256_intermediates"] += 1
        name = r["display_name"]
        if name and name not in by_owner[owner]["sample_names"] and len(by_owner[owner]["sample_names"]) < 6:
            by_owner[owner]["sample_names"].append(name)

    affected_by_owner = sorted(
        by_owner.values(),
        key=lambda x: (-x["active_p256_intermediates"], x["ca_owner"]),
    )

    # Total P-256 intermediates in graph (including expired/revoked)
    total_p256_inter_row = engine.db.execute(
        "MATCH (c:CACert) WHERE c.record_type = 'Intermediate' AND c.is_p256_ca = true RETURN count(c) AS cnt"
    ).fetchone()
    total_p256_intermediates_all = int(total_p256_inter_row["cnt"]) if total_p256_inter_row else 0

    # 3. Oct 2026 eMudhra cross-owner SPKI leakage
    emudhra_leak = engine.audit_compromised_spki()

    return {
        "brand": "BadHop",
        "sim_date": sim_ymd,
        "chrome_p256_ca_distrust_active": sim_ymd >= CHROME_P256_CA_DISTRUST_DATE,
        "windows_p256_root_removal_active": sim_ymd >= WINDOWS_P256_ROOT_REMOVAL_DATE,
        "p256_roots": {
            "total": len(p256_roots),
            "trusted_any_store": len(trusted_p256_roots),
            "trusted_chrome": sum(1 for r in p256_roots if r["trust_chrome"]),
            "trusted_microsoft": sum(1 for r in p256_roots if r["trust_microsoft"]),
            "trusted_mozilla": sum(1 for r in p256_roots if r["trust_mozilla"]),
            "trusted_apple": sum(1 for r in p256_roots if r["trust_apple"]),
            "roots": trusted_p256_roots,
        },
        "p256_intermediates": {
            "total_in_ccadb": total_p256_intermediates_all,
            "active_tls_on_sim_date": total_active_tls_p256,
            "affected_ca_owners_count": len(affected_by_owner),
            "by_ca_owner": affected_by_owner,
        },
        "emudhra_oct2026_spki_leakage": {
            "total_cross_owner_compromised_spkis": emudhra_leak["total_cross_owner_compromised_spkis"],
            "leaked_spkis": emudhra_leak["leaked_spkis"],
        },
    }


def run_bundle_audit(
    engine: BadHopEngine,
    bundle_pem: str,
    sim_date: str = "2027-03-15",
) -> dict[str, Any]:
    """
    Audit a Linux/Docker/IoT CA root bundle offline for:
      1. Compromised Oct 2026 eMudhra / Sectigo cross-owner SPKI trust paths
      2. ECDSA P-256 roots in the bundle (and their Chrome/Windows distrust status)
      3. Revoked / OneCRL / distrusted roots present in the bundle
    """
    sim_ymd = sim_date_ymd(sim_date)
    blocks, pem_warnings = split_pem_blocks_strict(bundle_pem)

    parsed_roots: list[dict[str, Any]] = []
    p256_roots: list[dict[str, Any]] = []
    revoked_or_distrusted_roots: list[dict[str, Any]] = []
    parse_errors = len(pem_warnings)

    for blk in blocks:
        try:
            pc = parse_pem_cert(blk, role="Root")
        except Exception:
            parse_errors += 1
            continue
        meta = pc.meta
        db_cert = engine.get_cert_by_sha256(meta["sha256"])
        if db_cert:
            owner = db_cert["ca_owner"]
            display_name = db_cert["display_name"]
            trust_chrome = db_cert["trust_chrome"]
            trust_ms = db_cert["trust_microsoft"]
            trust_moz = db_cert["trust_mozilla"]
            trust_apple = db_cert["trust_apple"]
            revoked = db_cert["revoked"]
            chrome_revoked = bool(db_cert.get("chrome_revoked", False))
            windows_revoked = bool(db_cert.get("windows_revoked", False))
            apple_revoked = bool(db_cert.get("apple_revoked", False))
            onecrl = db_cert["in_mozilla_onecrl"]
            chrome_da = db_cert["chrome_distrust_after"]
            ms_da = db_cert["ms_distrust_after"]
            moz_da = db_cert.get("mozilla_distrust_after")
            apple_da = db_cert.get("apple_distrust_after")
            in_ccadb = True
        else:
            owner = meta["ca_owner"]
            display_name = meta["display_name"]
            trust_chrome = trust_ms = trust_moz = trust_apple = False
            revoked = onecrl = False
            chrome_revoked = windows_revoked = apple_revoked = False
            chrome_da = ms_da = moz_da = apple_da = None
            in_ccadb = False

        entry = {
            "sha256": meta["sha256"],
            "spki_sha256": meta["spki_sha256"],
            "display_name": display_name,
            "ca_owner": owner,
            "key_alg": meta["key_alg"],
            "key_curve": meta["key_curve"],
            "key_bits": meta["key_bits"],
            "is_p256_ca": bool(meta["is_p256_ca"]),
            "not_after": meta["not_after"],
            "in_ccadb": in_ccadb,
            "trust_chrome": trust_chrome,
            "trust_microsoft": trust_ms,
            "trust_mozilla": trust_moz,
            "trust_apple": trust_apple,
            "revoked": revoked,
            "chrome_revoked": chrome_revoked,
            "windows_revoked": windows_revoked,
            "apple_revoked": apple_revoked,
            "in_mozilla_onecrl": onecrl,
            "chrome_distrust_after": chrome_da,
            "ms_distrust_after": ms_da,
            "mozilla_distrust_after": moz_da,
            "apple_distrust_after": apple_da,
        }
        parsed_roots.append(entry)

        if entry["is_p256_ca"]:
            p256_roots.append(entry)

        if (
            revoked
            or chrome_revoked
            or windows_revoked
            or apple_revoked
            or onecrl
            or (chrome_da and sim_ymd >= sim_date_ymd(chrome_da))
            or (ms_da and sim_ymd >= sim_date_ymd(ms_da))
            or (moz_da and sim_ymd >= sim_date_ymd(moz_da))
            or (apple_da and sim_ymd >= sim_date_ymd(apple_da))
        ):
            revoked_or_distrusted_roots.append(entry)

    # Fail-closed when zero usable certificates were parsed
    if len(parsed_roots) == 0:
        return {
            "brand": "BadHop",
            "sim_date": sim_ymd,
            "verdict": "INVALID_BUNDLE",
            "total_certificates_in_bundle": 0,
            "parse_errors": parse_errors if parse_errors > 0 else 1,
            "emudhra_oct2026_exposure": {
                "exposed": False,
                "exposed_chain_count": 0,
                "total_cross_owner_compromised_spkis": 0,
                "exposed_chains": [],
            },
            "p256_roots_in_bundle": {
                "count": 0,
                "chrome_distrust_date": CHROME_P256_CA_DISTRUST_DATE,
                "windows_removal_date": WINDOWS_P256_ROOT_REMOVAL_DATE,
                "roots": [],
            },
            "revoked_or_distrusted_roots": {
                "count": 0,
                "roots": [],
            },
        }

    # Check Oct 2026 eMudhra / Sectigo cross-owner compromised SPKI exposure (date-aware!)
    leak_report = engine.audit_compromised_spki(
        custom_roots_pem=bundle_pem,
        sim_date=sim_date,
    )

    exposed = bool(leak_report["custom_bundle_exposed"])
    has_p256 = bool(p256_roots)
    has_revoked = bool(revoked_or_distrusted_roots)

    if exposed:
        risk_verdict = "CRITICAL_EXPOSURE"
    elif parse_errors > 0:
        risk_verdict = "INCOMPLETE_AUDIT"
    elif has_revoked:
        risk_verdict = "HIGH_RISK_DISTRUSTED_ROOTS"
    elif has_p256:
        risk_verdict = "WARN_P256_ROOTS_PRESENT"
    else:
        risk_verdict = "CLEAN"

    return {
        "brand": "BadHop",
        "sim_date": sim_ymd,
        "verdict": risk_verdict,
        "total_certificates_in_bundle": len(parsed_roots),
        "parse_errors": parse_errors,
        "pem_parse_warnings": pem_warnings,
        "emudhra_oct2026_exposure": {
            "exposed": exposed,
            "exposed_chain_count": leak_report["exposed_chain_count"],
            "total_cross_owner_compromised_spkis": leak_report["total_cross_owner_compromised_spkis"],
            "exposed_chains": leak_report["exposed_chains"],
        },
        "p256_roots_in_bundle": {
            "count": len(p256_roots),
            "chrome_distrust_date": CHROME_P256_CA_DISTRUST_DATE,
            "windows_removal_date": WINDOWS_P256_ROOT_REMOVAL_DATE,
            "roots": p256_roots,
        },
        "revoked_or_distrusted_roots": {
            "count": len(revoked_or_distrusted_roots),
            "roots": revoked_or_distrusted_roots,
        },
    }


# ---------------------------------------------------------------------------
# Rich Terminal Rendering
# ---------------------------------------------------------------------------


def _verdict_style(verdict: str) -> str:
    if verdict in ("PASS", "CLEAN"):
        return "bold green"
    if verdict.startswith("WARN"):
        return "bold yellow"
    if verdict == "SKIPPED":
        return "dim"
    return "bold red"


def render_audit_report(
    console: Console,
    result: dict[str, Any],
    live_info: dict[str, Any] | None = None,
) -> None:
    """Render a clean colorized BadHop audit report using Rich."""
    verdict = result["overall_verdict"]
    sim_date = result["sim_date"]
    leaf = result["leaf"]
    proj = result.get("policy_projection") or compute_policy_projection(result, sim_date)

    # Header panel
    header = Text()
    header.append("BadHop ", style="bold cyan")
    header.append("Web PKI Graph Audit  •  ", style="bold white")
    header.append(f"Verdict: {verdict}", style=_verdict_style(verdict))
    header.append(f"\nSimulation Date: ", style="dim")
    header.append(sim_date, style="bold white")
    if result.get("hostname"):
        header.append("  •  Target Host: ", style="dim")
        header.append(str(result["hostname"]), style="bold white")
    if live_info:
        header.append(
            f"\nLive TLS Handshake: {live_info['hostname']}:{live_info['port']} "
            f"({live_info.get('tls_version') or 'TLS'}, {live_info.get('cipher') or 'unknown cipher'}, "
            f"{live_info['chain_length']} cert(s) sent)",
            style="cyan",
        )

    leaf_key = f"{leaf['key_alg']} {leaf['key_curve'] or str(leaf['key_bits']) + '-bit'}"
    leaf_expiry = _format_utc_date(leaf.get("not_after")) or leaf["not_after"][:10]
    header.append(f"\nLeaf: ", style="dim")
    header.append(f"{leaf['subject_cn']}", style="bold")
    header.append(f"  |  Issuer: {leaf['issuer_cn']}  |  Key: {leaf_key}", style="white")
    if leaf.get("is_p256_key"):
        header.append(" (P-256 leaf keys remain ALLOWED on 2027-03-15)", style="green")
    header.append(f"\nCurrent cert expires {leaf_expiry}", style="bold white")
    header.append(f"  (Valid: {leaf['not_before'][:10]} → {leaf['not_after'][:10]})", style="dim")
    if leaf.get("aki_serial_pinned"):
        header.append(
            f"  •  AKI serial pinned (0x{leaf.get('aki_serial_hex')})",
            style="bold yellow",
        )
    if live_info:
        header.append(
            "\nReflects the chain served to this TLS connection; CDNs can serve different chains to different clients.",
            style="dim italic",
        )

    console.print(Panel(header, border_style="cyan", box=box.ROUNDED))

    # Plain-English Verdict Summary (distinguishing Renewal Warning vs Active Cert Blocked)
    plain = build_plain_english_verdict(result, proj)
    if plain["headline"] and plain["summary"]:
        v_lines = [
            f"[{plain['style']}]{plain['headline']}[/{plain['style']}]",
            plain["summary"],
        ]
        if plain.get("windows_note"):
            v_lines.append(f"[dim]{plain['windows_note']}[/dim]")
        console.print(
            Panel(
                "\n".join(v_lines),
                border_style="yellow" if plain["style"] == "bold yellow" else "red",
                box=box.ROUNDED,
            )
        )

    # Explicit Policy Projection callout
    if proj.get("active"):
        console.print(
            Panel(
                f"[bold yellow]Policy Projection[/bold yellow] — {proj['explanation']}",
                border_style="yellow",
                box=box.ROUNDED,
            )
        )

    # Mode A: Store Matrix Table
    table = Table(
        title="Mode A — Strict Client-View Simulation",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
        header_style="bold cyan",
    )
    table.add_column("Trust Store", style="bold")
    table.add_column("Verdict", justify="center")
    table.add_column("Reason / Failing Hop")
    table.add_column("Selected Path")

    for profile, st in result["stores"].items():
        label = STORE_LABELS.get(profile, profile)
        v = st["verdict"]
        v_text = Text(v, style=_verdict_style(v))
        if v == "PASS":
            reason = st["reason_code"]
            if st.get("used_firefox_preload"):
                reason = "[yellow]OK_VIA_FIREFOX_PRELOAD (masked missing intermediate!)[/yellow]"
            elif profile == "windows_schannel" and sim_date >= WINDOWS_P256_ROOT_REMOVAL_DATE:
                reason = (
                    f"{st['reason_code']}\n"
                    "[dim]Not directly hit by Windows' announced Feb 23, 2027 P-256 root removal "
                    "(no P-256 root in this chain).[/dim]"
                )
        elif v == "SKIPPED":
            reason = "[dim]No --bundle provided[/dim]"
        else:
            hop = st.get("failing_cert") or "unknown"
            reason = f"[red]{st['reason_code']}[/red]\n[dim]{hop}: {st['reason_detail']}[/dim]"

        hops = st.get("selected_path") or []
        if hops and isinstance(hops[0], dict):
            path_parts = []
            for h in hops:
                tag = ""
                if h.get("is_p256_ca"):
                    tag = " [red][P-256 CA][/red]"
                elif h.get("in_firefox_preload") and st.get("used_firefox_preload") and h.get("record_type") == "Intermediate":
                    tag = " [yellow][FF Preload][/yellow]"
                path_parts.append(f"{h['display_name']}{tag}")
            path_str = " → ".join(path_parts)
        else:
            path_str = "[dim]—[/dim]"

        table.add_row(label, v_text, reason, path_str)

    console.print(table)

    # Mode B: Remediation Discovery
    rem = result.get("remediation")
    if rem:
        r_verdict = rem["verdict"]
        r_style = "bold yellow" if r_verdict == "CHAIN_SWAP_POSSIBLE" else "bold red"
        rem_lines = [
            f"[{r_style}]{r_verdict}[/{r_style}]"
            + (f" ({rem.get('reason_code') or rem.get('subtype')})" if (rem.get("reason_code") or rem.get("subtype")) else ""),
            "",
            rem.get("explanation", ""),
        ]

        alts = rem.get("alternate_cross_certs") or []
        if alts:
            rem_lines.append("")
            rem_lines.append("[bold cyan]Alternate Cross-Certificate(s) in CCADB:[/bold cyan]")
            for alt in alts[:3]:
                fixed = ", ".join(alt.get("stores_fixed", []))
                rem_lines.append(
                    f"  • [bold]{alt['display_name']}[/bold] issued by {alt['issuer_cn']} "
                    f"({alt['ca_owner']}, {alt['key_alg']} {alt.get('key_curve') or ''}) "
                    f"sha256:{alt['sha256'][:16]}..."
                    + (f"  → fixes: [green]{fixed}[/green]" if fixed else "")
                )

        caa = rem.get("caa_migration")
        if caa:
            rem_lines.append("")
            caa_status = caa.get("status", "")
            caa_style = "bold green" if caa_status == "ZERO_DNS_CHANGE_MIGRATION" else "bold yellow"
            rem_lines.append(f"[bold cyan]CAA Migration Readiness:[/bold cyan] [{caa_style}]{caa_status}[/{caa_style}]")
            if caa.get("explanation"):
                rem_lines.append(f"  {caa['explanation']}")
            opts = caa.get("authorized_clean_intermediates") or []
            for opt in opts[:5]:
                k = f"{opt['key_alg']} {opt.get('key_curve') or str(opt.get('key_bits')) + '-bit'}"
                rem_lines.append(
                    f"  • [green]{opt['display_name']}[/green] ({opt['ca_owner']}, {k}) "
                    f"→ {opt['root_name']} [dim][CAA: {opt['caa_domain']}][/dim]"
                )
            recs = caa.get("recommended_alternatives") or []
            if recs and not opts:
                rem_lines.append("  [dim]Recommended clean CAA alternatives:[/dim]")
                for rec in recs[:4]:
                    k = f"{rec['key_alg']} {rec.get('key_curve') or str(rec.get('key_bits')) + '-bit'}"
                    rem_lines.append(
                        f"    • [cyan]{rec['caa_domain']}[/cyan] — {rec['display_name']} ({rec['ca_owner']}, {k})"
                    )

        console.print(
            Panel(
                "\n".join(rem_lines),
                title="Mode B — Remediation Discovery & CAA Migration Readiness",
                border_style="yellow" if r_verdict == "CHAIN_SWAP_POSSIBLE" else "red",
                box=box.ROUNDED,
            )
        )


def render_blast_radius(console: Console, data: dict[str, Any]) -> None:
    """Render global blast-radius report with Rich."""
    sim_date = data["sim_date"]
    pr = data["p256_roots"]
    pi = data["p256_intermediates"]
    em = data["emudhra_oct2026_spki_leakage"]

    summary = Text()
    summary.append("BadHop ", style="bold cyan")
    summary.append(f"Global Web PKI Blast Radius  •  Date: {sim_date}\n", style="bold white")
    summary.append(
        f"• P-256 Roots: {pr['trusted_any_store']} store-trusted ({pr['total']} total in CCADB)  "
        f"[Chrome: {pr['trusted_chrome']} | Windows: {pr['trusted_microsoft']} | "
        f"Mozilla: {pr['trusted_mozilla']} | Apple: {pr['trusted_apple']}]\n",
        style="white",
    )
    summary.append(
        f"• Active Unexpired TLS P-256 Intermediates on {sim_date}: "
        f"{pi['active_tls_on_sim_date']} across {pi['affected_ca_owners_count']} CA Owners "
        f"({pi['total_in_ccadb']} total in CCADB)\n",
        style="yellow",
    )
    summary.append(
        f"• Oct 2026 eMudhra Cross-Owner Compromised SPKIs: "
        f"{em['total_cross_owner_compromised_spkis']} SPKI(s) cross-signed across CA Owners",
        style="red",
    )
    console.print(Panel(summary, border_style="cyan", box=box.ROUNDED))

    # P-256 Roots table
    rt = Table(title="Store-Trusted ECDSA P-256 Roots", box=box.SIMPLE_HEAVY, header_style="bold cyan")
    rt.add_column("Root Certificate", style="bold")
    rt.add_column("CA Owner")
    rt.add_column("Chrome", justify="center")
    rt.add_column("Windows", justify="center")
    rt.add_column("Mozilla", justify="center")
    rt.add_column("Apple", justify="center")
    rt.add_column("NotAfter")

    for r in pr["roots"]:
        rt.add_row(
            r["display_name"],
            r["ca_owner"],
            "[red]YES[/red]" if r["trust_chrome"] else "[dim]no[/dim]",
            "[red]YES[/red]" if r["trust_microsoft"] else "[dim]no[/dim]",
            "[yellow]YES[/yellow]" if r["trust_mozilla"] else "[dim]no[/dim]",
            "[yellow]YES[/yellow]" if r["trust_apple"] else "[dim]no[/dim]",
            (r["not_after"] or "")[:10],
        )
    console.print(rt)

    # Top CA Owners with active P-256 intermediates
    it = Table(
        title=f"Active TLS P-256 Intermediates by CA Owner (Unexpired on {sim_date})",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
    )
    it.add_column("CA Owner", style="bold")
    it.add_column("Active P-256 Intermediates", justify="right", style="bold yellow")
    it.add_column("Sample Intermediates")

    for row in pi["by_ca_owner"][:15]:
        it.add_row(
            row["ca_owner"],
            str(row["active_p256_intermediates"]),
            ", ".join(row["sample_names"]),
        )
    console.print(it)

    # Oct 2026 eMudhra cross-owner SPKI leakage
    et = Table(
        title="Oct 2026 eMudhra Cross-Owner Compromised SPKI Leakage",
        box=box.SIMPLE_HEAVY,
        header_style="bold red",
    )
    et.add_column("SPKI Subject", style="bold")
    et.add_column("SPKI SHA-256")
    et.add_column("CA Owners Sharing SPKI")
    et.add_column("Certs / OneCRL")

    for spki in em["leaked_spkis"]:
        certs = spki["certificates"]
        onecrl_cnt = sum(1 for c in certs if c["in_mozilla_onecrl"])
        et.add_row(
            spki["subject_cn"],
            spki["spki_sha256"][:16] + "...",
            ", ".join(spki["owners"]),
            f"{len(certs)} certs ({onecrl_cnt} in OneCRL)",
        )
    console.print(et)


def render_bundle_audit(console: Console, data: dict[str, Any], bundle_path: str) -> None:
    """Render offline CA bundle audit report with Rich."""
    verdict = data["verdict"]
    exp = data["emudhra_oct2026_exposure"]
    p256 = data["p256_roots_in_bundle"]
    rev = data["revoked_or_distrusted_roots"]

    header = Text()
    header.append("BadHop ", style="bold cyan")
    header.append("Offline CA Bundle Audit  •  ", style="bold white")
    header.append(f"Verdict: {verdict}\n", style=_verdict_style(verdict))
    header.append(f"Bundle: {bundle_path}  ({data['total_certificates_in_bundle']} certificates parsed)\n", style="white")
    header.append(
        f"• Oct 2026 eMudhra/Sectigo Compromised SPKI Paths Trusted: "
        f"{exp['exposed_chain_count']}\n",
        style="bold red" if exp["exposed"] else "green",
    )
    header.append(
        f"• ECDSA P-256 Roots in Bundle: {p256['count']}\n",
        style="yellow" if p256["count"] else "green",
    )
    header.append(
        f"• Revoked / OneCRL / Distrusted Roots: {rev['count']}",
        style="red" if rev["count"] else "green",
    )
    console.print(Panel(header, border_style="red" if exp["exposed"] else "cyan", box=box.ROUNDED))

    if exp["exposed_chains"]:
        et = Table(
            title="Compromised Oct 2026 eMudhra / Sectigo Trust Paths Exposed by Bundle",
            box=box.SIMPLE_HEAVY,
            header_style="bold red",
        )
        et.add_column("Compromised Cert", style="bold")
        et.add_column("CA Owner")
        et.add_column("Trusted Root in Bundle", style="bold red")
        et.add_column("SPKI SHA-256")
        for ch in exp["exposed_chains"]:
            et.add_row(
                ch["subject_cn"],
                ch["ca_owner"],
                ch["trusted_bundle_root"],
                ch["spki_sha256"][:16] + "...",
            )
        console.print(et)

    if p256["roots"]:
        pt = Table(
            title="ECDSA P-256 Roots Found in Bundle",
            box=box.SIMPLE_HEAVY,
            header_style="bold yellow",
        )
        pt.add_column("Root Name", style="bold")
        pt.add_column("CA Owner")
        pt.add_column("NotAfter")
        pt.add_column("Chrome / Windows Status")
        for r in p256["roots"]:
            status_parts = []
            if r["trust_chrome"]:
                status_parts.append(f"Chrome distrusts {CHROME_P256_CA_DISTRUST_DATE}")
            if r["trust_microsoft"]:
                status_parts.append(f"Windows removes {WINDOWS_P256_ROOT_REMOVAL_DATE}")
            pt.add_row(
                r["display_name"],
                r["ca_owner"],
                (r["not_after"] or "")[:10],
                "; ".join(status_parts) or "P-256 Root",
            )
        console.print(pt)


# ---------------------------------------------------------------------------
# CLI Argument Parser & Entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="badhop",
        description="BadHop — Deterministic Web PKI Graph Analyzer, CLI, and MCP Server powered by Relate.",
    )
    parser.add_argument(
        "--db",
        default=None,
        help=f"Path to Relate PKI database (default: $BADHOP_DB_PATH or {DEFAULT_DB_PATH})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. badhop audit
    p_audit = sub.add_parser("audit", help="Audit a PEM certificate chain (Mode A + Mode B)")
    p_audit.add_argument("--pem", required=True, help="Path to PEM file (leaf + server-sent intermediates)")
    p_audit.add_argument("--host", default=None, help="Target TLS hostname for RFC 5280 Name Constraints")
    p_audit.add_argument("--date", default="2027-03-15", help="Simulation date YYYY-MM-DD (default: 2027-03-15)")
    p_audit.add_argument("--bundle", default=None, help="Path to custom CA root bundle PEM")
    p_audit.add_argument("--caa", default=None, help="Comma-separated authorized DNS CAA domains (e.g. pki.goog,letsencrypt.org)")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Emit raw structured JSON")

    # 2. badhop live
    p_live = sub.add_parser("live", help="Live TLS handshake + Mode A/Mode B audit against data/badhop.rl")
    p_live.add_argument("target", help="Target hostname or hostname:port (default port 443)")
    p_live.add_argument("--date", default="2027-03-15", help="Simulation date YYYY-MM-DD (default: 2027-03-15)")
    p_live.add_argument("--bundle", default=None, help="Path to custom CA root bundle PEM")
    p_live.add_argument("--caa", default=None, help="Comma-separated authorized DNS CAA domains")
    p_live.add_argument("--timeout", type=float, default=10.0, help="TLS connect timeout in seconds")
    p_live.add_argument("--json", action="store_true", dest="as_json", help="Emit raw structured JSON")

    # 3. badhop blast-radius
    p_blast = sub.add_parser(
        "blast-radius",
        help="Global P-256 roots, affected intermediates by CA Owner, and Oct 2026 eMudhra SPKI leakage",
    )
    p_blast.add_argument("--date", default="2027-03-15", help="Simulation date YYYY-MM-DD (default: 2027-03-15)")
    p_blast.add_argument("--json", action="store_true", dest="as_json", help="Emit raw structured JSON")

    # 4. badhop bundle-audit
    p_bundle = sub.add_parser(
        "bundle-audit",
        help="Offline audit of a Linux/Docker/IoT CA root bundle for eMudhra/Sectigo exposure & P-256 roots",
    )
    p_bundle.add_argument("--bundle", required=True, help="Path to ca-certificates.crt PEM bundle")
    p_bundle.add_argument("--date", default="2027-03-15", help="Simulation date YYYY-MM-DD (default: 2027-03-15)")
    p_bundle.add_argument("--json", action="store_true", dest="as_json", help="Emit raw structured JSON")

    # 5. badhop mcp
    sub.add_parser("mcp", help="Start the BadHop stdio MCP server")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    console = Console()

    if args.command == "mcp":
        from cli.badhop_mcp import run_mcp_server

        run_mcp_server(db_path=args.db)
        return 0

    resolved_db = args.db or os.environ.get("BADHOP_DB_PATH") or str(DEFAULT_DB_PATH)
    try:
        engine_ctx = BadHopEngine(resolved_db)
    except (FileNotFoundError, ValueError, Exception) as exc:
        if getattr(args, "as_json", False):
            print(json.dumps({"brand": "BadHop", "error": str(exc)}, indent=2))
        else:
            print(f"BadHop database error: {exc}", file=sys.stderr)
        return 1

    with engine_ctx as engine:
        if args.command in ("audit", "live"):
            live_info = None
            if args.command == "live":
                try:
                    host, port = parse_host_port(args.target, default_port=443)
                    live_info = fetch_live_tls_chain(host, port=port, timeout=args.timeout)
                except Exception as exc:
                    if args.as_json:
                        print(json.dumps({"brand": "BadHop", "error": str(exc)}, indent=2))
                    else:
                        print(f"BadHop live TLS error: {exc}", file=sys.stderr)
                    return 1
            else:
                host = args.host

            try:
                pem_text = live_info["pem_chain"] if live_info else Path(args.pem).read_text(encoding="utf-8")
                bundle_pem = Path(args.bundle).read_text(encoding="utf-8") if args.bundle else None
                result = engine.audit_chain(
                    leaf_pem=pem_text,
                    hostname=host,
                    custom_roots_pem=bundle_pem,
                    sim_date=args.date,
                    caa_domains=parse_caa_arg(args.caa) or None,
                )
            except (PemInputError, OSError, UnicodeError, ValueError) as exc:
                if args.as_json:
                    print(json.dumps({"brand": "BadHop", "error": str(exc)}, indent=2))
                else:
                    print(f"BadHop audit error: {exc}", file=sys.stderr)
                return 1
            result["brand"] = "BadHop"
            result["policy_projection"] = compute_policy_projection(result, args.date)
            if live_info:
                result["live_tls"] = {
                    "hostname": live_info["hostname"],
                    "port": live_info["port"],
                    "tls_version": live_info["tls_version"],
                    "cipher": live_info["cipher"],
                    "method": live_info["method"],
                    "chain_length": live_info["chain_length"],
                    "caveat": (
                        "Reflects the chain served to this TLS connection. "
                        "CDNs can serve different chains to different clients."
                    ),
                }

            if args.as_json:
                print(json.dumps(result, indent=2))
            else:
                render_audit_report(console, result, live_info=live_info)
            return 0

        if args.command == "blast-radius":
            try:
                data = run_blast_radius_query(engine, sim_date=args.date)
            except ValueError as exc:
                if args.as_json:
                    print(json.dumps({"brand": "BadHop", "error": str(exc)}, indent=2))
                else:
                    print(f"BadHop blast-radius error: {exc}", file=sys.stderr)
                return 1
            if args.as_json:
                print(json.dumps(data, indent=2))
            else:
                render_blast_radius(console, data)
            return 0

        if args.command == "bundle-audit":
            try:
                bundle_pem = Path(args.bundle).read_text(encoding="utf-8")
                data = run_bundle_audit(engine, bundle_pem=bundle_pem, sim_date=args.date)
            except (OSError, UnicodeError, ValueError) as exc:
                if args.as_json:
                    print(json.dumps({"brand": "BadHop", "error": str(exc)}, indent=2))
                else:
                    print(f"BadHop bundle-audit error: {exc}", file=sys.stderr)
                return 1
            if args.as_json:
                print(json.dumps(data, indent=2))
            else:
                render_bundle_audit(console, data, bundle_path=args.bundle)
            return 1 if data["verdict"] in ("INVALID_BUNDLE", "INCOMPLETE_AUDIT") else 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
