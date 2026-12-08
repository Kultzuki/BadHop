#!/usr/bin/env python3
"""
BadHop MCP Server — Agent-native stdio Model Context Protocol (MCP) server
backed directly by Relate (data/badhop.rl), with zero external API keys required.

Exposes 5 tools:
  1. audit_pem_chain(pem_chain, hostname="", date="2027-03-15", custom_bundle_pem="", caa_domains=[])
  2. inspect_live_host(hostname, port=443, date="2027-03-15")
  3. find_remediation(issuer_sha256, caa_domains=[], date="2027-03-15")
  4. audit_ca_bundle_exposure(bundle_pem)
  5. query_pki_cypher(cypher, params={})
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:
    from mcp.server.fastmcp import FastMCP  # type: ignore[no-redef]

from cli.badhop_cli import (
    compute_policy_projection,
    fetch_live_tls_chain,
    parse_caa_arg,
    run_bundle_audit,
)
from cli.badhop_engine import (
    CHROME_P256_CA_DISTRUST_DATE,
    DEFAULT_DB_PATH,
    BadHopEngine,
    PemInputError,
    _node_to_dict,
    parse_iso_utc,
    sim_date_ymd,
)

MAX_CYPHER_ROWS = 100
CYPHER_STATEMENT_TIMEOUT_MS = 5000

BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa", ".localdomain")
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
IPV4_COMPAT_V6 = ipaddress.ip_network("::/96")
IPV4_TRANSLATED_V6 = ipaddress.ip_network("::ffff:0:0:0/96")
SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")

WRITE_CYPHER_RE = re.compile(
    r"\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|ALTER|INSERT|FOREACH|LOAD\s+CSV)\b",
    re.IGNORECASE,
)


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if ip_str is private, loopback, link-local, NAT64, 6to4, Teredo, or non-global."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0].strip())
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_private_or_reserved_ip(str(addr.ipv4_mapped))
        if addr.sixtofour is not None or addr.teredo is not None:
            return True
        if (
            addr in NAT64_WELL_KNOWN
            or addr in NAT64_LOCAL
            or addr in IPV4_COMPAT_V6
            or addr in IPV4_TRANSLATED_V6
            or addr in SITE_LOCAL_V6
        ):
            return True

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def _validate_public_host_for_mcp(hostname: str, port: int) -> str:
    """Validate hostname & port and reject SSRF targets resolving to private/reserved IPs."""
    host = hostname.strip().rstrip(".").lower()
    if not host or host.startswith("-") or any(ch.isspace() for ch in host):
        raise ValueError(f"Invalid hostname '{hostname}'.")
    if not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Port {port} out of valid range (1-65535).")
    if host == "localhost" or any(host.endswith(s) for s in BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Blocked: '{host}' is a local/internal hostname.")

    # Reject direct private IP literals immediately
    unbracketed = host.strip("[]")
    try:
        ipaddress.ip_address(unbracketed)
        if _is_private_or_reserved_ip(unbracketed):
            raise ValueError(f"Blocked: '{host}' is a private or reserved IP address.")
        return unbracketed
    except ValueError as exc:
        if str(exc).startswith("Blocked:"):
            raise

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS lookup failed for '{host}': {exc}") from exc
    if not infos:
        raise ValueError(f"No IP addresses resolved for '{host}'.")

    for info in infos:
        resolved_ip = str(info[4][0])
        if _is_private_or_reserved_ip(resolved_ip):
            raise ValueError(
                f"Blocked: '{host}' resolves to a private or reserved address ({resolved_ip})."
            )
    return host


CYPHER_LITERAL_OR_COMMENT_RE = re.compile(
    r"//[^\n]*|/\*[\s\S]*?\*/|'([^'\\]|\\.)*'|\"([^\"\\]|\\.)*\"|`([^`]|``)*`"
)


def _strip_cypher_literals(cypher: str) -> str:
    """Single-pass strip of comments, string literals, and backticked identifiers."""
    return CYPHER_LITERAL_OR_COMMENT_RE.sub(" ", cypher)


def _json_safe(val: Any) -> Any:
    """Convert Relate Node/Edge/Path/Row objects into JSON-serializable primitives."""
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, dict):
        return {str(k): _json_safe(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_json_safe(v) for v in val]
    # Relate Node / Relationship / mapping-like objects
    try:
        return {str(k): _json_safe(v) for k, v in dict(val).items()}
    except Exception:
        return str(val)


def create_mcp_server(db_path: str | Path | None = None) -> FastMCP:
    """Create and configure the BadHop MCP server instance."""
    resolved_db = Path(db_path or os.environ.get("BADHOP_DB_PATH") or DEFAULT_DB_PATH)

    mcp = FastMCP(
        name="BadHop",
        instructions=(
            "BadHop is a deterministic Web PKI graph analyzer backed by Relate (data/badhop.rl) "
            "containing real CCADB certificates, Mozilla Remote Settings preloaded intermediates, "
            "and Mozilla OneCRL revocations. Use these tools to audit TLS chains against March 15, 2027 "
            "Chrome/Edge P-256 CA distrust, Feb 23, 2027 Windows P-256 root removal, Firefox preload "
            "masking, Oct 2026 eMudhra/Sectigo compromised SPKI leakage, and CAA migration readiness."
        ),
    )

    @mcp.tool()
    def audit_pem_chain(
        pem_chain: str,
        hostname: str = "",
        date: str = "2027-03-15",
        custom_bundle_pem: str = "",
        caa_domains: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Audit a PEM certificate chain (leaf + server-sent intermediates) using BadHop Mode A
        (Strict Client-View Simulation across Chrome/Edge, Windows, Firefox, Apple, and optional
        Custom Bundle) and Mode B (Remediation Discovery + CAA Migration Readiness).
        """
        with BadHopEngine(resolved_db) as engine:
            try:
                result = engine.audit_chain(
                    leaf_pem=pem_chain,
                    hostname=hostname.strip() or None,
                    custom_roots_pem=custom_bundle_pem.strip() or None,
                    sim_date=date,
                    caa_domains=parse_caa_arg(caa_domains) or None,
                )
            except (PemInputError, ValueError) as exc:
                return {"brand": "BadHop", "error": str(exc)}
            result["brand"] = "BadHop"
            result["policy_projection"] = compute_policy_projection(result, date)
            return result

    @mcp.tool()
    def inspect_live_host(
        hostname: str,
        port: int = 443,
        date: str = "2027-03-15",
    ) -> dict[str, Any]:
        """
        Perform a live TLS handshake against hostname:port, capture the server-sent certificate
        chain, and run BadHop Mode A + Mode B analysis against data/badhop.rl for the target date.
        """
        try:
            host = _validate_public_host_for_mcp(hostname, port)
            live_info = fetch_live_tls_chain(host, port=port, timeout=10.0)
            with BadHopEngine(resolved_db) as engine:
                result = engine.audit_chain(
                    leaf_pem=live_info["pem_chain"],
                    hostname=host,
                    sim_date=date,
                )
                result["brand"] = "BadHop"
                result["policy_projection"] = compute_policy_projection(result, date)
                result["live_tls"] = {
                    "hostname": live_info["hostname"],
                    "port": live_info["port"],
                    "tls_version": live_info["tls_version"],
                    "cipher": live_info["cipher"],
                    "method": live_info["method"],
                    "chain_length": live_info["chain_length"],
                    "caveat": (
                        "Reflects the chain served to this TLS connection; "
                        "CDNs can serve different chains to different clients."
                    ),
                }
                return result
        except Exception as exc:
            return {"brand": "BadHop", "error": str(exc)}

    @mcp.tool()
    def find_remediation(
        issuer_sha256: str,
        caa_domains: list[str] | None = None,
        date: str = "2027-03-15",
    ) -> dict[str, Any]:
        """
        Given the SHA-256 fingerprint of a direct issuing intermediate CA certificate,
        determine whether remediation requires LEAF_REISSUANCE_MANDATORY (e.g. P-256/revoked/expired
        direct issuer) or CHAIN_SWAP_POSSIBLE (clean RSA/P-384 issuer with an alternate non-P-256
        cross-sign in CCADB), plus DNS CAA Migration Readiness.
        """
        try:
            sim_dt = parse_iso_utc(date)
            sim_ymd = sim_date_ymd(date)
        except ValueError as exc:
            return {"brand": "BadHop", "found": False, "error": str(exc)}
        caa_list = parse_caa_arg(caa_domains)

        with BadHopEngine(resolved_db) as engine:
            issuer = engine.get_cert_by_sha256(issuer_sha256.strip().lower())
            if not issuer:
                return {
                    "brand": "BadHop",
                    "sim_date": sim_ymd,
                    "found": False,
                    "error": f"No CA certificate with sha256 '{issuer_sha256}' found in data/badhop.rl.",
                }

            # 1. Check whether the direct issuer itself violates validity, policy, or uses P-256
            taint_reasons: list[str] = []
            nb = parse_iso_utc(issuer["not_before"])
            na = parse_iso_utc(issuer["not_after"])
            if sim_dt > na:
                taint_reasons.append(f"expired on {issuer['not_after']}")
            elif sim_dt < nb:
                taint_reasons.append(f"not yet valid until {issuer['not_before']}")

            if issuer.get("is_p256_ca"):
                taint_reasons.append(
                    f"uses an ECDSA P-256 CA key (distrusted by Chrome/Edge starting "
                    f"{CHROME_P256_CA_DISTRUST_DATE}; cross-signing cannot remediate a P-256 direct issuer)"
                )

            target_stores = ("chrome_edge", "windows_schannel", "firefox", "apple")
            issuer_is_root = issuer.get("record_type") == "Root"
            for st in target_stores:
                gate = engine._check_ca_policy_gate(
                    issuer, is_root=issuer_is_root, profile=st, sim_ymd=sim_ymd
                )
                if gate is not None:
                    taint_reasons.append(f"[{st}] {gate[1]}")

            issuer_summary = engine._path_hop_summary(issuer)

            if taint_reasons:
                return {
                    "brand": "BadHop",
                    "sim_date": sim_ymd,
                    "found": True,
                    "issuer": issuer_summary,
                    "verdict": "LEAF_REISSUANCE_MANDATORY",
                    "reason_code": "DIRECT_ISSUER_TAINTED",
                    "explanation": (
                        f"Direct issuing intermediate '{issuer['display_name']}' "
                        f"({issuer['key_alg']}{' ' + issuer['key_curve'] if issuer.get('key_curve') else ''}) "
                        f"itself violates policy on {sim_ymd}: {'; '.join(taint_reasons)}. "
                        f"Cross-signing cannot rescue a tainted direct issuer; leaf re-issuance is mandatory."
                    ),
                    "alternate_cross_certs": [],
                    "caa_migration": engine.check_caa_migration_readiness(
                        caa_list, date, current_owner=issuer.get("ca_owner")
                    ),
                }

            # 2. Direct issuer is clean: search CCADB for alternate cross-certs sharing (SubjectDN, SPKI)
            rows = engine.db.execute(
                """
                MATCH (s:SPKI {spki_sha256: $spki})<-[:HAS_SPKI]-(alt:CACert)
                WHERE alt.subject_dn_hash = $dn_hash
                MATCH p = (alt)-[:VERIFIED_SIGNED_BY*0..6]->(r:CACert)
                WHERE r.record_type = 'Root'
                WITH alt, nodes(p) AS ns, [n IN nodes(p) | n.spki_sha256] AS spkis
                WHERE ALL(i IN range(0, size(spkis) - 1)
                      WHERE NONE(j IN range(i + 1, size(spkis) - 1) WHERE spkis[i] = spkis[j]))
                RETURN alt, ns
                """,
                {
                    "spki": issuer["spki_sha256"],
                    "dn_hash": issuer["subject_dn_hash"],
                },
            ).fetchall()

            # Synthetic clean dummy leaf bound to this issuer to reuse validate_path
            dummy_leaf = {
                "sha256": "synthetic-leaf",
                "spki_sha256": "synthetic-leaf-spki",
                "display_name": "<leaf>",
                "record_type": "Leaf",
                "is_ca": False,
                "not_before": "2020-01-01T00:00:00Z",
                "not_after": "2099-01-01T00:00:00Z",
                "ekus": ["serverAuth"],
            }

            alternates: list[dict[str, Any]] = []
            seen_keys: set[tuple[str, ...]] = set()
            for row in rows:
                alt_node = _node_to_dict(row["alt"])
                if alt_node["sha256"] == issuer["sha256"]:
                    continue
                ns = [_node_to_dict(n) for n in row["ns"]]
                pkey = tuple(n["sha256"] for n in ns)
                if pkey in seen_keys:
                    continue
                seen_keys.add(pkey)

                passing_stores: list[str] = []
                for st in target_stores:
                    vres = engine.validate_path(
                        path=[dummy_leaf] + ns,
                        profile=st,
                        sim_date=date,
                        check_leaf_expiry=False,
                    )
                    if vres["valid"]:
                        passing_stores.append(st)

                if passing_stores:
                    alternates.append(
                        {
                            "sha256": alt_node["sha256"],
                            "display_name": alt_node["display_name"],
                            "issuer_cn": alt_node["issuer_cn"],
                            "ca_owner": alt_node["ca_owner"],
                            "key_alg": alt_node["key_alg"],
                            "key_curve": alt_node["key_curve"],
                            "not_after": alt_node["not_after"],
                            "is_same_cert_as_input": alt_node["sha256"] == issuer["sha256"],
                            "stores_passing": passing_stores,
                            "chain": [engine._path_hop_summary(n) for n in ns],
                        }
                    )

            alternates.sort(
                key=lambda a: (
                    -len(a["stores_passing"]),
                    a["is_same_cert_as_input"],
                    len(a["chain"]),
                )
            )

            if alternates:
                best = alternates[0]
                return {
                    "brand": "BadHop",
                    "sim_date": sim_ymd,
                    "found": True,
                    "issuer": issuer_summary,
                    "verdict": "CHAIN_SWAP_POSSIBLE",
                    "reason_code": "ALTERNATE_CROSS_CERT_FOUND",
                    "explanation": (
                        f"Direct issuer '{issuer['display_name']}' is clean "
                        f"({issuer['key_alg']}{' ' + issuer['key_curve'] if issuer.get('key_curve') else ''}). "
                        f"Found {len(alternates)} valid CCADB chain(s) for the same (SubjectDN, SPKI), "
                        f"best issued by '{best['issuer_cn']}' passing {', '.join(best['stores_passing'])} "
                        f"(assuming leaf AKI does not pin authorityCertSerialNumber)."
                    ),
                    "alternate_cross_certs": alternates[:5],
                    "caa_migration": None,
                }

            return {
                "brand": "BadHop",
                "sim_date": sim_ymd,
                "found": True,
                "issuer": issuer_summary,
                "verdict": "LEAF_REISSUANCE_MANDATORY",
                "reason_code": "NO_CLEAN_CROSS_SIGN_AVAILABLE",
                "explanation": (
                    f"Direct issuer '{issuer['display_name']}' is clean, but no valid alternate "
                    f"cross-certificate path to a trusted root exists in CCADB on {sim_ymd}."
                ),
                "alternate_cross_certs": [],
                "caa_migration": engine.check_caa_migration_readiness(
                    caa_list, date, current_owner=issuer.get("ca_owner")
                ),
            }

    @mcp.tool()
    def audit_ca_bundle_exposure(bundle_pem: str) -> dict[str, Any]:
        """
        Audit a Linux/Docker/IoT CA root bundle PEM offline against BadHop's Relate PKI graph
        for compromised Oct 2026 eMudhra/Sectigo cross-owner SPKI trust paths, ECDSA P-256 roots,
        and revoked/distrusted roots.
        """
        with BadHopEngine(resolved_db) as engine:
            return run_bundle_audit(engine, bundle_pem=bundle_pem, sim_date="2027-03-15")

    @mcp.tool()
    def query_pki_cypher(
        cypher: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Execute a read-only Cypher query directly against BadHop's Relate Web PKI graph
        (data/badhop.rl) with a safety cap of 100 rows. Useful for ad-hoc graph exploration of
        (:CACert), (:SPKI), (:CAOwner), (:CAADomain), [:VERIFIED_SIGNED_BY], [:HAS_SPKI],
        [:OWNED_BY], and [:AUTHORIZED_FOR_CAA].
        """
        cleaned = cypher.strip()
        if not cleaned:
            return {"brand": "BadHop", "error": "Empty Cypher query."}

        stripped = _strip_cypher_literals(cleaned)
        if WRITE_CYPHER_RE.search(stripped):
            return {
                "brand": "BadHop",
                "error": "Read-only Cypher only: mutating clauses (CREATE, MERGE, DELETE, SET, REMOVE, DROP, etc.) are not permitted.",
            }

        try:
            with BadHopEngine(resolved_db) as engine:
                try:
                    engine.db.statement_timeout = CYPHER_STATEMENT_TIMEOUT_MS
                except Exception:
                    pass
                cur = engine.db.execute(cleaned, params or {})
                raw_rows = cur.fetchmany(MAX_CYPHER_ROWS + 1)
                truncated = len(raw_rows) > MAX_CYPHER_ROWS
                limited = raw_rows[:MAX_CYPHER_ROWS]
                rows_out = [{str(k): _json_safe(v) for k, v in dict(r).items()} for r in limited]
                return {
                    "brand": "BadHop",
                    "row_count": len(rows_out),
                    "total_matched": len(rows_out),
                    "truncated": truncated,
                    "max_rows": MAX_CYPHER_ROWS,
                    "rows": rows_out,
                }
        except Exception as exc:
            return {"brand": "BadHop", "error": str(exc)}

    return mcp


def run_mcp_server(db_path: str | Path | None = None) -> None:
    """Start the BadHop MCP server over stdio."""
    server = create_mcp_server(db_path=db_path)
    server.run(transport="stdio")


if __name__ == "__main__":
    run_mcp_server()
