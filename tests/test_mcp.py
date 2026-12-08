"""
Automated MCP stdio protocol test suite for BadHop (`badhop mcp`).

Spawns `.venv/bin/badhop mcp` over stdio using the official MCP Python client SDK,
verifies `tools/list`, invokes `audit_pem_chain` on Fixture 1 and Fixture 3, and
exercises `audit_ca_bundle_exposure`, `find_remediation`, and `query_pki_cypher`.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT_DIR = Path(__file__).resolve().parent.parent
FIXTURES_DIR = ROOT_DIR / "data" / "fixtures"
BADHOP_BIN = Path(sys.executable).parent / "badhop"


def _extract_tool_json(result: Any) -> dict[str, Any]:
    """Extract structured JSON dict from an MCP CallToolResult."""
    assert not getattr(result, "isError", False), f"MCP tool returned error: {result}"
    structured = getattr(result, "structuredContent", None)
    if isinstance(structured, dict):
        return structured
    for item in result.content:
        text = getattr(item, "text", None)
        if text:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
    raise AssertionError(f"Could not extract JSON dict from MCP CallToolResult: {result}")


def _server_params() -> StdioServerParameters:
    if BADHOP_BIN.exists():
        return StdioServerParameters(
            command=str(BADHOP_BIN),
            args=["mcp"],
            cwd=str(ROOT_DIR),
        )
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "cli.badhop_cli", "mcp"],
        cwd=str(ROOT_DIR),
    )


async def _run_mcp_protocol_checks() -> None:
    params = _server_params()
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. tools/list
            tools_res = await session.list_tools()
            tool_names = {t.name for t in tools_res.tools}
            expected_tools = {
                "audit_pem_chain",
                "inspect_live_host",
                "find_remediation",
                "audit_ca_bundle_exposure",
                "query_pki_cypher",
            }
            assert expected_tools.issubset(tool_names), (
                f"Missing MCP tools: {expected_tools - tool_names}"
            )

            # 2. audit_pem_chain on Fixture 1 (Google WE1 P-256 intermediate on 2027-03-15)
            fix1_pem = (FIXTURES_DIR / "google_we1_p256_intermediate.pem").read_text(encoding="utf-8")
            res1 = await session.call_tool(
                "audit_pem_chain",
                arguments={
                    "pem_chain": fix1_pem,
                    "hostname": "signal.org",
                    "date": "2027-03-15",
                    "caa_domains": ["pki.goog"],
                },
            )
            data1 = _extract_tool_json(res1)
            assert data1["brand"] == "BadHop"
            assert data1["overall_verdict"] == "FAIL"
            assert data1["stores"]["chrome_edge"]["verdict"] == "FAIL"
            assert data1["stores"]["chrome_edge"]["reason_code"] == "CHROME_MAR2027_P256_CA_DISTRUST"
            assert data1["stores"]["windows_schannel"]["verdict"] == "PASS"
            assert data1["remediation"]["verdict"] == "LEAF_REISSUANCE_MANDATORY"
            assert data1["remediation"]["caa_migration"]["status"] == "ZERO_DNS_CHANGE_MIGRATION"
            assert data1["policy_projection"]["active"] is True

            incomplete = await session.call_tool(
                "audit_pem_chain",
                arguments={"pem_chain": fix1_pem + "\n-----BEGIN CERTIFICATE-----\n"},
            )
            incomplete_data = _extract_tool_json(incomplete)
            assert "missing END CERTIFICATE" in incomplete_data["error"]
            assert "overall_verdict" not in incomplete_data

            # 3. audit_pem_chain on Fixture 3 (eMudhra Oct 2026 compromised cert + legacy container bundle)
            fix3_emudhra_pem = (
                FIXTURES_DIR / "emudhra_oct2026_container_exposure.pem"
            ).read_text(encoding="utf-8")
            bundle_pem = (FIXTURES_DIR / "legacy_container_ca_bundle.crt").read_text(encoding="utf-8")
            res3_emudhra = await session.call_tool(
                "audit_pem_chain",
                arguments={
                    "pem_chain": fix3_emudhra_pem,
                    "date": "2026-12-08",
                    "custom_bundle_pem": bundle_pem,
                },
            )
            data3_emudhra = _extract_tool_json(res3_emudhra)
            assert data3_emudhra["brand"] == "BadHop"
            assert data3_emudhra["stores"]["chrome_edge"]["verdict"] == "FAIL"
            assert data3_emudhra["stores"]["firefox"]["verdict"] == "FAIL"
            assert data3_emudhra["stores"]["custom_bundle"]["verdict"] == "PASS"

            # 3b. audit_pem_chain on Fixture 4 (Firefox preload masking missing intermediate)
            fix4_pem = (
                FIXTURES_DIR / "firefox_vs_chrome_missing_intermediate.pem"
            ).read_text(encoding="utf-8")
            res4 = await session.call_tool(
                "audit_pem_chain",
                arguments={
                    "pem_chain": fix4_pem,
                    "date": "2026-12-08",
                },
            )
            data4 = _extract_tool_json(res4)
            assert data4["brand"] == "BadHop"
            assert data4["overall_verdict"] == "WARN_MISSING_INTERMEDIATE_FRAGILE"
            assert data4["stores"]["firefox"]["verdict"] == "PASS"
            assert data4["stores"]["firefox"]["used_firefox_preload"] is True
            assert data4["stores"]["chrome_edge"]["verdict"] == "FAIL"
            assert data4["stores"]["chrome_edge"]["reason_code"] == "MISSING_INTERMEDIATE"

            # 4. audit_ca_bundle_exposure on legacy_container_ca_bundle.crt
            res_bundle = await session.call_tool(
                "audit_ca_bundle_exposure",
                arguments={"bundle_pem": bundle_pem},
            )
            data_bundle = _extract_tool_json(res_bundle)
            assert data_bundle["brand"] == "BadHop"
            assert data_bundle["verdict"] == "CRITICAL_EXPOSURE"
            assert data_bundle["emudhra_oct2026_exposure"]["exposed"] is True

            # 5. find_remediation on Fixture 1's direct issuer (WE1)
            we1_sha = data1["server_sent_intermediates"][0]["sha256"]
            res_rem = await session.call_tool(
                "find_remediation",
                arguments={
                    "issuer_sha256": we1_sha,
                    "caa_domains": ["pki.goog"],
                    "date": "2027-03-15",
                },
            )
            data_rem = _extract_tool_json(res_rem)
            assert data_rem["brand"] == "BadHop"
            assert data_rem["found"] is True
            assert data_rem["verdict"] == "LEAF_REISSUANCE_MANDATORY"
            assert data_rem["caa_migration"]["status"] == "ZERO_DNS_CHANGE_MIGRATION"

            # 6. query_pki_cypher (read-only success + write rejection)
            res_cypher = await session.call_tool(
                "query_pki_cypher",
                arguments={
                    "cypher": (
                        "MATCH (r:CACert) WHERE r.record_type = 'Root' AND r.is_p256_ca = true "
                        "RETURN r.display_name AS name, r.ca_owner AS owner LIMIT 5"
                    ),
                    "params": {},
                },
            )
            data_cypher = _extract_tool_json(res_cypher)
            assert data_cypher["brand"] == "BadHop"
            assert data_cypher["row_count"] > 0
            assert "name" in data_cypher["rows"][0]

            res_write = await session.call_tool(
                "query_pki_cypher",
                arguments={"cypher": "CREATE (n:Fake {x: 1}) RETURN n"},
            )
            data_write = _extract_tool_json(res_write)
            assert "error" in data_write
            assert "Read-only" in data_write["error"]

            # 7. SSRF protection in inspect_live_host (Bug #7)
            for ssrf_host in ("127.0.0.1", "localhost", "::1", "::ffff:7f00:1"):
                res_ssrf = await session.call_tool(
                    "inspect_live_host",
                    arguments={"hostname": ssrf_host, "port": 443, "date": "2027-03-15"},
                )
                data_ssrf = _extract_tool_json(res_ssrf)
                assert "error" in data_ssrf
                assert "Blocked" in data_ssrf["error"]

            # 8. find_remediation on a P-256 Root on 2027-02-23 enforces is_root=True (Bug #16)
            res_p256_root = await session.call_tool(
                "query_pki_cypher",
                arguments={
                    "cypher": (
                        "MATCH (r:CACert) WHERE r.record_type = 'Root' AND r.is_p256_ca = true "
                        "AND r.trust_microsoft = true RETURN r.sha256 AS sha LIMIT 1"
                    ),
                },
            )
            root_sha = _extract_tool_json(res_p256_root)["rows"][0]["sha"]
            res_root_rem = await session.call_tool(
                "find_remediation",
                arguments={"issuer_sha256": root_sha, "date": "2027-02-23"},
            )
            data_root_rem = _extract_tool_json(res_root_rem)
            assert data_root_rem["verdict"] == "LEAF_REISSUANCE_MANDATORY"
            assert data_root_rem["reason_code"] == "DIRECT_ISSUER_TAINTED"

            # 9. Invalid Cypher returns structured error (Bug #7)
            res_bad_cypher = await session.call_tool(
                "query_pki_cypher",
                arguments={"cypher": "MATCH (n:CACert RETURN n"},
            )
            assert "error" in _extract_tool_json(res_bad_cypher)

            # 10. find_remediation on a P-256 intermediate BEFORE 2027-03-15 still returns LEAF_REISSUANCE_MANDATORY
            res_p256_before = await session.call_tool(
                "find_remediation",
                arguments={"issuer_sha256": we1_sha, "date": "2026-12-08"},
            )
            data_p256_before = _extract_tool_json(res_p256_before)
            assert data_p256_before["verdict"] == "LEAF_REISSUANCE_MANDATORY"
            assert data_p256_before["reason_code"] == "DIRECT_ISSUER_TAINTED"

            # 11. Mixed-quote Cypher write bypass is rejected
            res_mixed = await session.call_tool(
                "query_pki_cypher",
                arguments={
                    "cypher": "MATCH (n) WHERE n.x = \"a'b\" CREATE (m:Fake) SET m.y = 'c' RETURN m"
                },
            )
            data_mixed = _extract_tool_json(res_mixed)
            assert "error" in data_mixed
            assert "Read-only" in data_mixed["error"]


def test_badhop_mcp_stdio_protocol() -> None:
    asyncio.run(_run_mcp_protocol_checks())
