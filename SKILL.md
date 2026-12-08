---
name: badhop
description: Deterministic offline Web PKI trust-path auditing, March 15, 2027 P-256 CA distrust readiness, cross-sign remediation, DNS CAA migration checks, and Docker/Linux ca-certificates.crt exposure auditing using BadHop's MCP server and CLI backed by Relate (data/badhop.rl).
---

# BadHop — AI Coding Agent Skill

Use **BadHop** to deterministically audit TLS certificate chains, live HTTPS endpoints, and Linux/Docker `ca-certificates.crt` trust bundles against real public PKI data (**CCADB**, **Mozilla Remote Settings Preloaded Intermediates**, and **Mozilla OneCRL**) stored in the single-file Relate graph database [`data/badhop.rl`](data/badhop.rl).

All graph queries and audits against `data/badhop.rl` are **read-only**, deterministic, and require **zero external API keys**.

---

## 1. Setup (MCP Server & CLI)

### Option A: MCP Server (Recommended for Claude Code, Cursor, Codex, Antigravity)
Register `badhop mcp` over stdio using [`mcp_config.json`](mcp_config.json):

```json
{
  "mcpServers": {
    "badhop": {
      "command": "<PATH_TO_REPO>/.venv/bin/badhop",
      "args": ["mcp"],
      "env": {
        "BADHOP_DB_PATH": "<PATH_TO_REPO>/data/badhop.rl"
      }
    }
  }
}
```

### Option B: Local CLI
```bash
source .venv/bin/activate
badhop --db data/badhop.rl <subcommand> --json
```

---

## 2. MCP Tools Reference

| Tool | Signature | When to Use |
| :--- | :--- | :--- |
| **`audit_pem_chain`** | `audit_pem_chain(pem_chain, hostname="", date="2027-03-15", custom_bundle_pem="", caa_domains=[])` | Audit a PEM certificate chain (leaf + server-sent intermediates) **100% offline** across all 5 client profiles (Chrome/Edge, Windows Schannel, Firefox, Apple, optional Custom Bundle) + Mode B remediation & CAA readiness. |
| **`inspect_live_host`** | `inspect_live_host(hostname, port=443, date="2027-03-15")` | Perform a live TLS handshake against a **public** host (private/loopback/link-local IPs are blocked for SSRF protection), capture the server-sent chain, and run Mode A + Mode B analysis against `data/badhop.rl`. |
| **`find_remediation`** | `find_remediation(issuer_sha256, caa_domains=[], date="2027-03-15")` | Given the SHA-256 fingerprint of a direct issuing intermediate CA, classify remediation as `LEAF_REISSUANCE_MANDATORY` vs. `CHAIN_SWAP_POSSIBLE` and evaluate DNS CAA migration candidates. |
| **`audit_ca_bundle_exposure`** | `audit_ca_bundle_exposure(bundle_pem)` | Offline audit of a Linux/Docker/IoT `ca-certificates.crt` PEM bundle for compromised Oct 2026 eMudhra/Sectigo cross-owner SPKI trust paths, retiring ECDSA P-256 roots, and revoked roots. |
| **`query_pki_cypher`** | `query_pki_cypher(cypher, params={})` | Execute **read-only** openCypher against `data/badhop.rl` (mutating clauses blocked, 100-row cap, 5s timeout). |

---

## 3. CLI Recipes (`--json` for Agent Parsing)

```bash
# 1. Global March 15, 2027 P-256 & Oct 2026 eMudhra blast radius
badhop blast-radius --date 2027-03-15 --json

# 2. Live TLS handshake + March 15, 2027 audit against a public hostname
badhop live neo4j.com --date 2027-03-15 --json

# 3. Offline PEM chain audit (with RFC 9525 SAN hostname check & CAA migration check)
badhop audit --pem path/to/fullchain.pem --host example.com --date 2027-03-15 --caa pki.goog --json

# 4. Offline Docker/Linux ca-certificates.crt exposure audit
badhop bundle-audit --bundle data/fixtures/legacy_container_ca_bundle.crt --json
```

---

## 4. Interpretation & Safety Rules

1. **Read-Only Graph Access:** Always open `data/badhop.rl` in read-only mode (`relate.connect("data/badhop.rl", read_only=True)` or `query_pki_cypher`). Never mutate `data/badhop.rl`.
2. **P-256 Scope (March 15, 2027 vs. Feb 23, 2027):**
   - **Chrome/Edge (Mar 15, 2027)** distrust **P-256 CA keys (roots and intermediates)** — *not* P-256 leaf server keys.
   - **Windows Schannel (Feb 23, 2027)** removes **5 Microsoft-trusted P-256 root certificates** (across 4 distinct keys), while Chrome/Edge trusts 3 P-256 roots.
3. **Mode A vs. Mode B Remediation:**
   - **`LEAF_REISSUANCE_MANDATORY`**: Direct issuing intermediate `I₁` is itself P-256, revoked, or expired, OR the leaf AKI pins `authorityCertSerialNumber`. A chain swap cannot fix this; prescribe re-issuance under a clean RSA/P-384 issuer and check `caa_migration` for RFC 8659 `issue`/`issuewild` candidates.
   - **`CHAIN_SWAP_POSSIBLE`**: Direct issuer `I₁` is clean (RSA/P-384) and CCADB contains a verified non-P-256 cross-sign for `(I₁.SubjectDN, I₁.SPKI)` that restores all failing stores with zero regressions.
4. **Leaf Expiry vs. Policy Projection:** When auditing a current leaf cert against `2027-03-15`, distinguish natural leaf expiry from CA-key policy projection (`policy_projection` field).
5. **Cycle-Proof Cypher:** Real Web PKI cross-signing forms cycles. Always cap variable-length traversals (`*0..6`) and avoid revisiting the same `spki_sha256` twice.

---

## 5. Relate Graph Schema (`data/badhop.rl`)

- **Nodes:** `(:CACert)` (6,295), `(:SPKI)` (5,449), `(:CAOwner)` (173), `(:CAADomain)` (152)
- **Edges:**
  - `(:CACert)-[:VERIFIED_SIGNED_BY]->(:CACert)` (11,729 — DER `IssuerDN == SubjectDN` + cryptographic signature verified)
  - `(:CACert)-[:HAS_SPKI]->(:SPKI)` (6,295 — links cross-signed siblings sharing a public key)
  - `(:CACert)-[:OWNED_BY]->(:CAOwner)` (6,295)
  - `(:CAOwner)-[:AUTHORIZED_FOR_CAA]->(:CAADomain)` (200)

### Example Read-Only Cypher Query (Non-P-256 Parents of Active P-256 Intermediates)
```cypher
MATCH (c:CACert)
WHERE c.record_type = 'Intermediate'
  AND c.is_p256_ca = true
  AND c.revoked = false
  AND c.not_after >= '2026-12-08T00:00:00Z'
  AND ('serverAuth' IN c.ekus OR size(c.ekus) = 0)
OPTIONAL MATCH (c)-[:VERIFIED_SIGNED_BY]->(p:CACert)
WITH c, collect(DISTINCT p.is_p256_ca) AS parent_flags
RETURN
  count(c) AS active_tls_p256,
  count(CASE WHEN false IN parent_flags THEN 1 END) AS under_non_p256_parent
```
