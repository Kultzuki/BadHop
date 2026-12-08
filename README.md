# BadHop

**One bad hop breaks HTTPS. Find it before your users do.**

**Graph-native Web PKI trust-path analyzer on Relate by Neo4j (`relate-db` + `@relate/relate-wasm`)** — simulate the **Feb 23 & March 15, 2027 P-256 CA distrust cutoffs**, discover zero-reissuance cross-sign chain swaps, check DNS CAA migration readiness, and expose Docker/Linux CA-bundle blind spots **100% offline** in your browser, terminal, or AI agent.

- **Repository:** https://github.com/Kultzuki/BadHop
- **Hackathon:** [Relate by Neo4j Hackathon on Devpost](https://relate.devpost.com)
- **GitHub Topics:** `relate`, `relate-neo4j-hackathon`

---

## Use case

### The problem
In **early 2027**, major TLS root programs are retiring older ECDSA P-256 Certificate Authority keys:
- **February 23, 2027 (Windows):** Microsoft removes **5 Windows-trusted P-256 root certificates** (across 4 distinct keys).
- **March 15, 2027 (Chrome & Edge):** Chrome/Edge distrust **all ECDSA P-256 CA keys** (the **3 Chrome-trusted P-256 roots** plus **404 active unexpired TLS-capable P-256 intermediates** across CCADB) with zero grandfathering. *(Website leaf P-256 keys remain allowed; only CA signing keys are distrusted.)*

**Why root-only checks fail (verified directly on `data/badhop.rl`):** **355 of 404 (87.9%)** active unexpired TLS-capable P-256 intermediates sit directly under a **non-P-256 parent CA** (296 under ECDSA P-384, 50 under RSA-2048, 6 under ECDSA P-521, and 3 under RSA-4096; only 48 sit under a P-256 parent). Any root-only or 3-root hash-set scanner misses **87.9%** of the March 15, 2027 blast radius.

On top of 2027, operators face two recurring PKI blind spots that linear SSL checkers miss:
1. **Firefox split-brain masking:** Firefox silently preloads **1,851 intermediates** via Remote Settings, hiding missing-intermediate server misconfigurations that break Chrome, Windows, Apple, and CLI clients.
2. **Cross-owner compromised-SPKI leakage in containers:** When a CA key is compromised (such as the **Oct 2026 eMudhra weak-key incident**), browsers block it via OneCRL/CRLSet, but unpatched Linux/Docker `ca-certificates.crt` bundles can still trust sibling cross-signed certificates under another CA Owner (`Sectigo`) sharing the exact same public key (`SPKI`).

### Who benefits
- **Platform, SRE, and Security Engineers** auditing public websites via the **Check Any Website** bar, or auditing private staging certs and Docker/Linux `ca-certificates.crt` bundles **100% offline** in a plain-English guided UI with an expandable **`Developer & Relate Graph Details`** drawer (full RFC 5280 / RFC 9525 codes and live Relate Cypher console).
- **AI Coding Agents** (via [`SKILL.md`](SKILL.md) + the built-in offline `badhop mcp` stdio server) diagnosing TLS failures and recommending exact remediation steps deterministically.

### Which relationships matter
Web PKI trust is not a straight line — it is a cyclic, multi-owner **Directed Multigraph** connected by shared Subject Public Key Info (`SPKI`) hashes:
- `(:CACert)-[:VERIFIED_SIGNED_BY]->(:CACert)` — cryptographically verified issuer chains (byte-for-byte DER `IssuerDN == SubjectDN` + actual signature verification).
- `(:CACert)-[:HAS_SPKI]->(:SPKI)` — links cross-signed sibling certificates sharing the exact same public key across different issuers and CA Owners (the core relationship for both **Mode B Chain Swaps** and **compromised-SPKI container leakage**).
- `(:CACert)-[:OWNED_BY]->(:CAOwner)` — enables 173-owner blast-radius aggregations and the interactive **CA Kill-Switch Simulator**.
- `(:CAOwner)-[:AUTHORIZED_FOR_CAA]->(:CAADomain)` — joins CCADB CAA identifiers directly to clean, unexpired, non-P-256 TLS chains for zero-DNS-change migration readiness.

---

## How it uses Relate

- **Mode:** **Single file** (`data/badhop.rl`, **22.84 MB**, via `relate-db`) + **Browser-local WASM** (`@relate/relate-wasm` hydrated from `web/public/data/badhop-graph.json.gz`, **2.57 MB**, inside a Dedicated Web Worker).
- **Why this mode:**
  - **Single-file persistence (`data/badhop.rl`)** is committed directly to this repository so judges, CLI users, and MCP agents can clone, inspect, and run openCypher queries against the real 6,295-CA graph immediately with **zero database server setup, zero API keys, and zero network calls**.
  - **Browser-local WASM (`@relate/relate-wasm`)** hydrates the exact same graph in ~1.3s inside a Dedicated Web Worker so users can audit private server certificates and Docker root bundles with **0 bytes uploaded** (verified by Playwright).
- **What the graph models:**
  - **Nodes (12,069 total):** `6,295` `(:CACert)`, `5,449` `(:SPKI)`, `173` `(:CAOwner)`, `152` `(:CAADomain)` — compiled from 100% real official public datasets (**CCADB**, **Mozilla Remote Settings Preloaded Intermediates**, and **Mozilla OneCRL**; zero mock data).
  - **Edges (24,519 total):** `11,729` `:VERIFIED_SIGNED_BY`, `6,295` `:HAS_SPKI`, `6,295` `:OWNED_BY`, `200` `:AUTHORIZED_FOR_CAA`.
  - **Cycle-proof openCypher:** Every path traversal caps depth (`*0..6`) and enforces unique `spki_sha256` per path so mutual cross-signing bridges terminate deterministically in milliseconds.

```mermaid
graph LR
    Leaf["TLS Leaf / Pasted PEM<br/>(Parsed locally via @peculiar/x509 or cryptography)"]
    Cert1["(:CACert)<br/>6,295 real CAs<br/>key_alg, curve, trust flags, OneCRL, FF preload"]
    Cert2["(:CACert)<br/>Cross-sign / Parent / Root"]
    SPKI["(:SPKI)<br/>5,449 unique public keys<br/>spki_sha256"]
    Owner["(:CAOwner)<br/>173 CA organizations"]
    CAA["(:CAADomain)<br/>152 authorized CAA domains"]

    Leaf -.->|"DER IssuerDN + Crypto Sig"| Cert1
    Cert1 -->|":VERIFIED_SIGNED_BY (11,729 edges)"| Cert2
    Cert1 -->|":HAS_SPKI (6,295 edges)"| SPKI
    Cert2 -->|":HAS_SPKI"| SPKI
    Cert1 -->|":OWNED_BY (6,295 edges)"| Owner
    Owner -->|":AUTHORIZED_FOR_CAA (200 edges)"| CAA
```

---

## Visual Walkthrough

### 1. `neo4j.com` Captured-Chain Policy Projection for March 15, 2027
The captured `neo4j.com` certificate expires **Mar 6, 2027** (before the March 15 cutoff), so BadHop surfaces a **Renewal Warning** with a clear **Policy Projection** callout rather than overstating an outage: its current chain relies on Google Trust Services `WE1` (ECDSA P-256), which Chrome and Edge reject starting March 15, 2027, while not being directly hit by Windows' announced Feb 23, 2027 P-256 root removal.

![neo4j.com Live TLS audit on March 15, 2027](docs/screenshots/01-neo4j-mar2027.png)

### 2. `SSL.com` Cross-Sign on March 15, 2027 — `CHAIN_SWAP_POSSIBLE`
When the direct issuing CA is clean (P-384) but its server-sent chain routes through a retiring P-256 root (`Trustwave Global ECC P256`), BadHop traverses `:HAS_SPKI` + `:VERIFIED_SIGNED_BY` in Relate to surface a dashed emerald **Mode B Chain Swap** (`SSL.com TLS ECC Root CA 2022`) — restoring all failing stores with **zero leaf re-issuance**.

![SSL.com Cross-Sign Mode B Chain Swap](docs/screenshots/02-sslcom-chain-swap.png)

### 3. Oct 2026 eMudhra / Sectigo Weak-Key Incident — `Container Bundle: EXPOSED`
Real Oct 2026 compromised-SPKI cross-signing diamond: Windows, Chrome/Edge, Firefox, and Apple all block the compromised eMudhra CA immediately via OneCRL/CRLSet, yet an unpatched Linux/Docker `ca-certificates.crt` bundle still accepts **2 cross-signed paths** via Sectigo + eMudhra (`Exposed`).

![Oct 2026 eMudhra Container Bundle Exposure](docs/screenshots/03-emudhra-container-exposure.png)

### 4. Global PKI Explorer & CA Kill-Switch Simulator
Live multi-hop openCypher aggregations over all 6,295 CAs inside `@relate/relate-wasm`: **5** Windows-trusted P-256 roots retiring Feb 23, 2027, **404** active TLS P-256 intermediates blocked Mar 15, 2027, **12** Oct 2026 compromised cross-signs, **101** multi-owner cross-signed SPKIs, and an interactive **CA Kill-Switch Simulator** across all 173 real CA Owners.

![Global PKI Explorer and CA Kill-Switch Simulator](docs/screenshots/04-global-pki-explorer.png)

---

## Where the data lives

All persistent graph artifacts and real public PKI fixtures are committed directly in this repository:

| Path | Size | Purpose |
| :--- | :---: | :--- |
| [`data/badhop.rl`](data/badhop.rl) | **22.84 MB** | Persistent single-file **Relate** graph database (`relate-db`) powering the Python CLI, test suite, and stdio MCP server |
| [`web/public/data/badhop-graph.json.gz`](web/public/data/badhop-graph.json.gz) | **2.57 MB** | Compressed graph seed hydrated locally by `@relate/relate-wasm` in a Dedicated Web Worker |
| [`data/stats.json`](data/stats.json) | 2 KB | Exact node/edge/incident verification counts from the latest build |
| [`data/fixtures/`](data/fixtures/) | 6 files | 5 real public TLS chain fixtures + 1 real legacy container `ca-certificates.crt` bundle |
| [`pipeline/build_badhop_db.py`](pipeline/build_badhop_db.py) | — | Reproducible pipeline that compiles live CCADB + Mozilla datasets into `data/badhop.rl` and the WASM seed |

### Inspect `data/badhop.rl` directly with Relate
Reproduce the headline **355 of 404 (87.9%)** non-P-256-parent blast-radius finding directly against `data/badhop.rl`:
```python
import relate

db = relate.connect("data/badhop.rl", read_only=True)
rows = db.execute("""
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
""").fetchall()
print([dict(r) for r in rows])
# [{'active_tls_p256': 404, 'under_non_p256_parent': 355}]
```

---

## Setup and run

### Prerequisites
- **Python 3.11+** (tested on Python 3.13)
- **Node.js 20+** and `npm` (for the browser WASM app and Playwright E2E suite)

### 1. Clone & run the Python CLI against `data/badhop.rl`
```bash
git clone https://github.com/Kultzuki/BadHop.git
cd BadHop
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

# Global March 15, 2027 P-256 & Oct 2026 eMudhra blast radius
badhop blast-radius --date 2027-03-15
```

Try the flagship real-world audits:
```bash
# Audit the captured neo4j.com chain against March 15, 2027 (offline)
badhop audit --pem data/fixtures/neo4j_com_live.pem --host neo4j.com --date 2027-03-15 --caa pki.goog

# Live TLS handshake + March 15, 2027 audit against any public host
badhop live neo4j.com --date 2027-03-15

# Offline audit of a Linux/Docker CA bundle against Oct 2026 eMudhra/Sectigo leakage
badhop bundle-audit --bundle data/fixtures/legacy_container_ca_bundle.crt
```
*(Add `--json` to any subcommand for structured JSON output.)*

### 2. Run the Web WASM App locally
```bash
cd web
npm install
npm run dev
```
Open `http://localhost:5173` — the app hydrates all 6,295 CAs into `@relate/relate-wasm` in ~1.3s and loads the 5 real-world examples, interactive Trust Graph, Worldwide Impact explorer, and live `/api/fetch-cert` scanner.

### 3. Run the Full Verification Suites
```bash
# 32/32 deterministic Python engine, RFC 5280, CLI, and MCP stdio protocol tests
.venv/bin/pytest -v

# Production Vite build (0 TypeScript errors) + 10/10 Playwright E2E & security tests
cd web && npm run build && npm run test:e2e
```

---

## Agent-Native MCP Server (`badhop mcp`) & `SKILL.md`

BadHop includes an offline stdio Model Context Protocol (MCP) server backed directly by `data/badhop.rl` and a ready-to-use [`SKILL.md`](SKILL.md) teaching Claude Code, Cursor, Codex, and Antigravity agents how to audit TLS chains, inspect live hosts (with SSRF protection), check Docker `ca-certificates.crt` exposure, and run read-only openCypher queries with zero API keys.

Paste [`mcp_config.json`](mcp_config.json) into your MCP client configuration (replacing `<PATH_TO_REPO>` with your local checkout path):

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

**Exposed MCP tools:**
1. `audit_pem_chain(pem_chain, hostname="", date="2027-03-15", custom_bundle_pem="", caa_domains=[])`
2. `inspect_live_host(hostname, port=443, date="2027-03-15")`
3. `find_remediation(issuer_sha256, caa_domains=[], date="2027-03-15")`
4. `audit_ca_bundle_exposure(bundle_pem)`
5. `query_pki_cypher(cypher, params={})` *(read-only, 100-row cap, 5s statement timeout)*

---

## Why Relate (Not a Linear Checker or 350-Row Hash Set)

| Capability | Linear Port-443 Checker | **BadHop on Relate (`data/badhop.rl` + WASM)** |
| :--- | :--- | :--- |
| **Mode A: 5-Client Simulation** | Tests only the local OS store; blind to Firefox Remote Settings preloading (`1,851` intermediates). | Simulates **Windows Schannel**, **Chrome/Edge**, **Firefox** (Remote Settings preload + OneCRL), **Apple**, and **Custom Container Bundles** strictly from the server-sent chain. |
| **Mode B: 2-Verdict Remediation** | Reports "invalid" or blindly suggests chain swaps even when the direct issuer is blocked. | Strictly separates **`LEAF_REISSUANCE_MANDATORY`** (tainted direct issuer or AKI serial pinning) from **`CHAIN_SWAP_POSSIBLE`** (clean issuer with a verified non-P-256 cross-sign restoring all failing stores with zero regressions). |
| **DNS CAA Migration Readiness (RFC 8659)** | Requires separate DNS and CA lookups. | Traverses `(:CAADomain)<-[:AUTHORIZED_FOR_CAA]-(:CAOwner)<-[:OWNED_BY]-(:CACert)` to surface **Candidate Clean Issuers** matching applicable `issue`/`issuewild` records. |
| **RFC 5280 & RFC 9525 Verification** | Often skips Name Constraints, `keyCertSign`, or SAN checks on offline PEMs. | Enforces **RFC 9525** SAN hostname matching, **RFC 5280** Name Constraints, `pathLenConstraint`, `keyCertSign`, and §6.1 trust-anchor semantics offline in both Python and WASM. |
| **Cross-Owner SPKI Leakage** | Checks one cert SHA-256 at a time; misses sibling cross-signs under other CA Owners. | Multi-hop `(:CACert)-[:HAS_SPKI]->(:SPKI)<-[:HAS_SPKI]-(:CACert)` traversal exposes cross-owner leakage (e.g. **Oct 2026 eMudhra ↔ Sectigo**) still trusted by Docker bundles. |
| **Browser Privacy** | Uploads internal/staging certs to a remote server. | **100% offline in `@relate/relate-wasm`** inside a Dedicated Web Worker — Playwright-verified **0 outgoing HTTP requests** during private PEM audits. |

---

## Relate Capabilities, Third-Party Tools & AI Disclosure

- **Relate by Neo4j:** `relate-db` (`>=1.5.0`) persistent single-file graph database (`data/badhop.rl`) + `@relate/relate-wasm` in a Dedicated Web Worker; openCypher multi-hop path traversals (`*0..6`) and aggregations.
- **Third-Party Tools & Public Datasets (Zero Mock Data):** Python `cryptography`, `rich`, official `mcp` Python SDK, `pytest`; React 19, TypeScript, Vite 6, Tailwind CSS 4, `@peculiar/x509`, `lucide-react`, Playwright; official public datasets from [CCADB Data](https://github.com/crtsh/ccadb_data) (`AllCertificateRecordsCSVFormatV5`, yearly PEM archives, `AllCAAIdentifiersReportCSVV2`), [Mozilla Remote Settings Preloaded Intermediates](https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/intermediates/records), and [Mozilla OneCRL Revocations](https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records).
- **AI Assistance Disclosure:** **Google Antigravity** was used for AI-assisted software engineering, architecture refinement, and test authoring. **100% of BadHop's runtime execution is strictly deterministic** (cryptographic verification + openCypher graph traversals on real CCADB/Mozilla datasets) with zero LLMs or external API keys at runtime.

---

## License

Released under the [MIT License](LICENSE).
