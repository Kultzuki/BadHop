# Devpost Submission Copy — BadHop

---

## Project Name
**BadHop**

## Tagline *(55 characters — under 60-char limit)*
Graph-native offline Web PKI auditor on Relate by Neo4j

---

## Inspiration — The Real December 2026 Web PKI Crisis

Between **December 3–5, 2026**, Chrome and Edge announced they will distrust **all ECDSA P-256 CA keys (roots and intermediates)** starting **March 15, 2027** with zero grandfathering—affecting roughly **25% of the public web**, including `neo4j.com` itself (currently signed by Google Trust Services' P-256 intermediate `WE1`). Just weeks earlier, Windows announced its **February 23, 2027** cutoff removing P-256 roots, and in **October 2026**, a weak-key incident forced browsers to immediately block compromised **eMudhra** CAs that had been cross-signed by **Sectigo**—leaving unpatched Linux and Docker `ca-certificates.crt` bundles silently exposed.

Standard port-443 SSL checkers and 350-row root hash sets fail completely here:
1. They only check a single linear chain against one OS store—missing split-brain bugs where **Firefox** silently masks a missing intermediate via its `1,851` Remote Settings preloaded intermediates while Chrome, Windows, and Apple break.
2. They cannot distinguish a **chain-swap fix** (zero leaf re-issuance) from a **mandatory leaf re-issuance** (when the direct issuing CA itself is P-256 or revoked).
3. They check one certificate SHA-256 at a time, missing **cross-owner SPKI leakage** where a compromised public key is cross-signed under another CA Owner still trusted by container root bundles.
4. Web-based checkers require uploading sensitive internal/staging PEM chains to a third-party server.

Web PKI trust isn't a linear list—it's a cyclic, multi-owner **Directed Multigraph** joined by shared Subject Public Key Info (`SPKI`) hashes. It belongs in **Relate by Neo4j**.

---

## What It Does (and What Connects to What)

**BadHop** compiles official public PKI datasets (**CCADB V5**, yearly PEM archives, **CCADB CAA V2**, **Mozilla Remote Settings Preloaded Intermediates**, and **Mozilla OneCRL**) into a cryptographically verified graph with **zero mock or synthetic data**:

- **Nodes**: `6,295` `(:CACert)` · `5,449` `(:SPKI)` · `173` `(:CAOwner)` · `152` `(:CAADomain)`
- **Edges**:
  - `(:CACert)-[:VERIFIED_SIGNED_BY]->(:CACert)` (`11,729` edges — verified byte-for-byte DER `IssuerDN == SubjectDN` **and** actual cryptographic signatures)
  - `(:CACert)-[:HAS_SPKI]->(:SPKI)` (`6,295` edges — links cross-signed siblings across CA Owners)
  - `(:CACert)-[:OWNED_BY]->(:CAOwner)` (`6,295` edges)
  - `(:CAOwner)-[:AUTHORIZED_FOR_CAA]->(:CAADomain)` (`200` edges — powers DNS CAA migration readiness)

With this graph, BadHop delivers three tightly integrated surfaces:
1. **100% Offline Browser WASM App (`@relate/relate-wasm`)**:
   - **Trust Path Auditor**: Simulates **Windows Schannel**, **Chrome/Edge**, **Firefox** (Remote Settings preload + OneCRL), **Apple**, and **Custom Container Bundles** (`ca-certificates.crt`) across time (`Today`, `Feb 23 · Win`, `Mar 15 · Chrome`) with interactive multi-hop SVG trust graphs and plain-English remediation (`Swap Chain File — No Re-Issue Needed` vs. `Issue a New Certificate` + `Ready Today · No DNS Edit Needed`).
   - **Global PKI Explorer & CA Kill-Switch Simulator**: Live openCypher aggregations over all 6,295 CAs showing the `404` active TLS P-256 intermediates by CA Owner, `101` multi-owner cross-signed SPKIs, and a live "What-If" Kill-Switch across all 173 CA Owners.
   - **Relate Cypher Console**: Built-in interactive openCypher drawer showing every live query and sub-10ms execution time.
2. **Local Python CLI (`badhop`)**: `badhop live`, `badhop audit`, `badhop blast-radius`, and `badhop bundle-audit` (Rich terminal tables + `--json`) powered by persistent `data/badhop.rl`.
3. **Agent-Native Stdio MCP Server (`badhop mcp`)**: Exposes 5 deterministic tools (`audit_pem_chain`, `inspect_live_host`, `find_remediation`, `audit_ca_bundle_exposure`, `query_pki_cypher`) so AI coding agents can inspect TLS infrastructure against `data/badhop.rl` with zero API keys.

---

## How We Built It with Relate

- **Persistent Single-File Graph (`data/badhop.rl`, 19.11 MB)**: Built with `relate-db` 1.5.0 via `pipeline/build_badhop_db.py`. Raw PEM blobs are intentionally excluded so the database stays lean and fast while preserving full X.509 metadata, SPKI/cert SHA-256 fingerprints, RFC 5280 constraints, trust-store flags, OneCRL revocations, and Firefox preload markers.
- **Browser-Local WASM Engine (`@relate/relate-wasm`)**: A 1.96 MB gzipped graph seed (`web/public/data/badhop-graph.json.gz`) hydrates into `RelateDb` inside a **Dedicated Web Worker** in ~1.3s. Pasted PEMs and Docker `ca-certificates.crt` bundles are parsed locally with `@peculiar/x509` and queried against the local Relate WASM instance—zero backend, zero data exfiltration.
- **Zero-Key Agent Tooling (`mcp` SDK)**: `badhop mcp` opens `data/badhop.rl` directly over stdio, including a read-only openCypher escape hatch (`query_pki_cypher`) with write-keyword blocking and a 100-row cap.

---

## Challenges & Real Cryptographic Edge Cases Solved

1. **Strict Mode A vs. Mode B Separation (Preventing False Chain-Swap Advice)**:
   - On March 15, 2027, Chrome/Edge distrusts **P-256 CA keys** (not P-256 leaf server keys), whereas Windows removes only P-256 roots on Feb 23, 2027.
   - If a site's direct issuing intermediate `I₁` (like `WE1` on `neo4j.com`) is itself P-256, revoked, or expired—or if the leaf's AKI pins `authorityCertSerialNumber`—no cross-sign swap can save it. BadHop strictly emits `LEAF_REISSUANCE_MANDATORY` and queries `(:CAOwner)-[:AUTHORIZED_FOR_CAA]->(:CAADomain)` to check whether existing DNS CAA records already permit a clean RSA/P-384 issuer. Only when `I₁` is clean does Mode B traverse CCADB for a non-P-256 `CHAIN_SWAP_POSSIBLE` path.
2. **Firefox Remote Settings Preloading Masking**:
   - Mode A strictly never injects unsent CCADB intermediates into Chrome, Windows, Apple, or Custom Container handshakes—**only Firefox Mode A** includes the `1,851` Mozilla Remote Settings preloaded intermediates, accurately flagging `FRAGILE` when a misconfigured server omits an intermediate that only Firefox can heal.
3. **RFC 5280 Name Constraints, PathLen & Trust Anchor Semantics**:
   - Trust-anchor self-signatures are not re-verified (RFC 5280 §6.1), while every CA-to-CA edge requires both byte-for-byte DER `IssuerDN == SubjectDN` and cryptographic signature verification, plus RFC 5280 Name Constraints and `pathLenConstraint` enforcement.
4. **Cycle-Proof SPKI Traversals**:
   - Real-world PKI cross-signing forms cycles (`A ↔ B`). Every Cypher traversal caps depth (`*0..6`) and tracks visited `spki_sha256` sets so mutual cross-signs never loop.
5. **90-Day Leaf Policy Projection**:
   - Live leaf certificates captured in December 2026 naturally expire before March 15, 2027. BadHop clearly separates leaf expiry from CA-key policy projection so operators see immediately that renewing the leaf under the same P-256 intermediate (`WE1`) will still break Chrome/Edge on March 15, 2027.

---

## Verification & Reproducibility Metrics

- **Python Engine & MCP Protocol Suite**: `.venv/bin/pytest -v` — **12/12 passing** (covers Mode A 5-client verdicts, Mode B `CHAIN_SWAP_POSSIBLE` vs `LEAF_REISSUANCE_MANDATORY`, Firefox preload masking, Oct 2026 eMudhra/Sectigo cross-owner leakage, CAA migration readiness, cycle-proof traversal, and stdio MCP tool contracts).
- **Playwright Production E2E & Privacy Proof**: `cd web && npm run build && npm run test:e2e` — boots the production Vite build, verifies Relate WASM hydration (`6,295 CAs · Offline · 0 B sent`), walks all 5 real-world case studies, pastes a private PEM into the Custom PEM drawer across timeline toggles, and asserts **0 outgoing HTTP requests (0 bytes uploaded)** and **0 console/page errors**.
- **Zero API Keys Required**: Every CLI command, test suite, MCP tool, and browser demo runs completely offline out of the box.

---

## Relate Capabilities, Third-Party Tools & AI Disclosure

- **Relate by Neo4j**: `relate-db` 1.5.0 embedded `.rl` single-file database (`data/badhop.rl`), `@relate/relate-wasm` in a Dedicated Web Worker, openCypher multi-hop path traversals (`*0..6`) and aggregations.
- **Third-Party Tools & Datasets**: Python `cryptography`, `rich`, official `mcp` Python SDK, `pytest`; React 19, TypeScript, Vite 6, Tailwind CSS 4, `@peculiar/x509`, `lucide-react`, Playwright; official public datasets from **CCADB** (`crtsh/ccadb_data`), **Mozilla Remote Settings**, and **Mozilla OneCRL**.
- **AI Assistance Disclosure**: **Google Antigravity** was used for AI-assisted software engineering, architecture design, and test writing. **100% of BadHop's runtime execution is strictly deterministic** (cryptographic X.509 verification + openCypher graph queries on real public PKI data) with **zero LLMs and zero paid API keys**.
