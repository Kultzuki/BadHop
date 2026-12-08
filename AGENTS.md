# AGENTS.md — BadHop Engineering Rules

This file defines **strict, non-negotiable engineering rules** that EVERY future agent and subagent working in this repository must obey.

## 1. NO MOCK OR SYNTHETIC PKI DATA
All Web PKI CA nodes and edges MUST come from real, official public datasets:
- **CCADB Data**: https://github.com/crtsh/ccadb_data
  - `data/AllCertificateRecordsCSVFormatV5`
  - Yearly `AllCertificatePEMsCSVFormat_NotBeforeYear_YYYY`
  - `data/AllCAAIdentifiersReportCSVV2`
- **Mozilla Remote Settings Preloaded Intermediates**:
  - https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/intermediates/records
- **Mozilla OneCRL Revocations**:
  - https://firefox.settings.services.mozilla.com/v1/buckets/security-state/collections/onecrl/records

Never fabricate, mock, or synthesize CA certificates, trust stores, or revocation records in production data. The committed database (`data/badhop.rl`), WASM seed (`web/public/data/badhop-graph.json.gz`), and all 5 demo fixtures (`data/fixtures/`) must contain 100% real public PKI data; ephemeral in-memory X.509 certificates are permitted strictly inside `tests/` for RFC 5280 / RFC 9525 negative unit tests (Name Constraints, `pathLenConstraint`, AKI serial pinning, SAN hostname mismatch, `keyCertSign`, and forged-leaf signature rejection).

## 2. EXACT RELATE PACKAGES & APIs
- **Python**: `pip install relate-db`, imported as `import relate`, opened via `db = relate.connect("data/badhop.rl")` or `relate.connect(":memory:")`.
- **Browser WASM**: `npm install @relate/relate-wasm`, initialized in a **Dedicated Web Worker ONLY** via:
  ```js
  import init, { RelateDb } from "@relate/relate-wasm";
  await init();
  const db = new RelateDb();
  ```
  Serve `relate_bg.wasm` as an untouched static file in `web/public/`.
- **Never guess API names**: Always check installed `relate-db` and `@relate/relate-wasm` method signatures directly in Python/Node before writing code.

## 3. CRYPTOGRAPHIC & RFC 5280 CORRECTNESS
- **Strict Edge Verification**: Never link CA-to-CA edges solely by DN string or AKI/SKI match. Verify **byte-for-byte DER `IssuerDN == SubjectDN`** AND verify **actual cryptographic signatures** for `:VERIFIED_SIGNED_BY` edges. Do **NOT** re-verify self-signatures on trust-anchor roots (RFC 5280 §6.1).
- **March 15, 2027 P-256 Distrust Scope**: Never treat ECDSA P-256 **leaf** server keys as distrusted for March 15, 2027 — **ONLY P-256 CA keys (roots & intermediates)** are distrusted by Chrome/Edge on March 15, 2027. Note that the **Chrome/Edge store trusts 3 P-256 roots** (`Amazon Root CA 3`, `GlobalSign ECC Root CA - R4`, `e-Szigno Root CA 2017`), while the **Microsoft Windows Trusted Root Program snapshot contains 5 P-256 root certificates across 4 distinct keys** (those 3 plus `Trustwave Global ECC P256 Certification Authority` and legacy `GlobalSign` `bec94911...`); our `windows_schannel` Feb 23, 2027 policy gate consistently removes all Microsoft-trusted P-256 roots.
- **Mode A (Strict Client-View Simulation)**: NEVER injects unsent CCADB cross-certs into Chrome/Windows/Apple/Custom-Bundle handshakes. **Only Firefox Mode A** includes Mozilla Remote Settings preloaded intermediates.
- **Mode B (Remediation Discovery)**: MUST strictly separate:
  - **(a) `LEAF_REISSUANCE_MANDATORY`**: when the direct issuing intermediate `I_1` itself is P-256 / revoked / expired OR when the leaf AKI pins `authorityCertSerialNumber`, vs.
  - **(b) `CHAIN_SWAP_POSSIBLE`**: ONLY when direct issuer `I_1` is clean (RSA/P-384) and CCADB holds a valid non-P-256 cross-sign path from `(I_1.SubjectDN, I_1.SPKI)` to trusted roots.
- **DNS CAA**: `AllCAAIdentifiersReportCSVV2` is NEVER checked during TLS path validation; it is ONLY used in the Re-Issuance Migration Readiness assistant when `LEAF_REISSUANCE_MANDATORY` occurs.
- **Cycle-Proof Cypher**: Every Cypher path traversal must cap depth (`*0..6`) and prevent revisiting the same `spki_sha256` twice.

## 4. KEEP `.rl` AND WASM SEED LEAN
Never store raw PEM blobs inside `.rl` or the WASM JSON seed. Store only parsed fields, hashes, constraints, and trust/revocation flags.
