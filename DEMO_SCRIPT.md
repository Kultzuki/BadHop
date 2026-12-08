# BadHop — 1:50 Hackathon Demo Script

> **Total Runtime:** `1:50` (strictly under Devpost's `2:00` limit)
> **Setup before recording:**
> - Browser open to production BadHop WASM app at `1440×900` (hydrated, `neo4j.com` loaded, DevTools ready to toggle on `Network` tab).
> - Split terminal ready with `.venv` active (`badhop live neo4j.com --date 2027-03-15` + MCP client / agent call ready).

---

## `0:00–0:20` · The Hook (Real December 2026 Crisis)
**Visual:** Start on BadHop landing view (`neo4j.com` Live TLS loaded on `Mar 15 · Chrome`). Briefly hover over the top timeline pills (`Today`, `Feb 23 · Win`, `Mar 15 · Chrome`).

**Voiceover:**
> "Between December 3rd and 5th, 2026, Chrome and Edge announced they're distrusting all ECDSA P-256 CA keys on March 15, 2027—hitting about a quarter of the web, including `neo4j.com`. And just two months ago, the October 2026 eMudhra weak-key incident left Docker containers exposed through Sectigo cross-signs. Linear port-443 checkers miss all of this because Web PKI isn't a chain—it's a cyclic cross-signed graph. So we built **BadHop** on **Relate by Neo4j**."

---

## `0:20–0:50` · Live WASM Demo: `neo4j.com` vs. `Easy Chain Swap`
**Visual:**
- `0:20`: Point to `neo4j.com` (`Action Needed Before March 15, 2027`, `Chrome & Edge: Blocked Mar 15`) and scroll smoothly to Step 2 (`WE1` marked `Blocked Mar 15`) and Step 3 (`No DNS Changes Needed — Ready Today`).
- `0:35`: Click **`Easy Chain Swap`** in the examples bar. Watch the dashed emerald **`Swap Here`** arc animate to `SSL.com TLS ECC Root CA 2022` and the verdict flip to **`Easy Fix: Swap Your Chain File`**.

**Voiceover:**
> "Everything you're seeing runs 100% locally in `@relate/relate-wasm` inside a Web Worker—6,295 real CCADB CAs and 11,729 signature-verified edges. On `neo4j.com`, `WE1` is a P-256 intermediate, so Chrome fails on March 15. BadHop knows a chain swap can't bypass a blocked direct signer—it prescribes **Issue a New Certificate** and checks CCADB DNS CAA records to confirm **Ready Today · No DNS Edit Needed**. Now compare that to **SSL.com Cross-Sign**: here the direct signer is clean P-384, just routed through an expiring P-256 root. Relate traverses `:HAS_SPKI` and finds a dashed-emerald alternate cross-sign—**Swap Chain File, zero re-issuance needed**."

---

## `0:50–1:15` · Hacked CA in Docker + 0-Byte Privacy Proof
**Visual:**
- `0:50`: Click **`Hacked CA in Docker`**. Show the 6-node Sectigo ↔ eMudhra shared-key diamond, all 4 browsers `Blocked`, and **`Docker / Server: Exposed`**.
- `1:02`: Open **DevTools → Network** tab (clear log), click **`Audit a Private Server / Docker File (100% Offline)`**, paste a PEM chain, and click **`Run Offline Audit`**. Point to the completely empty Network tab (`0 requests · 0 B transferred`).

**Voiceover:**
> "Next, the real **October 2026 eMudhra** incident. All four browsers block this compromised key via OneCRL, but Relate's shared-SPKI traversal exposes how a Sectigo cross-sign leaves an unpatched Docker `ca-certificates.crt` bundle **EXPOSED** across two live paths. And because the entire Relate graph lives in WebAssembly—watch DevTools Network as I audit a private PEM chain—**zero outgoing requests, zero bytes uploaded**."

---

## `1:15–1:35` · Worldwide Impact, Simulator & Developer Cypher Console
**Visual:**
- `1:15`: Click **`Worldwide Impact`** tab. Show the KPI strip (`404` active P-256 issuers, `101` cross-signed authorities), the **Top Affected Certificate Authorities** bar chart, and **"What If a Certificate Authority Gets Hacked?"** (Sectigo selected: `989` downstream CAs hit, `28` survive via cross-sign).
- `1:27`: Switch back to **`Check a Website`** and expand **`Developer & Relate Graph Details`** to reveal the live Relate WASM Cypher console and sub-2ms execution time.

**Voiceover:**
> "In **Global PKI Explorer**, live openCypher aggregations map all 404 P-256 intermediates and power a **CA Kill-Switch Simulator** across all 173 real CA Owners—showing downstream blast radius and cross-sign survivors in real time. Every verdict is inspectable in the built-in **Relate Cypher Console**, executing in milliseconds right in the browser."

---

## `1:35–1:50` · CLI + Agent-Native MCP Server Close
**Visual:**
- `1:35`: Switch to split terminal:
  - Left pane: `badhop live neo4j.com --date 2027-03-15` printing the Rich verdict table from `data/badhop.rl`.
  - Right pane: AI agent invoking BadHop's stdio MCP tools (`inspect_live_host` / `audit_ca_bundle_exposure`) against `data/badhop.rl`.
- `1:45`: End card with **BadHop** title, GitHub repo URL, and Live Offline WASM Demo URL.

**Voiceover:**
> "The exact same single-file `data/badhop.rl` graph powers our `badhop` Python CLI and a 5-tool stdio MCP server so AI coding agents can audit live hosts and Docker bundles deterministically with zero API keys. Try **BadHop** offline today at the link below."
