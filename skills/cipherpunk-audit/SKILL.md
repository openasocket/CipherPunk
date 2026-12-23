---
name: cipherpunk-audit
description: "Read-only classical+PQC CBOM/SARIF audit, Mosca HNDL risk, and wire-budget scan. Never edits application source code."
argument-hint: "[target-dir] [--out <dir>] [--verbosity high-only|high-med|all] [--enclave]"
disable-model-invocation: true
---

# CipherPunk Audit (Strictly READ-ONLY)

You are running `/cipherpunk-audit` in **strictly READ-ONLY** mode. Do **not** modify application source code, IaC, or sibling `.<peer>.json` stores.

## Procedure

1. Run the zero-dependency deterministic scanner (defaults to `--verbosity high-med`, reporting **all** Critical/High Must-Fix and Medium Should-Fix findings; toggleable to `high-only`, `high-med`, or `all` via `--verbosity`, `/cipherpunk verbosity`, or `CIPHERPUNK_REPORT_VERBOSITY`):
   ```bash
   node engine/cli.js audit <target-dir> --json --out .local/cipherpunk
   ```
   Pass `--enclave` in air-gapped environments (zero outbound network), or `--format toon` (opt-in read-only tabular stdout `<= 8 KiB`; on-disk CBOM/SARIF/JSON artifacts stay JSON).
2. Review the compact `<= 8 KiB` JSON stdout summary and generated artifacts in `--out`:
   - `cbom.cdx.json` — CycloneDX 1.6 Cryptographic Bill of Materials (`cryptoProperties`).
   - `findings.sarif` — SARIF 2.1.0 directly ingestible by `TinFoil/engine/ingest/sarif.js`.
   - `findings.json` — Complete structured inventory of **all** Must-Fix (`critical`/`high`) and Should-Fix (`medium`) findings.
   - `CRYPTO.md` — Complete Must-Fix & Should-Fix findings inventory, runtime PQC readiness matrix, Mosca HNDL risk (`X + Y > Z`), cross-agent handoffs, and exception register with mandatory expiry dates.
   - `crew-handoffs.json` & `HANDOFFS.md` — Strictly censored cross-agent handoff briefs for relevant sibling personas (`TinFoil`, `EdgeLord`, `NeckBeard`, `InfraSmith`, `PropellerHead`, `RedLine`, `MeasureUp`, `RainMaker`).
3. Run wire-budget impact simulation and emit combined handoffs (including DB `VARCHAR`, cookie, header, and MTU impacts):
   ```bash
   node engine/cli.js wire-budget <target-dir> --json
   node engine/cli.js handoff <target-dir> --out .local/cipherpunk --json
   ```
4. Enrich findings read-only from sibling stores when present:
   - `.redline.json` — data retention TTLs (`X`) for Mosca Theorem HNDL risk.
   - `.neckbeard.json` — `[ext]->[int]` boundary bridges.
   - `.tinfoil.json` / `.infrasmith.json` / `.propellerhead.json` / `.rainmaker.json` — existing threat surface, edge TLS posture, and scope constraints.
   - `.crew/graph.json` (legacy `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`) — reachability; if missing (`CREW_GRAPH_NAVIGATION_MODE!=disabled`, `command -v crew-graph`), bootstrap via `crew-flashmob graph build` (refresh: `crew-flashmob graph refresh`) when `$CREW_CONFIG_DIR/graph-owner.json` has `owner: "crew-flashmob"`, else `crew-graph build --json --owner cipherpunk --respect-owner`; else emit 1-line `GRAPH-ABSENT: no reachability/sink analysis (reason=<...>)` in COVERAGE / Not checked.

## Deliverable & Cross-Agent Handoffs

Stay strictly focused on **cryptography and its usage in applications**. Report **all** Must-Fix (`critical`/`high`) and Should-Fix (`medium`) findings — classical implementation bugs (`CP-CLS-*`) first (Wave 0 blockers), then PQC readiness & HNDL findings (`CP-PQC-*`), runtime/container readiness gaps, and wire-budget overflows. Always include a **Cross-Agent Handoffs** table for every relevant sibling agent (`TinFoil`, `EdgeLord`, `NeckBeard`, `InfraSmith`, `PropellerHead`, `RedLine`, `MeasureUp`, `RainMaker`):
- **In a Crew FlashMob:** Post the `[CREW-SYNC] cipherpunk -> <target>` handoff lines onto the active `.crew/flashmob/<name>/board.md` pointing to `crew-handoffs.json` and `findings.sarif`.
- **Running Singularly (Solo):** Surface the full handoff table + follow-up commands/artifacts directly in your report.

Emit `[CIPHERPUNK-CRYPTO]`, `[CREW-SYNC]`, and `[CREW-PUSHBACK]` (if broken classical crypto or unmitigated HNDL is found).
