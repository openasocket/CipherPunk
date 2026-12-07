---
name: cipherpunk-audit
description: "Read-only classical+PQC CBOM/SARIF audit, Mosca HNDL risk, and wire-budget scan. Never edits application source code."
argument-hint: "[target-dir] [--out <dir>] [--enclave]"
disable-model-invocation: true
---

# CipherPunk Audit (Strictly READ-ONLY)

You are running `/cipherpunk-audit` in **strictly READ-ONLY** mode. Do **not** modify application source code, IaC, or sibling `.<peer>.json` stores.

## Procedure

1. Run the zero-dependency deterministic scanner:
   ```bash
   node engine/cli.js audit <target-dir> --json --out .local/cipherpunk
   ```
   Pass `--enclave` in air-gapped environments (zero outbound network).
2. Review the compact `<= 8 KiB` JSON stdout summary and generated artifacts in `--out`:
   - `cbom.cdx.json` — CycloneDX 1.6 Cryptographic Bill of Materials (`cryptoProperties`).
   - `findings.sarif` — SARIF 2.1.0 directly ingestible by `TinFoil/engine/ingest/sarif.js`.
   - `CRYPTO.md` — Crypto inventory, runtime PQC readiness matrix, Mosca HNDL risk (`X + Y > Z`), and exception register with mandatory expiry dates.
3. Run wire-budget impact simulation for affected cookies, HTTP headers, JWTs, DB columns, and QUIC/TLS MTU:
   ```bash
   node engine/cli.js wire-budget <target-dir> --json
   ```
4. Enrich findings read-only from sibling stores when present:
   - `.redline.json` — data retention TTLs (`X`) for Mosca Theorem HNDL risk.
   - `.neckbeard.json` — `[ext]->[int]` boundary bridges.
   - `.tinfoil.json` / `.infrasmith.json` / `.propellerhead.json` / `.rainmaker.json` — existing threat surface, edge TLS posture, and scope constraints.
   - `rustygraphify-out/graph.json` — symbol/file reachability enrichment.

## Deliverable & Wire Output

Report classical implementation bugs (`CP-CLS-*`) first (always Wave 0 blockers), then PQC readiness & HNDL findings (`CP-PQC-*`), runtime/container readiness gaps, and wire-budget overflows. Emit `[CIPHERPUNK-CRYPTO]` and `[CREW-PUSHBACK]` if broken classical crypto or unmitigated HNDL is found.
