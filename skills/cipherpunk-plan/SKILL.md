---
name: cipherpunk-plan
description: "Generate zero-downtime 4-wave PQC migration plans, wire-budget impact reports, and CrewFlashMob plan.json payloads."
argument-hint: "[target-dir] [--emit-flashmob] [--host <harness>] [--out <dir>]"
disable-model-invocation: true
---

# CipherPunk Plan (Zero-Downtime 4-Wave Migration)

Build a deterministic, rollback-safe 4-wave migration plan grounded in CBOM + wire-budget evidence.

## Procedure

1. Run the migration planner:
   ```bash
   node engine/cli.js plan <target-dir> --json --out .local/cipherpunk
   ```
2. To coordinate multi-persona execution via CrewFlashMob, add `--emit-flashmob`:
   ```bash
   node engine/cli.js plan <target-dir> --emit-flashmob --host antigravity --out .local/cipherpunk --json
   ```
   This emits a schema-valid `CrewFlashMob` `plan.json` request (compatible with `CrewFlashMob/lib/flashmob.js` `planFlashmob`) with disjoint ownership slices across `crypto` (`cipherpunk`), `decompose` (`propellerhead`), `implement` (`neckbeard`), `infra` (`infrasmith`), `audit` (`edgelord`), and `metrics` (`measureup`).
3. Verify the 4-wave DAG ordering:
   - **Wave 0**: Fix classical implementation bugs (`CP-CLS-*`) + CI freeze prohibiting new legacy RSA/ECDSA/un-versioned keys.
   - **Wave 1**: Introduce single crypto-agility boundary module + `{ v, alg, kid }` envelope schema.
   - **Wave 2**: Enable PQ-hybrid edge TLS (`X25519MLKEM768`) + dual-read / dual-verify across services.
   - **Wave 3**: Switch to PQ-hybrid write + idempotent background re-encryption pipeline.
   - **Wave 4**: MeasureUp telemetry-gated classical fallback removal + rollback drill receipt.

## Crew Collaboration

Consume `.propellerhead.json`, `.infrasmith.json`, `.redline.json`, and `.rainmaker.json` read-only. Emit `[CIPHERPUNK-CRYPTO]` and `[CREW-SYNC]` with exact wave gates and wire-budget constraints.
