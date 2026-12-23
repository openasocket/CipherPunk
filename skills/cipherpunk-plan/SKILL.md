---
name: cipherpunk-plan
description: "Generate zero-downtime 4-wave PQC migration plans, wire-budget impact reports, and CrewFlashMob plan.json payloads."
argument-hint: "[target-dir] [--emit-flashmob] [--host <harness>] [--out <dir>]"
disable-model-invocation: true
---

# CipherPunk Plan (Zero-Downtime 4-Wave Migration)

Build a deterministic, rollback-safe 4-wave migration plan grounded in CBOM + wire-budget evidence.

## Procedure

1. Run the migration planner (automatically adapts to **standalone** solo ownership or **Crew Ensemble** multi-persona ownership):
   ```bash
   node engine/cli.js plan <target-dir> --json --out .local/cipherpunk
   ```
   Pass `--standalone` to force solo CipherPunk ownership across all waves regardless of installed peers, or `--format toon` for denser `<= 8 KiB` tabular stdout (on-disk JSON artifacts stay JSON).
2. Optional multi-persona swarm coordination: when **CrewFlashMob** is installed, add `--emit-flashmob`:
   ```bash
   node engine/cli.js plan <target-dir> --emit-flashmob --host antigravity --out .local/cipherpunk --json
   ```
   This emits a schema-valid `CrewFlashMob` `plan.json` request with disjoint ownership slices across `crypto` (`cipherpunk`), `decompose` (`propellerhead`), `implement` (`neckbeard`), `infra` (`infrasmith`), `audit` (`edgelord`), and `metrics` (`measureup`).
3. Verify the 4-wave DAG ordering (all executable standalone by CipherPunk, or accelerated by peers):
   - **Wave 0**: Fix classical implementation bugs (`CP-CLS-*`) + CI freeze prohibiting new legacy RSA/ECDSA/un-versioned keys.
   - **Wave 1**: Introduce single crypto-agility boundary module + `{ v, alg, kid }` envelope schema.
   - **Wave 2**: Enable PQ-hybrid edge TLS (`X25519MLKEM768`) + dual-read / dual-verify across services.
   - **Wave 3**: Switch to PQ-hybrid write + idempotent background re-encryption pipeline + `v1_read_count`/`v2_write_count` telemetry.
   - **Wave 4**: Telemetry-gated classical fallback removal (standard app/OTel/Prometheus counters standalone, or MeasureUp when installed) + rollback drill receipt.

## Cross-Agent Handoffs & Crew Collaboration

Default reporting includes **all** Must-Fix (`critical`/`high`) and Should-Fix (`medium`) findings (`--min-severity medium`) and automatically writes `crew-handoffs.json` and `HANDOFFS.md` alongside `migration-plan.json` (and enriches every `plan.json` slice when `--emit-flashmob` is set).
- **In a Crew FlashMob:** Post `[CREW-SYNC]` handoff lines onto the active `.crew/flashmob/<name>/board.md` so `PropellerHead`, `NeckBeard`, `InfraSmith`, `EdgeLord`, `MeasureUp`, `TinFoil`, `RedLine`, and `RainMaker` immediately act on their crypto-relevant findings.
- **Running Singularly (Solo):** Surface the full **Cross-Agent Handoffs** table and artifact paths directly in your plan output so sibling agents can be invoked with full cryptographic context.
- When sibling stores (`.propellerhead.json`, `.infrasmith.json`, `.redline.json`, `.rainmaker.json`) are present, consume them read-only to enrich wave gates; when absent, rely on CipherPunk's built-in CBOM, retention scan, and wire-budget engine. Emit `[CIPHERPUNK-CRYPTO]` and `[CREW-SYNC]` with exact wave gates, wire-budget constraints, and sibling handoffs.
