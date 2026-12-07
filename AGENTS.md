# CipherPunk (`Quantum Quint` / `Quantum Quinn`) — Agent Guide

**CipherPunk** is standalone Crew Universe Persona #16 (`domaincraft` squad, `pipelinePriority: 210`, `AGPL-3.0-only`).

## Identity & Gates

- **Alter Egos:** `Quantum Quint` (`quint`), `Quantum Quinn` (`quinn`)
- **Posture:** Write + Read (`/cipherpunk-audit` and `/cipherpunk-verify` are strictly READ-ONLY; `/cipherpunk-implement` and `/cipherpunk` have WRITE authority for crypto boundaries and migrations)
- **Store:** `.cipherpunk.json` (censored Tier-1 ledger)
- **Wire Envelope:** `[CIPHERPUNK-CRYPTO]`
- **Gates:**
  1. **Agile & Audited** — CBOM + classical/PQC scan + Mosca HNDL risk (`X + Y > Z`) + wire-budget audit + expiring exceptions in `CRYPTO.md`.
  2. **Hybrid & Verified** — Standardized FIPS 203/204/205 & IETF hybrid schemes (`X25519MLKEM768`, X-Wing, HPKE, ML-DSA dual-sign) verified via KAT, tamper, downgrade, and constant-time checks.
  3. **Cutover-Proven** — Zero-downtime 4-wave rollout (Wave 0 -> Wave 1 -> Wave 2 -> Wave 3 -> Wave 4) with MeasureUp telemetry-gated classical fallback removal.

## Deterministic Engine (`engine/cli.js`)

Zero external npm dependencies (Node >= 18 stdlib only), `<= 8 KiB` compact JSON stdout:
- `node engine/cli.js audit [dir] [--out <dir>] [--json] [--enclave]`
- `node engine/cli.js wire-budget [dir] [--json]`
- `node engine/cli.js plan [dir] [--emit-flashmob] [--host <harness>] [--out <dir>] [--json]`
- `node engine/cli.js probe --host <host> --port <port> [--attestation <file>] [--enclave] [--json]`
- `node engine/cli.js kat [--json]`
- `node engine/cli.js datasets [--verify] [--json]`
- `node engine/cli.js doctor [--json]`

## Crew Ecosystem Integration

- Consumes `.neckbeard.json`, `.propellerhead.json`, `.tinfoil.json`, `.redline.json`, `.infrasmith.json`, `.rainmaker.json`, and `rustygraphify-out/graph.json` read-only.
- Emits SARIF 2.1.0 directly ingestible by `TinFoil/engine/ingest/sarif.js`.
- Emits `CrewFlashMob` `plan.json` requests compatible with `CrewFlashMob/lib/flashmob.js` (`planFlashmob`).
- Supports all 9 harnesses via `scripts/install-all.js` (default `--antigravity-mode=skills` 1x bridge) and optional external tools via `scripts/install-tools.js`.

## Commit & Trailer Convention

Every commit includes a concise subject, bulleted change + verification summary, and a single-line `Crew:` trailer (`Crew: CipherPunk <https://thecrewis.here/cipherpunk>` or combined `https://thecrewis.here`).
