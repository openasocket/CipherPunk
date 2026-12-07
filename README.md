# CipherPunk (`Quantum Quint` / `Quantum Quinn`)

<p align="center">
  <img src="assets/cipherpunk.svg" alt="CipherPunk Emblem" width="96" height="96" />
</p>

**Standalone Crew Universe Persona #16 (`domaincraft`)** — Applied Cryptography, Post-Quantum Readiness (FIPS 203/204/205), CBOM/SARIF Auditing, Wire-Budget Simulation, and Zero-Downtime Crypto-Agility Migrations.

Licensed under **`AGPL-3.0-only`**. Zero external npm runtime dependencies (Node.js >= 18 stdlib only).

## Gates & Posture

- **Agile & Audited** — Deterministic CBOM (`CycloneDX 1.6`), `SARIF 2.1.0` (TinFoil-ingestible), Mosca Theorem HNDL risk (`X + Y > Z`), runtime/container PQC matrix, and `CRYPTO.md` with mandatory exception expiry dates.
- **Hybrid & Verified** — Standardized FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), and IETF `X25519MLKEM768` / X-Wing / HPKE wrappers verified by offline KAT, tamper, downgrade, dual-read, and constant-time checks.
- **Cutover-Proven** — Rollback-safe 4-wave migration planner (Wave 0 -> Wave 4) with `--emit-flashmob` generating `CrewFlashMob`-compatible `plan.json` requests.
- **Write + Read Split** — `/cipherpunk-audit` and `/cipherpunk-verify` are strictly read-only; `/cipherpunk-implement` (and `/cipherpunk`) holds write authority for crypto boundaries, `{ v, alg, kid }` envelopes, constant-time fixes, and re-encryption pipelines.

## Quick Start

```bash
# Run classical + PQC CBOM/SARIF audit (<= 8 KiB compact JSON stdout)
node engine/cli.js audit . --out .local/cipherpunk --json

# Simulate PQC wire-size impact on cookies, headers, JWTs, DB columns, and MTU
node engine/cli.js wire-budget . --json

# Generate zero-downtime 4-wave migration plan + CrewFlashMob request
node engine/cli.js plan . --emit-flashmob --out .local/cipherpunk --json

# Run air-gapped NIST PQC catalog integrity & KAT/property harness
node engine/cli.js kat --json

# Probe loopback TLS endpoint for X25519MLKEM768 & cert chain PQC posture
node engine/cli.js probe --host 127.0.0.1 --port 8443 --json

# Inspect local runtimes and catalog health
node engine/cli.js doctor --json

# Install across all 9 AI harnesses & Crew Registry
node scripts/install-all.js --dry-run

# Run full Tier 1-3 test suite
npm test
```

## Skills

| Skill | Posture | Purpose |
| --- | --- | --- |
| `/cipherpunk` | Write + Read | Primary persona controller & level/alter-ego switch (`quint`/`quinn`) |
| `/cipherpunk-audit` | **Read-Only** | CBOM, SARIF 2.1.0, Mosca HNDL risk, runtime readiness & wire-budget scan |
| `/cipherpunk-plan` | Read / Plan | 4-wave zero-downtime migration DAG + `CrewFlashMob` `plan.json` |
| `/cipherpunk-implement` | **Write** | Crypto-agility boundaries, `{ v, alg, kid }` envelopes, hybrid wrappers, re-encryption |
| `/cipherpunk-verify` | **Read-Only** | KAT/property harness, tamper/downgrade checks, attested TLS PQC probing |
| `/cipherpunk-memory` | Store | Censored `.cipherpunk.json` ledger, exception expiries & `memory/agents/cipherpunk` |

## Documentation

- [`SPEC.md`](SPEC.md) — Architecture, rule taxonomy, Mosca HNDL math, and enclave invariants.
- [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) — Wire envelopes (`[CIPHERPUNK-CRYPTO]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`) and sibling store contracts.
- [`INSTALL.md`](INSTALL.md) — 9-harness sync, Antigravity 1x mode, and optional external tool installer.
- [`AGENTS.md`](AGENTS.md) — Agent operating instructions.
