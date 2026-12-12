# CipherPunk Technical Specification (v0.2.6)

## 1. Overview

CipherPunk (`Quantum Quint` / `Quantum Quinn`) is a standalone, zero-dependency Node.js (>= 18) applied cryptography and post-quantum readiness persona for the Crew Universe, licensed under `AGPL-3.0-only`.

## 2. Architecture

| Component | Path | Responsibility |
| --- | --- | --- |
| Unified CLI | `engine/cli.js` | Routes `audit`, `wire-budget`, `plan`, `handoff`, `verbosity`, `probe`, `attest`, `kat`, `memory`, `update`, `datasets`, `doctor`; enforces `<= 8 KiB` compact JSON stdout |
| CBOM & Crypto Scanner | `engine/cbom-scan.js` | Detects classical bugs (`CP-CLS-*`), PQC readiness gaps (`CP-PQC-*`), Mosca HNDL risk (`X + Y > Z`), runtime/container PQC matrix, CycloneDX 1.6 CBOM, SARIF 2.1.0, `CRYPTO.md` |
| Wire-Budget Simulator | `engine/wire-budget.js` | Evaluates FIPS 203/204/205 & X-Wing byte sizes vs 4 KiB cookies, 8 KiB headers, SQL `VARCHAR(n)`, JWT bloat, and QUIC/TLS MTU |
| Migration Planner | `engine/migration-planner.js` | Generates 4-wave zero-downtime migration DAG (Wave 0..4) and `--emit-flashmob` CrewFlashMob `plan.json` requests |
| Attested TLS Probe | `engine/tls-cert-probe.js` | Inspects TLS key exchange groups (`X25519MLKEM768` vs classical) & cert chains; loopback default, signed attestation required for remote hosts, hard-blocked in `--enclave` |
| KAT Harness & Catalog | `engine/kat-harness.js`, `engine/datasets.js` | Air-gapped SHA-256 verified `pqc-nist-catalog` + NIST ACVP vectors + live round-trip, tamper, downgrade, dual-read, hybrid combiner, and constant-time checks |
| Safety Primitives & Solo Auto-Update | `lib/fs-safe.js`, `lib/censor.js`, `lib/auto-update.js` | Symlink `lstatSync` fail-closed, bounded reads, atomic writes, RT-GATE-01 censorship, and daily (24h) solo CLI auto-updater with CrewFlashMob deferral |
| 9-Harness & Tool Installers | `scripts/install-all.js`, `scripts/install-tools.js` | Syncs all 9 AI harnesses (default Antigravity 1x skills mode) + Crew registry + optional external tools (`shell: false`, zero `curl|sh`) |

## 3. Rule Taxonomy

### Classical Implementation Bugs (`CP-CLS-*`) — Wave 0 Blockers
- `CP-CLS-001` — AES-ECB insecure block mode (CWE-327)
- `CP-CLS-002` — Static or reused GCM/CTR nonce/IV (CWE-329)
- `CP-CLS-003` — Non-CSPRNG random source for security tokens/keys (CWE-338)
- `CP-CLS-004` — Non-constant-time MAC/signature/token comparison (CWE-208)
- `CP-CLS-005` — Weak or un-stretched hash (MD5/SHA-1/bare SHA-256) for passwords/integrity (CWE-328 / CWE-916)
- `CP-CLS-006` — JWT `alg: none` or RS256/HS256 algorithm confusion (CWE-347)
- `CP-CLS-007` — Unsafe custom hybrid combiner missing HKDF domain separation or ciphertext binding (CWE-327)

### Post-Quantum Readiness & Crypto-Agility (`CP-PQC-*`)
- `CP-PQC-001` — Quantum-vulnerable RSA asymmetric primitives (CWE-327)
- `CP-PQC-002` — Quantum-vulnerable ECDSA / ECDH / NIST P-256 / P-384 / secp256k1 (CWE-327)
- `CP-PQC-003` — Classical-only Ed25519 / X25519 without hybrid PQ wrapping (CWE-327)
- `CP-PQC-004` — Classical-only TLS groups/ciphers in Nginx/Caddy/Envoy/Terraform/SSH (CWE-326)
- `CP-PQC-005` — Classical asymmetric KMS/HSM key specifications (CWE-327)
- `CP-PQC-006` — Un-versioned ciphertext/token lacking `{ v, alg, kid }` agility envelope (CWE-327)

## 4. Mosca Theorem HNDL Scoring

$$R = (X + Y) - Z$$

- \(X\): Data confidentiality shelf-life in years (read from sibling `.redline.json` retention TTLs when present, otherwise default by data class).
- \(Y\): Estimated migration time in years based on codebase surface area and finding waves.
- \(Z\): Years remaining until relevant CNSA 2.0 / NIST IR 8547 deprecation/disallowance milestone.
- When \(X + Y > Z\), the finding is escalated as **HNDL-EXPOSED** and prioritized into Wave 1/2.

## 5. Security & Enclave Invariants

- Zero external npm runtime dependencies.
- `shell: false` on every child process invocation; zero `curl | sh` installers.
- Symlink-rejection via `lstatSync` and ancestor traversal checks on all reads and writes.
- `--enclave` guarantees zero outbound network connections across CLI, probe, datasets, and tool installers.
- All CLI `--json` stdout responses are capped at `<= 8192` UTF-8 bytes (`8 KiB`).
- Subagent turn ceilings in `agents/*.md` are aligned to CrewFlashMob v0.8.8's `hardMax` ceiling (`maxTurns: 500`, `>= 500` for primary/worker agents and `>= 350` for read-only auditors/verifiers/reviewers) so static frontmatter never truncates dynamic work-anchored turn budgets.
