<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo.png">
    <img src="assets/logo.png" width="220" alt="CipherPunk — Quantum Quint (Quint ↔ Quinn), applied cryptography and post-quantum readiness specialist">
  </picture>
</p>

<h1 align="center">CipherPunk — Quantum Quint (<code>Quint</code> ↔ <code>Quinn</code>)</h1>

<p align="center">
  <em>Catches broken classical crypto before it ships, quantifies Harvest-Now-Decrypt-Later exposure (<code>X + Y &gt; Z</code>), simulates PQC wire bloat before cookies break, and executes rollback-safe 4-wave FIPS 203/204/205 migrations.</em>
</p>

<p align="center">
  <a href="CREW_PROTOCOL.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/badge-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/badge.png">
      <img src="assets/badge.png" width="456" height="28" alt="CipherPunk Verified · Agile &amp; Audited · Hybrid · Cutover-Proven">
    </picture>
  </a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/PQC%20NIST-FIPS%20203%20%C2%B7%20204%20%C2%B7%20205-047857?style=flat-square&labelColor=0b0f17" alt="FIPS 203, 204, 205">
  <img src="https://img.shields.io/badge/squad-DomainCraft%20%C2%B7%20Priority%20210-0369a1?style=flat-square&labelColor=0b0f17" alt="DomainCraft Squad Priority 210">
  <img src="https://img.shields.io/badge/posture-Write%20%2B%20Read%20Split-0f766e?style=flat-square&labelColor=0b0f17" alt="Write and Read-Only Split">
  <img src="https://img.shields.io/badge/enclave-Air--Gap%20Ready%20%C2%B7%200--Dep%20Node%20%E2%89%A518-047857?style=flat-square&labelColor=0b0f17" alt="Air-Gap Ready Zero-Dep Node 18+">
  <img src="https://img.shields.io/badge/harnesses-9%20AI%20Coding%20Agents-0369a1?style=flat-square&labelColor=0b0f17" alt="9 AI Coding Agent Harnesses">
  <a href="LICENSE"><img src="https://img.shields.io/badge/version-v0.2.5%20%C2%B7%20AGPL--3.0-1e293b?style=flat-square&labelColor=0b0f17" alt="v0.2.5 AGPL-3.0-only"></a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dual-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-dual.png">
    <img src="assets/hero-dual.png" width="880" alt="CipherPunk Switchable Personas: Quantum Quint and Quantum Quinn">
  </picture>
</p>

<p align="center">
  <strong>Never roll your own. Version every ciphertext. Prove the cutover.</strong><br>
  <sub>Applied Cryptography, Post-Quantum Readiness (FIPS 203/204/205), CBOM/SARIF Auditing &amp; Zero-Downtime Crypto-Agility Migrations (<code>kind: "domaincraft"</code>, <code>squad: "domaincraft"</code>, <code>pipelinePriority: 210</code>) in the <a href="CREW_PROTOCOL.md">Crew Universe</a>.</sub>
</p>

| Default Persona: **Quantum Quint** (`/cipherpunk quint`) | Companion Persona: **Quantum Quinn** (`/cipherpunk quinn`) |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/quint-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/quint.png"><img src="assets/quint.png" width="200" alt="Quantum Quint — CipherPunk"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/quinn-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/quinn.png"><img src="assets/quinn.png" width="200" alt="Quantum Quinn — CipherPunk"></picture> |
| Default alter-ego (`"persona": "quint"`) · Distinguished elder cryptographer: silver-streaked leonine hair, low-perched round wire specs, hex-lattice Faraday lapel, Enigma cipher-wheel pin. | Switchable alter-ego (`"persona": "quinn"`) · Regal Chief Cryptographer: sculptural crown of architectural locs with hexagonal titanium cuffs, hexagonal drop earrings, origami mandarin collar with padlock clasp. |
| <picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-light.png"><img src="assets/seal.png" width="210" height="210" alt="Quantum Quint — CipherPunk 3-Gate Verification Seal"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="assets/seal-quinn-dark.png"><source media="(prefers-color-scheme: light)" srcset="assets/seal-quinn-light.png"><img src="assets/seal-quinn.png" width="210" height="210" alt="Quantum Quinn — CipherPunk 3-Gate Verification Seal"></picture> |

> [!IMPORTANT]
> **100% Standalone Zero-Dependency Agent · Enforced Write + Read Split · Fail-Closed Enclave Safety.**
> **CipherPunk requires zero external npm packages, zero external CLI binaries, and zero other Crew agents to perform every audit, wire-budget simulation, 4-wave migration plan, implementation, KAT verification, ledger sync, and TLS probe all alone.** When sibling Crew personas/stores or optional external binaries (`openssl`, `cbomkit`, `testssl`, `crew-graph`) are installed, CipherPunk uses them opportunistically to work faster and enrich context. `/cipherpunk-audit` and `/cipherpunk-verify` are strictly **READ-ONLY** on application source code (`hooks/guard.js` enforces this at `PreToolUse`, protects `.ai-audit/**` and sibling `.<peer>.json` stores, and fails closed on malformed stdin). Live TLS probing defaults to loopback (`127.0.0.1` / `localhost` / `::1`); remote origins require a SHA-256 signed `--attestation <file>` (creatable standalone via `node engine/cli.js attest --human-confirmed`), SSRF/cloud-metadata IPs are hard-blocked, and `--enclave` guarantees zero outbound network connections.

---

## Quick Start

Zero external npm runtime dependencies (**Node.js >= 18** stdlib only). Start with two safe, read-only commands:

```bash
# 1. Run deterministic classical + PQC CBOM/SARIF audit (<= 8 KiB compact JSON stdout)
node engine/cli.js audit . --out .local/cipherpunk --json

# 2. Preview 9-harness sync & Crew Registry registration without writing to disk
node scripts/install-all.js --dry-run
```

---

## Who Is Quantum Quint (`Quint ↔ Quinn`)?

**CipherPunk** puts **Quantum Quint** (**Quint** ↔ **Quinn**) inside your AI coding agent across all 9 major harnesses as **Crew Universe Persona #16** — the dedicated **Applied Cryptography, Post-Quantum Readiness & Crypto-Agility** specialist.

Most teams either ignore broken classical cryptography until an incident hits or treat post-quantum migration as a big-bang rewrite that blows past 4 KiB browser cookie limits and breaks live sessions. CipherPunk solves both deterministically while cooperating cleanly with sibling Crew personas:

| Perspective | Persona | Best For | Primary Output |
| :--- | :--- | :--- | :--- |
| **Engineering-Only** | **NeckBeard** (`Ashy Larry` / `Ashy Lari`) | Fast, zero-dep code review, minimal root fixes, boundary discipline, `/neckbeard-rerun` | `Must fix / Should fix`, minimal patches, hostile unit tests, `.neckbeard.json` |
| **Formal AppSec / DAST** | **TinFoil** (`Paranoid Pete` / `Paranoid Petra`) | SAST/SCA/DAST orchestration, universal scanner ingestion, live exploit verification | `SARIF 2.1.0`, CWE/CVSS, STRIDE, DAST attestations, `.tinfoil.json` |
| **Applied Crypto & PQC** | **CipherPunk** (`Quantum Quint` / `Quantum Quinn`) | Classical crypto bug elimination, CBOM (`CycloneDX 1.6`), Mosca HNDL risk, PQC wire-budgeting, `{ v, alg, kid }` agility & 4-wave FIPS 203/204/205 migrations | `cbom.cdx.json`, TinFoil-ingestible `findings.sarif`, `CRYPTO.md`, `plan.json` (CrewFlashMob), KAT/TLS receipts, `.cipherpunk.json` |

- **Visual Theme Posture:** `dark-only` obsidian precision instruments (`#0b0f17` / `#141c2b`, `#00f0b5` emerald-cyan, `#38bdf8` sky) paired with Crew Universe monochrome comic-ink portraits for **Quint** and **Quinn**.
- **Two-Tier Store + Enclave Memory:** `.cipherpunk.json` (Tier 1, strictly censored under `RT-GATE-01`), git-ignored `.local/cipherpunk/` (Tier 2 full CBOM, SARIF, `CRYPTO.md`, and `plan.json`), and `$CREW_CONFIG_DIR/memory/agents/cipherpunk` (enclave-safe cross-session memory).
- **Canonical Wire Envelopes:** `[CIPHERPUNK-CRYPTO]`, `[CREW-PUSHBACK]`, and `[CREW-SYNC]`.

---

## How CipherPunk Works

### 4 Pre-Audit Framing Questions

Before modifying a crypto boundary or drafting a PQC migration wave, **Quantum Quint / Quinn** consumes sibling Crew stores read-only (`.redline.json` retention TTLs `X`, `.neckbeard.json` `[ext]->[int]` bridges, `.infrasmith.json` edge TLS posture, `.tinfoil.json`, `.propellerhead.json`, `.rainmaker.json`, and optional code graphs `.crew/graph.json` from `crew-graph` with read-only legacy fallback `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`), then establishes:

1. **Are Any Classical Blockers Exposed Today?** Detect AES-ECB, static/reused GCM/CTR nonces, non-CSPRNG tokens (`Math.random()`), non-constant-time MAC comparisons, weak password KDFs, JWT `alg: none` / RS256↔HS256 confusion, and unsafe custom hybrid combiners (`CP-CLS-001..007`). These are **always Wave 0 blockers** before PQC work starts.
2. **What Is Our Harvest-Now-Decrypt-Later (HNDL) Horizon (`X + Y > Z`)?** Combine data confidentiality shelf-life `X` (pulled from `.redline.json` when present) and estimated migration time `Y` against NIST IR 8547 / CNSA 2.0 timelines `Z` to prioritize high-risk data classes first.
3. **Where Will PQC Key & Signature Sizes Break Wire Budgets?** Simulate FIPS 203 (`ML-KEM-768`: 1,184 B pk / 1,088 B ct), FIPS 204 (`ML-DSA-65`: 1,952 B pk / 3,309 B sig), FIPS 205 (`SLH-DSA`), and X-Wing against 4 KiB cookies, 8 KiB HTTP headers, JWTs, SQL `VARCHAR(n)` columns, and QUIC/TLS MTU before writing code.
4. **How Do We Cut Over Without Dropping a Single Session?** Wrap all ciphertexts and tokens in `{ v, alg, kid }` envelopes with strict allowlist dispatch, land dual-read/dual-verify before switching writes, run idempotent re-encryption, and gate classical fallback removal on **MeasureUp** telemetry.

### The 3 Non-Negotiable Gates

<p align="center">
  <img src="assets/gates.png" width="880" alt="CipherPunk 3 Non-Negotiable Gates: Agile & Audited, Hybrid & Verified, Cutover-Proven">
</p>

| Gate | What CipherPunk Enforces | What Triggers `[CREW-PUSHBACK]` |
| :--- | :--- | :--- |
| **`Agile & Audited`** | Deterministic `CycloneDX 1.6` CBOM (`cbom.cdx.json`), TinFoil-ingestible `SARIF 2.1.0` (`findings.sarif`), Mosca HNDL risk scoring (`X + Y > Z`), runtime/container PQC matrix, wire-budget simulation, and `CRYPTO.md` with mandatory ISO-8601 expiry dates on every exception. | Un-versioned ciphertexts/tokens missing `{ v, alg, kid }`, expired or undated exceptions in `CRYPTO.md`, unmitigated HNDL exposure, or unbudgeted PQC cookie/header/DB/MTU overflows. |
| **`Hybrid & Verified`** | Standardized FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), and IETF hybrid schemes (`X25519MLKEM768`, X-Wing, HPKE, ML-DSA dual-sign) via vetted platform libraries only — verified by pinned SHA-256 NIST catalog KAT, tamper, downgrade, dual-read, and constant-time checks. | Broken classical crypto (`CP-CLS-001..007`), rolled-your-own cryptographic primitives, unsafe custom hybrid combiners lacking HKDF domain separation/transcript binding, or tampered/unverified KAT receipts. |
| **`Cutover-Proven`** | Zero-downtime 4-wave migration DAG (`Wave 0 → Wave 4`) with dual-read/dual-verify before hybrid writes, idempotent resumable re-encryption, rollback drill receipts, and **MeasureUp** telemetry-gated classical fallback removal. | Big-bang algorithm swaps without dual-read compatibility, missing rollback verification, or removing classical fallbacks before telemetry confirms zero legacy traffic. |

### Zero-Downtime 4-Wave Migration Pipeline & Crew Mesh

<p align="center">
  <img src="assets/pipeline.png" width="880" alt="CipherPunk Zero-Downtime 4-Wave Migration Pipeline and Crew Mesh Integration">
</p>

- **Wave 0 (Classical Hardening & CI Freeze):** Fix all `CP-CLS-*` blockers (`AES-ECB`, static GCM nonces, `Math.random()`, timing leaks, weak KDFs, JWT alg confusion, unsafe hybrid combiners) and freeze new legacy asymmetric primitives.
- **Wave 1 (Crypto-Agility Boundary):** Centralize crypto behind one vetted boundary module with explicit `{ v, alg, kid }` envelopes and strict allowlist dispatch.
- **Wave 2 (Hybrid Edge TLS & Dual-Read):** Coordinate with **InfraSmith** on `X25519MLKEM768` edge TLS and deploy dual-read / dual-verify across services.
- **Wave 3 (Hybrid Write & Idempotent Re-Encryption):** Switch writers to PQ-hybrid envelopes and run resumable background re-encryption while **EdgeLord** probes downgrade/tamper paths.
- **Wave 4 (Telemetry-Gated Fallback Removal):** Retire classical fallbacks only when **MeasureUp** telemetry confirms zero legacy reads and KAT + TLS verification receipts pass.

### Rule Taxonomy (`CP-CLS-*` & `CP-PQC-*`)

| Rule Family | IDs | Coverage |
| :--- | :--- | :--- |
| **Classical Blockers (Wave 0)** | `CP-CLS-001` – `CP-CLS-007` | AES-ECB (CWE-327) · Static/reused GCM/CTR nonce (CWE-329) · Non-CSPRNG tokens (CWE-338) · Non-constant-time MAC/token compare (CWE-208) · Weak/un-stretched password hashes (CWE-328/916) · JWT `alg: none` & RS256/HS256 confusion (CWE-347) · Unsafe custom hybrid combiners (CWE-327) |
| **PQC & Agility Readiness** | `CP-PQC-001` – `CP-PQC-006` | Quantum-vulnerable RSA · ECDSA/ECDH/NIST curves/secp256k1 · Classical-only Ed25519/X25519 · Classical-only TLS groups in Nginx/Caddy/Envoy/Terraform/SSH · Classical asymmetric KMS/HSM key specs · Un-versioned ciphertexts lacking `{ v, alg, kid }` |

---

## Included Skills, Subagents, CLI Commands & Modes

### Slash Skills & Native Subagents

| Component | Posture / Scope | Purpose |
| :--- | :--- | :--- |
| [`/cipherpunk`](skills/cipherpunk/SKILL.md) | Write + Read (Controller) | Core 3 Gates, level slider (`lite \| full \| paranoid \| off`), alter-ego switch (`quint \| quinn`), status & help. |
| [`/cipherpunk-audit`](skills/cipherpunk-audit/SKILL.md) | **Strictly Read-Only** | CBOM (`CycloneDX 1.6`), TinFoil-ingestible `SARIF 2.1.0`, Mosca HNDL risk, runtime PQC matrix, `CRYPTO.md`, and wire-budget scan. |
| [`/cipherpunk-plan`](skills/cipherpunk-plan/SKILL.md) | Read / Plan | Zero-downtime 4-wave migration DAG + `--emit-flashmob` `CrewFlashMob` `plan.json` generator. |
| [`/cipherpunk-implement`](skills/cipherpunk-implement/SKILL.md) | **Write Authority** | Implements crypto-agility boundaries, `{ v, alg, kid }` envelopes, hybrid KEM/DSA wrappers, constant-time fixes, and re-encryption pipelines. |
| [`/cipherpunk-verify`](skills/cipherpunk-verify/SKILL.md) | **Strictly Read-Only** | Air-gapped NIST catalog integrity & KAT/property harness, tamper/downgrade/dual-read checks, and attested TLS PQC probing. |
| [`/cipherpunk-memory`](skills/cipherpunk-memory/SKILL.md) | Store / Ledger | Manages strictly censored `.cipherpunk.json`, CBOM baseline diffs, exception expiries, and `memory/agents/cipherpunk`. |
| [`@cipherpunk-engineer`](agents/cipherpunk-engineer.md) | Writer subagent (`maxTurns: 500`) | Native crypto-agility & migration engineer subagent (`disallowedTools: Agent, Task, TeamCreate`). |
| [`@cipherpunk-verifier`](agents/cipherpunk-verifier.md) | **Read-Only** subagent (`maxTurns: 500`) | Native strictly read-only verifier subagent matching CrewFlashMob's `cipherpunk-verifier` checker (`permissionMode: plan`, blocks all write/recursion tools). |
| [`rules/cipherpunk.mdc`](rules/cipherpunk.mdc) | Harness rule | Compact Cursor IDE/CLI ruleset synced to `~/.cursor/rules/cipherpunk.mdc`. |

### Deterministic CLI Subcommands (`engine/cli.js`)

Invoke via `cipherpunk <command>` (global atomic shim at `~/.local/bin/cipherpunk`) or `node engine/cli.js <command>`. Every `--json` response is strictly capped at `<= 8 KiB` UTF-8 bytes:

| Command | Gate | Key Flags | Output & Safety |
| :--- | :--- | :--- | :--- |
| `audit [dir]` | Gate 1 | `--out <dir>`, `--write-store`, `--retention-years <n>`, `--json`, `--enclave` | Emits `cbom.cdx.json`, `findings.sarif`, `CRYPTO.md`, exception expiry audit, and optional censored `.cipherpunk.json`; strictly read-only on app code. |
| `wire-budget [dir]` | Gate 1 | `--json` | Simulates FIPS 203/204/205 & X-Wing byte expansion vs 4 KiB cookies, 8 KiB headers, JWTs, SQL `VARCHAR(n)`, and MTU. |
| `plan [dir]` | Gate 3 | `--standalone`, `--emit-flashmob`, `--host <harness>`, `--retention-years <n>`, `--out <dir>`, `--json` | Builds strict 4-wave migration DAG (`Wave 0 → 4`, auto-adapts standalone vs Crew Ensemble) and optional `CrewFlashMob` `plan.json` requests. |
| `kat` | Gate 2 | `--json` | Verifies pinned `pqc-nist-catalog` SHA-256 digest (fails closed on tamper) + AEAD round-trip, tamper, downgrade, dual-read, HKDF combiner, and constant-time checks. |
| `probe` | Gate 2 / 3 | `--host <h>`, `--port <p>`, `--attestation <file>`, `--enclave`, `--json` | Probes TLS key-exchange groups (`X25519MLKEM768`) & cert chains using Node stdlib `tls`; loopback default, signed attestation required for remote hosts, hard-blocked in `--enclave`. |
| `attest` | Gate 2 / 3 | `--host <h>`, `--approved-by <name>`, `--ttl-days <1..7>`, `--out <file>`, `--human-confirmed`, `--json` | Generates a SHA-256 signed remote TLS probe scope attestation file completely standalone (zero external tools). |
| `memory` | All | `status\|sync\|diff\|inspect\|pin\|forget\|reset`, `--key`, `--value`, `--confirm`, `--json` | Manages strictly censored `.cipherpunk.json`, CBOM baseline diffs, `CRYPTO.md` exception expiry checks, and `0o600` enclave memory standalone. |
| `datasets` | Gate 2 | `--verify`, `--json` | Inspects and SHA-256-verifies the bundled offline `pqc-nist-catalog` dataset (`0` network I/O). |
| `doctor` | All | `--json` | Reports standalone readiness (`externalDependenciesRequired: 0`), local Node/OpenSSL PQC posture, catalog health, and optional detected accelerators. |

### Activation Levels, Triggers & Environment Variables

- **Standalone Standby (Default):** Emits **0 bytes** on `SessionStart`, `SubagentStart`, and ordinary prompts with zero guard interference until explicitly activated.
- **Triggers & Aliases:** `/cipherpunk` (`$`/`@` prefixes supported), `/cipherpunk-audit`, `/cipherpunk-plan`, `/cipherpunk-implement`, `/cipherpunk-verify`, `/cipherpunk-memory`, `/quint`, `/quinn`.
- **Levels & Alter-Egos:** `lite` · `full` (default when active) · `paranoid` (`ultra` alias) · `off` (returns to Standby); alter-egos `quint` (`Quantum Quint`, default) ↔ `quinn` (`Quantum Quinn`).

| Variable | Effect |
| :--- | :--- |
| `CIPHERPUNK_LEVEL` | Session default rigor (`lite \| full \| paranoid \| ultra \| off`); non-`off` activates without a slash command. |
| `CIPHERPUNK_PERSONA` | Default alter-ego (`quint` or `quinn`). |
| `CIPHERPUNK_AUTO_ACTIVATE=1` | Auto-activates CipherPunk at `full` without a slash command. |
| `CIPHERPUNK_GUARD=0` | Disables the `PreToolUse` guard (`hooks/guard.js`). |
| `CIPHERPUNK_SUBAGENTS=0` | Disables `SubagentStart` context injection (`hooks/subagent-start.js`). |
| `CREW_ACTIVE_PERSONA` / `CREW_SOLO_PERSONA` | Targets a specific persona; non-`cipherpunk` values enforce single-owner write protection on `.cipherpunk.json`. |
| `CREW_ENABLED=1` / `CREW_EAGER_LOAD=1` | Whole-Crew mode / legacy eager session loading. |
| `CREW_GIT_TRAILERS=0` | Opts out of the single-line `Crew:` git commit trailer. |

---

## Two-Tier Storage (`.cipherpunk.json`) & Enclave Memory

- **Tier 1 — Committed, Strictly Censored Ledger (`.cipherpunk.json`):** Sole writer `CipherPunk`, readable by sibling Crew personas. Enforces `lib/censor.js` (`RT-GATE-01` censorship: zero secrets, private keys, JWTs, URLs, IP addresses, emails, internal hostnames, or local absolute paths).
- **Tier 2 — Git-Ignored Local Artifacts (`.local/cipherpunk/`):** Full `cbom.cdx.json`, `findings.sarif`, `CRYPTO.md`, `plan.json`, and scope attestation files (`0o600`).
- **Enclave Memory (`$CREW_CONFIG_DIR/memory/agents/cipherpunk`):** Cross-session architectural notes on crypto boundaries, KMS key rotation schedules, runtime upgrade milestones, and exception renewals.
- **Sibling Store Mesh (Strictly Read-Only):** Consumes `.neckbeard.json`, `.propellerhead.json`, `.tinfoil.json`, `.redline.json`, `.infrasmith.json`, `.rainmaker.json`, and code-graph JSON (`.crew/graph.json` via [`crew-graph`](https://github.com/openasocket/crew-graph), with read-only legacy fallback `.propellerhead-graph/graph.json` -> `rustygraphify-out/graph.json`) without ever mutating them. Yields graph ownership to `crew-flashmob` (`crew-flashmob graph refresh`) whenever `$CREW_CONFIG_DIR/graph-owner.json` or `.crew/graph.json` declares `owner: "crew-flashmob"`.

---

## Quick Install & 9-Harness Setup

See [`INSTALL.md`](INSTALL.md) for complete installer flags, Antigravity quota modes, and optional external tool checks.

```bash
# 1. Dry-run 9-harness detection & Crew Registry check (zero disk writes)
node scripts/install-all.js --dry-run

# 2. Full sync across detected harnesses + Crew Registry + ~/.local/bin/cipherpunk CLI shim
npm run sync
# or: node scripts/install-all.js

# 3. Target specific harnesses only (Crew Setup Wizard contract)
node scripts/install-all.js --harness claude,cursor,antigravity

# 4. Antigravity 1x quota bridge (default: skills mode -> moves agents/ to agents.disabled/)
node scripts/install-all.js --harness antigravity --antigravity-mode=skills
node scripts/install-all.js --harness antigravity --antigravity-mode=agents

# 5. Optional ecosystem tools check (air-gap / enclave safe; zero curl|sh, shell: false)
node scripts/install-tools.js --check --enclave
node scripts/install-tools.js --dry-run
```

### Hosts (All 9 AI Coding Harnesses)

| Harness | Flag ID | Integration Surface & Install Destination | Notes |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `claude` | `.claude-plugin/{plugin,marketplace}.json` + `hooks/claude-hooks.json` → `~/.claude/plugins/{marketplaces,cache}/cipherpunk` | Respects `$CLAUDE_CONFIG_DIR` |
| **OpenAI Codex** | `codex` | `.codex-plugin/plugin.json` + `skills/*/agents/openai.yaml` (`allow_implicit_invocation: false`) → `~/.codex/plugins/cache/cipherpunk` + `config.toml` | Respects `$CODEX_HOME` |
| **GitHub Copilot CLI** | `copilot` | `.github/plugin/plugin.json` + `.github/copilot-instructions.md` via `copilot plugin` | Binary-only detection |
| **Cursor IDE / CLI** | `cursor` | `.cursor-plugin/{plugin,marketplace}.json`, `rules/cipherpunk.mdc`, `skills/`, `agents/`, `hooks/cursor-adapter.js` | Synced via `scripts/cursor-sync.js` |
| **Grok CLI** | `grok` | `.grok-plugin/marketplace.json` (`"source": "./"`) + root `plugin.json` → `~/.grok/installed-plugins/cipherpunk-local` | Updates `config.toml` |
| **Antigravity CLI** | `antigravity` | Root `plugin.json` + `skills/` + `agents/` → `~/.gemini/config/plugins/cipherpunk` | Default `skills` (1x quota) moves `agents/` → `agents.disabled/` |
| **Gemini CLI** | `gemini` | `gemini-extension.json` + `AGENTS.md` → `~/.gemini/extensions/cipherpunk` | Zero-symlink filtered sync |
| **Pi / Oh My Pi** | `pi` | `pi-extension/index.js` + `skills/` → `~/.pi/agent/extensions/cipherpunk` | Registers `/cipherpunk*` commands & guard |
| **OpenCode / Kilo Code** | `opencode` | Package sync to `~/.config/opencode/plugins/cipherpunk/` + atomic ESM loader shim `cipherpunk.mjs` | Zero-symlink atomic swap |

---

## Verification, Testing & Safety Guarantees

```bash
# Full zero-dependency Tier 1-3 test suite (including full standalone isolation with empty HOME & Node-only PATH)
npm test

# Runtime, standalone readiness & catalog health check
node engine/cli.js doctor --json
node engine/cli.js kat --json
```

**Code-Enforced Safety Invariants:**
- **Zero External Runtime Dependencies:** `engine/`, `lib/`, `hooks/`, and `scripts/` rely solely on Node.js `>= 18` built-in modules.
- **No Shell Injection / No `curl | sh`:** Every subprocess call uses `shell: false` with scrubbed child environments (`NODE_OPTIONS`, `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `GIT_SSH_COMMAND`, `BASH_ENV`).
- **Symlink & Traversal Fail-Closed:** `lib/fs-safe.js` enforces `lstatSync` symlink rejection, ancestor symlink checks, bounded reads, and atomic writes across engine, hooks, and installers.
- **Enclave & Attestation Discipline:** `--enclave` guarantees zero outbound network connections; remote TLS probes require signed, unexpired scope attestation files and block SSRF/cloud-metadata ranges.
- **Bounded Output Budget:** All CLI `--json` stdout responses are strictly capped at `<= 8192` UTF-8 bytes (`8 KiB`).

---

## Crew Interface & Brand Assets

All brand assets live on disk under `assets/` with measured pixel dimensions for GitHub README, **`thecrewis.here`**, the **Crew Desktop App**, and integrating apps. See [`docs/brand-and-assets.md`](docs/brand-and-assets.md) for the complete visual & WCAG contrast specification.

| Asset Role | Light Polarity | Dark Polarity / Sticker | Measured Dimensions |
| :--- | :--- | :--- | :--- |
| **Primary Emblem** | [`assets/logo.png`](assets/logo.png) | [`assets/logo-dark.png`](assets/logo-dark.png) (`#0d1117` dark canvas) | `1024×1024` (HiDPI PNG) |
| **Quantum Quint Portrait** | [`assets/quint.png`](assets/quint.png) (transparent RGBA) | [`assets/quint-dark.png`](assets/quint-dark.png) · [`assets/quint-sticker.png`](assets/quint-sticker.png) (RGBA sticker) | `1024×1024` (HiDPI PNG) |
| **Quantum Quinn Portrait** | [`assets/quinn.png`](assets/quinn.png) (transparent RGBA) | [`assets/quinn-dark.png`](assets/quinn-dark.png) · [`assets/quinn-sticker.png`](assets/quinn-sticker.png) (RGBA sticker) | `1024×1024` (HiDPI PNG) |
| **Dual Persona Banner** | [`assets/hero-dual.png`](assets/hero-dual.png) (transparent RGBA) | [`assets/hero-dual-dark.png`](assets/hero-dual-dark.png) (`#0d1117` dark canvas) | `1600×760` (HiDPI PNG) |
| **Hero, Diagrams & Social Card** | [`assets/hero.png`](assets/hero.png) · [`assets/gates.png`](assets/gates.png) · [`assets/pipeline.png`](assets/pipeline.png) · [`assets/social-card.png`](assets/social-card.png) | Full-bleed dark obsidian (`#0b0f17`, zero colored borders) | `1376×768` (HiDPI PNG) |
| **Verification Badges** | [`assets/badge.png`](assets/badge.png) · [`assets/badge-light.svg`](assets/badge-light.svg) | [`assets/badge-dark.png`](assets/badge-dark.png) · [`assets/badge.svg`](assets/badge.svg) | `912×56` (`@2x` PNG) · `456×28` (SVG) |
| **Verification Seals** | [`assets/seal-light.png`](assets/seal-light.png) · [`assets/seal-quint-light.png`](assets/seal-quint-light.png) · [`assets/seal-quinn-light.png`](assets/seal-quinn-light.png) (+ `.svg`) | [`assets/seal.png`](assets/seal.png) (dark default) · [`assets/seal-dark.png`](assets/seal-dark.png) · [`assets/seal-quint.png`](assets/seal-quint.png) · [`assets/seal-quint-dark.png`](assets/seal-quint-dark.png) · [`assets/seal-quinn.png`](assets/seal-quinn.png) · [`assets/seal-quinn-dark.png`](assets/seal-quinn-dark.png) (+ `.svg`) | `512×512` Serrated Tax-Stamp Medallion (1:1 PNG & SVG) |
| **Favicon & App Icons** | [`assets/cipherpunk.svg`](assets/cipherpunk.svg) · [`assets/favicon.ico`](assets/favicon.ico) · [`assets/icons/icon.icns`](assets/icons/icon.icns) | [`assets/icons/`](assets/icons/) (`16..1024px` borderless squircles, `apple-touch-icon.png`, `icon-{quint,quinn}-{512,1024}.png`, `quint.svg`/`quinn.svg`) | Multi-res ICO · macOS ICNS · `16`–`1024px` PNG · `128×128` SVG |

---

## Design Documentation Index

| Document | Contents |
| :--- | :--- |
| [`SPEC.md`](SPEC.md) | Master engineering & cryptography specification, rule taxonomy (`CP-CLS-*` / `CP-PQC-*`), Mosca HNDL math, and enclave invariants |
| [`CREW_PROTOCOL.md`](CREW_PROTOCOL.md) | Single-owner store contract, wire envelopes (`[CIPHERPUNK-CRYPTO]`, `[CREW-PUSHBACK]`, `[CREW-SYNC]`), and sibling store mesh |
| [`INSTALL.md`](INSTALL.md) | 9-harness sync, Antigravity 1x skills bridge, CLI shim, and optional external tool installer |
| [`AGENTS.md`](AGENTS.md) | Concise agent operating guide, gates, engine commands, and commit/trailer conventions |
| [`crew-persona.json`](crew-persona.json) | Crew Universe §4.5 self-describing drop-in persona descriptor |
| [`docs/brand-and-assets.md`](docs/brand-and-assets.md) | Visual identity brief, Hipster-verified contrast spec, and cross-surface asset pack guide |

---

## License & Crew Universe

AGPL-3.0-only — see [LICENSE](./LICENSE). Commercial dual-licensing for proprietary or closed-source use is available via [thecrewis.here](https://thecrewis.here).

Part of the [Crew Universe](https://thecrewis.here) (`DomainCraft` squad · `pipelinePriority: 210`).
