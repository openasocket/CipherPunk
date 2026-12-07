# Installing CipherPunk

CipherPunk requires **Node.js >= 18** and has **zero npm runtime dependencies**.

## 1. Install Across All 9 Harnesses & Crew Registry

```bash
node scripts/install-all.js
```

Useful flags:
- `--dry-run` — preview detected harnesses and registry targets without writing files.
- `--harness claude,cursor,antigravity` — sync only specific harness(es) (`claude`, `codex`, `copilot`, `cursor`, `grok`, `antigravity`, `gemini`, `pi`, `opencode`).
- `--antigravity-mode=skills|agents` — defaults to `skills` (1x quota bridge; moves `agents/` to `agents.disabled/`).
- `--no-pull` — compatibility flag for Crew meta-installers.
- `--json` — machine-readable report.

The installer atomically syncs detected harnesses, installs the `~/.local/bin/cipherpunk` CLI shim, and registers `~/.config/crew/registry/personas/cipherpunk.json` plus `presence.jsonl`.

## 2. Optional External Crypto Tools & PQC Catalog Check

CipherPunk's built-in engine works completely offline with zero external tools. To inspect or install optional ecosystem tools (`openssl`, `oqs-provider`, `cbomkit`, `testssl`, `pqc-nist-catalog`):

```bash
# Inspect availability (air-gap / enclave safe)
node scripts/install-tools.js --check --enclave

# Preview package-manager commands (zero curl|sh, shell: false)
node scripts/install-tools.js --dry-run
```

## 3. Verify Installation

```bash
npm test
node engine/cli.js doctor --json
node engine/cli.js kat --json
```
