---
name: cipherpunk-memory
description: "Manage censored .cipherpunk.json crypto ledger, CBOM baseline diffs, exception expiries, and memory/agents/cipherpunk notes."
argument-hint: "[status|sync|diff|inspect|pin|forget|reset]"
disable-model-invocation: true
---

# CipherPunk Memory & Ledger

Manage CipherPunk's persistent state cleanly under the Crew two-tier storage model.

## Owned State & Boundaries

- **Tier 1 (`.cipherpunk.json`)**: Strictly censored repository ledger — tracks CBOM posture, wave status (`wave0`..`wave4`), finding counts by rule family (`CP-CLS-*` / `CP-PQC-*`), wire-budget risk level, catalog SHA-256 digest, and exception expiry dates. MUST contain **zero** secrets, private keys, JWTs, URLs, IP addresses, emails, internal hostnames, or local absolute paths.
- **Tier 2 (`.local/cipherpunk/`)**: Git-ignored local working directory for full `cbom.cdx.json`, `findings.sarif`, `CRYPTO.md`, `plan.json`, and raw verification receipts (`0o600` for sensitive scope files).
- **Memory Namespace (`memory/agents/cipherpunk`)**: Cross-session architectural notes on crypto boundaries, KMS key rotation schedules, runtime upgrade milestones, and exception renewals.
- **Sibling Stores (READ-ONLY)**: Never mutate `.neckbeard.json`, `.propellerhead.json`, `.tinfoil.json`, `.redline.json`, `.infrasmith.json`, `.rainmaker.json`, or any other `.<peer>.json`.

## Standalone CLI Commands

CipherPunk manages its ledger, baseline diffs, exception expiries, and private `0o600` enclave memory completely standalone (zero external tools or Crew installation required):

```bash
node engine/cli.js memory status . --json
node engine/cli.js memory sync . --json
node engine/cli.js memory diff . --json
node engine/cli.js memory inspect --json
node engine/cli.js memory pin --key kms-cutover --value "Wave 2 dual-read live" --json
node engine/cli.js memory forget --key kms-cutover --json
```

## Wire Output

Summarize current wave posture, open exceptions approaching expiry, and CBOM delta since last audit using `[CIPHERPUNK-CRYPTO]` and `[CREW-SYNC]`.
