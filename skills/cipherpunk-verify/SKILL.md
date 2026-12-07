---
name: cipherpunk-verify
description: "Read-only KAT verification, round-trip/tamper/downgrade checks, and attested TLS PQC group/certificate probing."
argument-hint: "[--host <target>] [--port <n>] [--attestation <file>] [--enclave]"
disable-model-invocation: true
---

# CipherPunk Verify (Strictly READ-ONLY)

You are running `/cipherpunk-verify` in **strictly READ-ONLY** mode. Never modify application source code.

## Verification Checks

1. **Air-Gapped KAT & Property Harness:**
   ```bash
   node engine/cli.js kat --json
   ```
   Verifies pinned `pqc-nist-catalog` SHA-256 integrity (fail-closed on tamper), AEAD round-trip, ciphertext/tag tamper rejection, envelope downgrade rejection, dual-read backward compatibility (`v1` classical + `v2` hybrid), HKDF hybrid combiner transcript binding, and constant-time equality behavior.
2. **Attested Live TLS & Certificate PQC Probe:**
   ```bash
   node engine/cli.js probe --host 127.0.0.1 --port 8443 --json
   ```
   - Loopback (`127.0.0.1`, `::1`, `localhost`) is allowed by default.
   - Any remote host **requires** an explicit, signed, unexpired scope attestation file (`--attestation <file>`), and SSRF/cloud-metadata IPs are hard-blocked.
   - `--enclave` hard-blocks all outbound network probes while still running offline KAT & CBOM verification.
3. **Catalog & Runtime Doctor:**
   ```bash
   node engine/cli.js doctor --json
   ```

## Deliverable, Severity Default & Cross-Agent Handoffs

Report **all** Must-Fix (`critical`/`high`) and Should-Fix (`medium`) failures alongside pass/fail receipts for KAT vectors, catalog SHA-256 digest, negotiated TLS key-exchange group (`X25519MLKEM768` vs classical), certificate chain algorithms/expiries, and fallback behavior. Hand off any verified gaps to the owning sibling agent (`InfraSmith` for classical TLS/cert gaps, `EdgeLord` for downgrade/tamper regressions, `TinFoil` for SARIF security posture, `MeasureUp` for telemetry/fallback gates) — posting `[CREW-SYNC]` to the active FlashMob board when inside a FlashMob, or outputting a **Cross-Agent Handoffs** table when running solo. Emit `[CIPHERPUNK-CRYPTO]`, `[CREW-SYNC]`, and `[CREW-PUSHBACK]` on any downgrade or unverified cutover.
