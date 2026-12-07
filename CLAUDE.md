# CLAUDE.md — CipherPunk

Follow `AGENTS.md`, `SPEC.md`, and `CREW_PROTOCOL.md`.

- Run `npm test` before committing any change (0 failures required).
- Keep all 11 versioned manifests in lockstep at the same semver version.
- Maintain zero external npm runtime dependencies in `engine/`, `lib/`, `hooks/`, and `scripts/`.
- Never bypass symlink `lstatSync` checks, `shell: false`, `--enclave` outbound blocks, or remote TLS probe attestation requirements.
- End every commit message with a bulleted change + verification summary and a single-line `Crew:` trailer.
