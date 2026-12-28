# Changelog

## 0.9.1 — 2026-12-28

- Update `golang.org/x/crypto` to v0.55.0 and compatible terminal/system dependencies.
- Require Go 1.25 or later to use patched dependencies.
- Resolve the reported SSH advisories at module level; Crypt256 does not import SSH.
- Rebuild the Linux amd64 executable. The encrypted file format and interoperability vector remain unchanged.

## 0.9 — 2026-12-26

- Translate the CLI, library errors, README, and binary format specification into English.
- Identify the software as version 0.9 while retaining the Crypt256 v3 file format.
- Preserve the original Italian distribution in the frozen `italiano` branch and
  the `italiano-final` tag; continue development on `main`.
- Add project maintenance instructions in `agent.md`, discoverable through `AGENTS.md`.
- Add CLI checks for English help, version output, usage, and the terminal requirement.
- Distribute a Linux amd64 executable with SHA-256 checksums.
