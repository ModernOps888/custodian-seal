# Changelog

All notable changes to Custodian Seal are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.3] - 2027-01-01

### Added, Hardened & Optimized
- **Sleeper-Trigger & Control-Token PR Framing Defense (`crates/verigate-core/src/framing.rs`)**: Added `SLEEPER_OR_CONTROL_TOKEN_INJECTION` detection to strip sleeper backdoor trigger prompts and LLM/tool control tokens (`<|im_start|>`, `<|message|>`, `<atem:...`) from untrusted PR metadata.
- **Weak Password Digest Static Rule `VG-SEC-006` (`crates/verigate-core/src/static_audit.rs`, `crates/verigate-server/src/ledger.rs`)**: Added `CWE-328`/`CWE-916` detection for fast `MD5`/`SHA-1` digests applied to password identifiers across Python, JS/TS, Rust, and Go without flagging non-credential file checksums.
- **Push/PR Continuous Integration & 85% Smaller Debug Build Cache (`.github/workflows/ci.yml`, `Cargo.toml`)**: Added GitHub Actions workspace CI (`cargo check`, `clippy -D warnings`, `cargo test --workspace`, and `rustsec/audit-check`) alongside stripped-dependency debug/test profiles (`debug = "line-tables-only"`, `debug = false` on external dependencies, `strip = "symbols"` on release).
- **Clean ASCII Punctuation Hygiene (`crates/*`)**: Replaced all literal em-dashes and en-dashes across all 6 workspace crates with clean ASCII hyphens.

## [0.3.2] - 2026-12-21

### Fixed
- **Windows MSVC Sandbox Linker Discovery (`crates/verigate-sandbox`)**: Auto-discovered MSVC linker and SDK environment paths inside scrubbed Windows hermetic sandboxes so Rust mutation suites compile reliably without inheriting ambient secrets.
- **Slice Negative & Zero Boundary Oracle (`crates/verigate-oracle`)**: Refined negative and zero boundary obligation detection across slice and index expressions.

### Security & Distribution
- **Private Vulnerability Reporting, `SECURITY.md` & Fail-Closed One-Command Installers**: Enabled GitHub Private Vulnerability Reporting, added `SECURITY.md` and `CHANGELOG.md`, and published path-remapped Windows `x86_64` single-binary releases (`custodian-windows-x86_64.exe`) with fail-closed SHA-256 `install.ps1` and `install.sh` installers.

## [0.3.1] - 2026-12-20

### Security
- **Cryptographic Approval Re-Verification, Omitted-Guard Firewall & Sandbox Hardening**: Re-verified certificate `bundle_sha256`, Ed25519 signature, freshness, and signer public key before `custodian approve`; bound `SPEC.md` omitted-guard checks to AST operand variables; defaulted `cert-verify` / `verigate_verify_cert` to fail-closed on blocked envelopes; patched `RUSTSEC-2026-0620`; fixed Windows sandbox temp cleanup; and added `proptest` fuzzing plus `/api/health` binary SHA-256 provenance.

## [0.3.0] - 2026-12-18

### Added
- **Workspace Registry, Zero-Hook GitHub URL Verification & `in-toto` DSSE Human Sign-Off**: Added persistent `~/.custodian-seal/workspaces.json` with `denied_roots`, zero-hook shallow GitHub URL verification, bounded `approvals.jsonl` rotation, and embedded `:7777` Verification Cockpit UI.

[0.3.3]: https://github.com/ModernOps888/custodian-seal/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/ModernOps888/custodian-seal/releases/tag/v0.3.2
