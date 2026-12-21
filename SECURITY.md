# Security Policy

## Supported Versions

Only the latest release branch receives security updates. Users running `v0.3.1` or earlier should upgrade to `v0.3.2` or newer.

| Version | Supported |
| ------- | --------- |
| 0.3.2+  | Yes       |
| <= 0.3.1 | No       |

## Reporting a Vulnerability

Please do **not** report undisclosed security vulnerabilities in public GitHub issues, discussions, or pull requests.

Use **GitHub Private Vulnerability Reporting** on this repository:

1. Navigate to [https://github.com/ModernOps888/custodian-seal/security/advisories/new](https://github.com/ModernOps888/custodian-seal/security/advisories/new) (or open the **Security** tab and click **Report a vulnerability**).
2. Include the affected Custodian Seal version or commit hash, subcommand or MCP tool (`verify`, `autopoison`, `cert-verify`, `serve`, `mcp`), sandbox backend (`process`, `docker`, `void`), reproduction steps or regression tests, and impact assessment (with Ed25519 private keys redacted).

We review private advisory submissions promptly, coordinate fixes and regression tests inside the private GitHub Security Advisory workspace, and credit reporters upon publication unless anonymity is requested.

## Security Boundary Scope

Custodian Seal enforces the following verification, sandbox, and cryptographic controls:

- `#![forbid(unsafe_code)]` across all 6 Rust workspace crates (`verigate-core`, `verigate-sandbox`, `verigate-autopoison`, `verigate-oracle`, `verigate-server`, `verigate-cli`)
- Ephemeral per-run workspaces that strip `.git`, `.env*`, cloud/SSH/Cargo credentials, and symlinks/NTFS junctions, seal test files read-only with pre/post SHA-256 tamper verification (`VG-HACK-TAMPER`), and scrub child process environments
- Domain-separated length-prefixed Ed25519 verification certificates (`CUSTODIAN-SEAL-CERT-V2`) and `in-toto` Statement v1 DSSE envelopes with explicit `ephemeral_key` binding, fail-closed `cert-verify`, and cryptographic re-verification prior to human sign-off (`custodian approve`)
- Canonicalized `--workspace-root` confinement over MCP (with `denied_roots` and credential-directory blocklists) and loopback-locked `:7777` Cockpit HTTP perimeter (`Host` DNS-rebinding guard, `X-Custodian-Token`, `Sec-Fetch-Site`, `Origin`, and 2-job semaphore)
- Note on untrusted code execution: The default `process` sandbox isolates env vars and files against accidental exfiltration and test cheats, not kernel exploits. When verifying untrusted third-party code, run `--backend docker` (`--network=none --cap-drop=ALL --read-only`) inside an ephemeral CI runner.
