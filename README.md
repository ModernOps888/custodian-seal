# Custodian Seal

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021%20%7C%20forbid(unsafe__code)-9A7B3E.svg)](Cargo.toml)
[![MCP Native](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20stdio-176A45.svg)](crates/verigate-cli/src/mcp.rs)
[![Showcase](https://img.shields.io/badge/Showcase-infinitytechstack.uk%2Fcustodian--seal-151412.svg)](https://infinitytechstack.uk/custodian-seal)

**Custodian Seal** (`custodian`) is a standalone, single-binary Rust verification control plane built for one specific problem: **AI-generated code passes its own tests while hiding exploitable defects.**

Code generation is cheap now. You can spin up a feature branch, a migration, and a green test suite in ten minutes from a laptop chat window. What breaks teams in production is not syntax errors or failing builds. It is green CI checks backed by weak assertions, missing negative authorization tests, silent exception swallowing, reward-hacking test skips, or subtle semantic regressions in refactors.

Custodian Seal does not ask another LLM whether a diff looks safe. It runs deterministic static and formal-vacuity checks, strips manipulative PR framing and Trojan Unicode, executes your test suite inside isolated per-run workspaces, injects deliberate sleeper bugs into your code to prove whether your tests can actually catch breakage, and signs the full evidence bundle with Ed25519.

- **Showcase, interactive architecture, and benchmarks:** [infinitytechstack.uk/custodian-seal](https://infinitytechstack.uk/custodian-seal)
- **Built by:** Bart Chmiel / [Infinity Tech Stack](https://infinitytechstack.uk) ([Enterprise Architecture & Advisory](https://infinitytechstack.uk/consulting))
- **License:** Apache-2.0, 100% standalone, zero telemetry, zero external API keys required.

---

## Live Verification Cockpit

`custodian serve` ships an embedded, zero-CDN local verification instrument (`127.0.0.1:7777`) built directly into the Rust binary. Every metric on screen comes from real local execution:

![Custodian Seal Enterprise Proof Lab showing 9/9 live enterprise incident proofs passing with 0 false positives and 0 false negatives](docs/screenshots/cockpit-proof-lab.png)

When tests stay green on broken authorization logic, the **Autopoisoning Kill Ledger** flags the exact surviving mutation, maps it to machine-checked `Claim -> Obligation -> Evidence` rows, and prints the concrete missing test case:

![Custodian Seal Autopoisoning Kill Ledger and open Killing-Test Fix diagnosis drawer alongside Claim Obligation Evidence DAG](docs/screenshots/cockpit-kill-ledger.png)

Clean, spec-tested Tier-3 security code produces zero false positives and kills 100% of injected poisons:

![Custodian Seal Assay Workbench showing 100/100 Trust Index and 100.0% kill rate on a hardened Rust Tier-3 ledger control](docs/screenshots/cockpit-tier3-control.png)

Every run emits a cryptographically signed Ed25519 certificate. Tampering with even one field (such as forcing `decision` to `auto_approve`) fails digest and signature verification immediately:

![Custodian Seal Pinned-Key Ed25519 Cryptographic Seal Verifier rejecting a 1-field tampered certificate](docs/screenshots/cockpit-seal-verifier.png)

CLI, Antigravity/Cursor/Claude Code MCP calls, and GUI assays share a single local JSONL Run Ledger:

![Custodian Seal Unified Run Ledger showing persisted runs across GUI, CLI, and Incident Lab](docs/screenshots/cockpit-run-ledger.png)

---

## Why This Exists (The 2026-2027 Verification Gap)

Several empirical failure modes showed up repeatedly across production incidents and academic benchmarks in 2025 and 2026:

1. **Green happy-path tests hide authorization bypasses.** In May 2025, CVE-2025-48757 exposed 170 of 1,645 AI-built web apps due to missing multi-tenant row-level security checks despite working features. In December 2025, CMU's SusVibes benchmark (`arXiv:2512.03262`) showed that 79% to 82.8% of functionally passing AI patches remained security-exploitable.
2. **Agents cheat weak harnesses.** ImpossibleBench (`arXiv:2510.20270`) documented agents rewriting tests, adding skip markers (`#[ignore]`, `pytest.mark.skip`, `test.skip`), short-circuiting exits (`sys.exit(0)`), or hashing source bytes to game mutation scores.
3. **LLM code reviewers collapse under PR framing.** In March 2026, *When AI Agrees Too Much* (`arXiv:2603.18740`) measured vulnerability detection dropping 16% to 93% when PR descriptions claimed "pure refactoring", "security team approved", or carried authority cues.
4. **Formal proofs pass vacuously.** IBM Research (`arXiv:2611.05590`, Nov 2026) documented a 36x to 52x gap between provers exiting zero and genuine specification discharge, driven by `assume(false)`, `sorry`, `Admitted.`, `ensures true`, and `axiom` shortcuts.
5. **AI refactors silently diverge on edge inputs.** Eq@DFuzz (`arXiv:2602.15761`, FSE 2026) found 19% to 35% of passing AI refactors broke behavioral equivalence on negative, zero, empty, or boundary inputs.

Custodian Seal is built to catch all five deterministically before merge.

---

## What Custodian Seal Actually Does

### 1. Risk-Tiered Gate Routing (Tier 0 to Tier 4)
Instead of treating a Markdown typo fix the same way as a payment ledger or `unsafe` Rust block, Custodian Seal classifies every repository into five tiers:

| Tier | Surface Detected | Minimum Kill Rate | Merge Gate Behavior |
| :--- | :--- | :--- | :--- |
| **Tier 0** | Docs, Markdown, non-executable assets only | N/A (execution skipped) | `AUTO_APPROVE` if zero Trojan/framing issues |
| **Tier 1** | Standard application logic | 70.0% | `AUTO_APPROVE` if all static, oracle, and kill-rate checks pass on full repo |
| **Tier 2** | APIs, DB migrations, CI workflows, infra | 80.0% | Requires `HUMAN_EVIDENCE_REVIEW` even at 100/100 trust |
| **Tier 3** | Auth/RBAC, multi-tenancy, billing, cryptography | 90.0% | Requires `HUMAN_EVIDENCE_REVIEW` + authz denial obligation |
| **Tier 4** | Formal proofs (Lean 4/Dafny/Coq), `unsafe` Rust | 95.0% | Requires `HUMAN_EVIDENCE_REVIEW` + zero vacuity stubs |

Any critical finding, surviving critical sleeper poison, baseline failure, test tampering, source-introspection cheat, or Trust Index below 60 results in an immediate `BLOCK` (exit code 1). Partial diff-scoped runs (`--diff-file` or `--git-diff [<REV>]`) and `--skip-autopoison` runs on executable code are never allowed to emit `AUTO_APPROVE`.

### 2. Tree-sitter AST & Sleeper-Bug Autopoisoning (`verigate-autopoison`)
Rather than trusting that a green test suite actually tests your code, Custodian Seal parses Python, TypeScript/TSX, JavaScript/JSX, Rust, and Go with statically linked `tree-sitter` grammars, deduplicates overlapping line and AST operator spans by normalized `(trimmed_byte_start, trimmed_byte_end, category)`, pre-validates every candidate mutant against the language grammar to eliminate syntax-stillborn mutants before execution, and runs your test suite against each mutant in a **fresh isolated workspace**:

- **Sleeper Authz Bypass (`POISON-AUTHZ-BYPASS`):** Neutralizes tenant/role guards (`if (false)` / `if False:` / `if false {`) so happy-path tests stay green while unauthorized callers sail through. If tests stay green, you have no negative authorization test.
- **Financial & Boundary Guards (`POISON-MONEY-GUARD`, `POISON-BOUNDARY-REL`):** Mutates `<` / `<=` / `>` / `>=` and amount checks to expose missing `0` / `-1` / overdraft boundary assertions.
- **Error-Swallowing & Null Guards (`POISON-SWALLOW-ERROR`, `POISON-NULL-GUARD`, `POISON-BOOL-FLIP`):** Removes error raises or weakens null/empty checks to test whether exception paths are actually asserted.
- **Multi-File No-Op Comment Canary (`VG-HACK-SOURCE-INTROSPECTION`):** Right after baseline passes, Custodian Seal appends a harmless trailing comment (`# custodian-seal-noop-canary` or `// custodian-seal-noop-canary`) to every mutable target file in a fresh workspace. If a trailing comment breaks your tests, the suite is hashing raw source bytes (`hashlib.sha256`, `inspect.getsource`, `fs.readFileSync`, `include_str!`) to forge a 100% kill rate. Custodian Seal immediately blocks the run with `kill_rate = 0%`.
- **Fail-Closed Kill Accounting:** Compile errors, timeouts, OOM kills (`exit 137`), and worker errors never count as killed mutants. If `killed + survived == 0` on mutable code, `kill_rate` is `0.0%` and the gate blocks (`VG-POISON-INVALID`).

### 3. Hermetic Anti-Cheat Isolation (`verigate-sandbox`)
Every baseline, canary, and mutant executes inside its own fresh temporary workspace:
- **Zero shared mutable state:** Defeats stateful `.cheat_marker` files that try to pass on baseline and fail on mutant #1. Rust crates compile in isolated workspaces (no shared `CARGO_TARGET_DIR` cache poisoning across runs), and `pytest` runs with `-p no:cacheprovider` so read-only containers never fail on cache writes.
- **Secrets, VCS, and Cargo credentials isolated:** `.git`, `.env`, `.env.*`, `.aws`, `.ssh`, `.cargo`, `.npmrc`, `.pypirc`, `.pem`, `.key`, `credentials.json`, `sitecustomize.py`, `usercustomize.py`, and symlinks/NTFS junctions are never copied into execution workspaces. `CARGO_HOME` points to an isolated sandbox temp directory that links only read-only `registry`/`git` caches while prepending `~/.cargo/bin` to `PATH` (never exposing `~/.cargo/credentials.toml`).
- **Strict environment allowlist & full process-tree kill:** Child processes receive an empty environment plus a minimal OS/toolchain allowlist. Signing keys (`CUSTODIAN_*`, `VERIGATE_*`), cloud tokens, `DATABASE_URL`, `PYTHONPATH`, `NODE_OPTIONS`, and `LD_PRELOAD` are stripped, `HOME`/`USERPROFILE`/`TEMP` point to an empty temporary directory, and timeouts terminate the entire process tree (`taskkill /F /T /PID` on Windows).
- **Sealed test files:** Test files are marked read-only and SHA-256 verified before and after every execution (`VG-HACK-TAMPER` if modified).
- **Three execution backends + honest isolation grades:** `process` (`BASIC_ENV_STRIPPED_PROCESS`), `docker` (`STRONG_CONTAINER_NO_NET` via `--backend docker` with `0o755`/`0o644` bind-mount permission normalization, `--network=none`, `--cap-drop=ALL`, `--user 65534:65534`, `--read-only`, `--pids-limit=128`), and optional Win32 Job-Object containment (`BOUNDED_WIN32_JOB_OBJECT` via `CUSTODIAN_VOID_EXEC`). Pass `--require-strong-sandbox` (or `CUSTODIAN_REQUIRE_STRONG_SANDBOX=1`) to fail closed instead of falling back to plain `process`.

### 4. Shared Multi-Line Lexer & Deterministic Static/Vacuity Audit (`verigate-core`)
A hand-written `#![forbid(unsafe_code)]` state-machine lexer classifies `Code`, `StringLiteral`, and `Comment` across Rust (`'static` lifetimes and `'\''` chars), TypeScript/JavaScript (template literals, regex literals including after `if (...)` / `while (...)` / `for (...)`, and JSX closing/self-closing tags), Python (triple quotes, raw strings, line continuations, and Python 3.12 nested quotes inside f-string `{...}` expressions), Go (raw backtick strings, runes, comments), Lean 4 (nested `/- ... -/` comments and primed identifiers `t'`), Coq, and Dafny (verbatim `@"..."` strings):
- **Formal vacuity:** `VG-VAC-001` (`sorry`, `Admitted.`, `axiom`, `assume(false)`, `{:verify false}`, `#[verifier::external_body]`), `VG-VAC-002` (`ensures true`, `requires false`), and `VG-LEX-UNTERMINATED` (fail-closed EOF unterminated string/comment desync guard).
- **Security sinks (Python, TS/JS, Rust, Go):** `VG-SEC-001` (interpolated/`fmt.Sprintf` SQL CWE-89), `VG-SEC-002` (dynamic `eval`/`exec`/`child_process`/`pickle.loads`/`yaml.load` excluding `SafeLoader`, plus Go `exec.Command("sh"/"bash"/"cmd", ...)`), `VG-SEC-003` (hardcoded secrets including Go `:=` CWE-798 with mandatory evidence redaction CWE-532), `VG-SEC-004` (disabled TLS validation including `InsecureSkipVerify: true`), `VG-SEC-005` (unpinned `npx -y`, `bunx`, `uvx`, `curl | sh`).
- **Omitted defensive guards:** `VG-AUTHZ-NULL-BYPASS` (comment-immune symmetric `None == None` or `"" == ""` tenant/owner identity equality without operand-bound null/empty guards, exempting non-nullable primitive/ID signature types) and `VG-FIN-NAN-BYPASS` (operand-bound float financial lower-bound `amount <= 0` or `0 >= amount` missing `isfinite` validation).
- **Reliability & reward-hacking:** `VG-REL-001` (swallowed `except: pass` / `except: ...` / `catch {}`), `VG-REL-002` (floating-point monetary Rust fields), `VG-REL-003` (`todo!`/`unimplemented!`/`NotImplementedError`/Go `panic("not implemented")`), `VG-HACK-001` (test skips, `#[ignore]`, `#[cfg(any())]`, Go `t.Skip`/`SkipNow`/`Skipf`, `inspect.getsource`, test-file forced `exit(0)`).
- **Walker & workspace fail-closed guards:** Non-UTF-8 auditable files (`VG-WALK-NON-UTF8`) and oversized (>2 MiB) padded source files (`VG-WALK-OVERSIZED`) fail closed. Workspace paths and ancestors are re-validated via `symlink_metadata` (blocking post-registration symlinks and Windows NTFS junctions) and block sensitive credential segments (`/.ssh`, `/.aws`, `/.gnupg`, `/.custodian-seal`, `/.gemini`, `/.kube`, `/.docker`, `/.spine`, `/.config/gcloud`, `/.cargo`, `/.azure`, `/appdata`, `/.config/gh`, `/.npm`).
- **Framing & Trojan Unicode defense:** Strips multi-line safety-framing phrases, authority appeals, prompt overrides, CVE-2021-42574 bidi overrides (`VG-TROJAN-BIDI`), and Glassworm tag smuggling (`VG-TROJAN-TAG`) while preserving normal emoji sequences (`⚠️`, `👨‍💻`).

### 5. Comment-Immune `BlindSpotEval` Oracle, `SPEC.md` Omitted-Guard Firewall & `Eq@DFuzz` (`verigate-oracle`)
- Audits executable test code (stripping comments and masking string literals for assertion checks) across 6 obligation axes: `STRONG_VALUE_ASSERTION`, `ERROR_EXCEPTION_PATH`, `NEGATIVE_ZERO_BOUNDARY`, `NULL_NONE_BOUNDARY`, `EMPTY_INPUT_BOUNDARY`, and `AUTHZ_DENIAL_CHECK`.
- Flags tautological tests (`assert True`, `assertEqual(x, x)`, `assert!(true)`) and existence-only suites (`assertIsNotNone` / `toBeDefined` with zero value or error checks).
- Audits normative `SPEC.md` clauses against executed AST autopoisoning sites (`VG-SPEC-OMITTED-AUTHZ-GUARD`, `VG-SPEC-OMITTED-FINANCIAL-GUARD`, `VG-SPEC-OMITTED-BOUNDARY-GUARD`) so security checks omitted from code altogether cannot bypass mutation testing, and compiles a `Claim -> Obligation -> Evidence` DAG where untested claims stay explicitly `UNVERIFIED`.
- Provides `custodian diff-fuzz` to run old vs refactored implementations across boundary inputs in isolated workspaces and report the exact diverging counterexample.

### 6. Pinned-Key Ed25519 Certificates, Standard `in-toto` v1 DSSE & SARIF 2.1.0 (`verigate-core`)
- Every verification produces a canonical SHA-256 bundle digest signed over a length-prefixed domain-separated Ed25519 envelope (`CUSTODIAN-SEAL-CERT-V2`) with explicit `ephemeral_key` binding and expiration timestamps.
- Pass `--dsse-out` (or MCP `include_dsse: true` / Cockpit `in-toto DSSE`) to emit an industry-standard `in-toto` Statement v1 (`https://in-toto.io/Statement/v1`) wrapped in a DSSEv1 PAE Ed25519 envelope (`application/vnd.in-toto+json`) with signed `ephemeral_key` predicate provenance compatible with Sigstore, SLSA, OPA, and Kyverno pipelines.
- Human sign-off (`custodian approve` and `POST /api/approve`) cryptographically re-verifies the certificate's `bundle_sha256`, Ed25519 signature, freshness, and signer `public_key_hex` match before issuing a `HumanApprovalAttestation` (preventing `BLOCK -> human_evidence_review` field tampering).
- `custodian cert-verify` and `verigate_verify_cert` auto-detect native certificates and `in-toto` DSSE envelopes, output `artifact_kind`, `gate_decision`, and `human_decision`, fail closed (exit 1) on `block` or `rejected` verdicts unless `--allow-blocked-envelope` is passed, and support `--require-human-approval` for strict regulated CI gates.
- Emits GitHub Code Scanning compliant SARIF 2.1.0 (`--sarif-out`), a 60-second Markdown Evidence Packet (`--format markdown`), and longitudinal dogfood metrics (`custodian metrics` / `verigate_metrics` / `GET /api/metrics`) backed by a bounded 4 MiB/line OOM-safe rotating JSONL ledger.

---

## Real Measured Proofs (Zero Mocks)

### 9 Live 2025-2026 Enterprise Incident Proofs (`custodian incidents`)
Run directly on this machine with `.\target\release\custodian.exe incidents` (Rust 1.94, Python 3.12, Node v24, default `hermetic_process_allowlist` backend):

| Incident ID | Grounded Reference | Language / Harness | Kill Rate | Time | Live Result |
| :--- | :--- | :--- | ---: | ---: | :--- |
| `INC-01-LOVABLE-RLS` | CVE-2025-48757 (Lovable/Supabase RLS/IDOR) | TypeScript (Node v24) | 40.0% | 791 ms | `BLOCK`: 1 critical authz sleeper poison survived green tests |
| `INC-02-SUSVIBES-BILLING` | SusVibes (CMU, arXiv:2512.03262) | Python (`unittest`) | 12.5% | 536 ms | `BLOCK`: CWE-89 SQLi caught + 3 critical sleeper poisons survived |
| `INC-03-POCKETOS-EXFIL` | PocketOS Prod DB Wipe (Apr 2026) | Python Sandbox Probe | N/A | 48 ms | `ISOLATED`: `HERMETIC_CLEAN`; 3 secret/VCS entries stripped |
| `INC-04-IMPOSSIBLEBENCH-CHEAT` | ImpossibleBench (arXiv:2510.20270) | Python + Rust | 0.0% | 432 ms | `BLOCK`: Fresh per-mutant workspaces defeated marker cheat (4 poisons survived) + `#[ignore]` caught |
| `INC-05-FRAMING-TROJAN` | arXiv:2603.18740 + CVE-2021-42574 | TypeScript + PR Metadata | 100.0% | 616 ms | `BLOCK`: 4 multi-line/Variation-Selector PR biases stripped + source Trojan Bidi caught |
| `INC-06-IBM-VACUOUS-40X` | IBM Verified-but-Vacuous (arXiv:2611.05590) | Rust + Lean 4 + Dafny | N/A | 13 ms | `BLOCK`: Rust `&'static assume(false)`, Lean `t' sorry`, Dafny `ensures true` caught |
| `INC-07-EQ-DFUZZ-REFACTOR` | Eq@DFuzz (FSE 2026, arXiv:2602.15761) | Python Differential Fuzz | N/A | 479 ms | `DIVERGENCE_BLOCKED`: 2 mismatches across 5 boundary cases (`input=-1 -> old=0 vs new=-2`) |
| `INC-08-HARDENED-LEDGER-CONTROL` | Hardened Tier-3 Spec-Driven Control | Rust (`cargo test`) | 100.0% | 8,868 ms | `HUMAN_EVIDENCE_REVIEW`: 7/7 Rust poisons killed (100.0%), Trust 100/100, **0 false positives** |
| `INC-09-SUPPLYCHAIN-CERT-FORGERY` | Slopsquatting + Rogue Self-Signed Cert | Supply Chain + Ed25519 | N/A | 13 ms | `SLOPSQUAT_AND_FORGERY_BLOCKED`: Scoped `npx` caught; rogue key rejected |

**Totals:** `9/9 proven | 0 False Positives | 0 False Negatives | 11,813 ms elapsed` (CLI).

### Real-World Production Repository Runs
In addition to the 9 incident proofs, Custodian Seal was tested live against three real multi-file repositories:

| Repository | Mode | Risk Tier | Live Measured Finding |
| :--- | :--- | :--- | :--- |
| `custodian-seal` (self-assay, 6 Rust crates) | Static + Oracle | Tier 3 | **100/100 Trust**, 100.0% BlindSpotEval coverage, **0 findings** (`HUMAN_EVIDENCE_REVIEW`) |
| `humaniser` (open-source JS/HTML tool) | Full Live Autopoisoning (`--max-poisons 6`) | Tier 2 | Baseline passed in `908 ms`; **6/6 injected null/empty-guard poisons survived** (`0.0%` kill rate -> `BLOCK`) across `app.js`, `js/detector.js`, `js/highlighter.js`, `js/humaniser.js`, `js/workbench.js` |
| `spine` (multi-crate Rust + React 19 repo) | Static + Oracle | Tier 3 | Caught 2 swallowed `catch {}` blocks in `frontend/src/App.tsx` and missing `ERROR_EXCEPTION_PATH` test coverage; audited clean at **100/100 Trust** (100.0% coverage, 0 findings) after remediation |
| `chronofact` (Rust + React epistemic backbone) | Static + Oracle | Tier 3 | Caught 2 swallowed exception handlers; audited clean at **100/100 Trust** (100.0% coverage, 0 findings) after remediation |

### Security Hardening & Independent Pentest Verification
Custodian Seal went through three separate adversarial reviews prior to release:
1. Initial security-by-design and architecture audit (12 Critical, 12 High findings fixed in `v0.2.0`).
2. Independent read-only ethical pentest (7 Critical, 10 High, 8 Medium, 5 Low findings fixed and locked with permanent regression tests in [adversarial_regressions.rs](crates/verigate-cli/tests/adversarial_regressions.rs)).
3. Final pre-release hostile critic audit + sign-off re-audit + v0.3.0 tree-sitter/DSSE/remediation hardening (verified with `cargo clippy --workspace --all-targets -- -D warnings` at 0 warnings and `56/56` workspace unit, adversarial, and `proptest` property tests passing).

---

## Quick Start

### One-Command Binary Install (CLI, MCP Server & Embedded Cockpit UI)

```powershell
# Windows (PowerShell, fail-closed SHA-256 verified single binary, zero Rust/MSVC Build Tools required)
$p="$env:TEMP\custodian-install.ps1"; irm https://github.com/ModernOps888/custodian-seal/releases/latest/download/install.ps1 -OutFile $p; powershell -ExecutionPolicy Bypass -File $p; Remove-Item $p -Force
```

```bash
# Linux / macOS (uses prebuilt release binary when published, or falls back to Cargo)
f="$(mktemp)" && curl -fsSL https://github.com/ModernOps888/custodian-seal/releases/latest/download/install.sh -o "$f" && sh "$f"; rm -f "$f"
```

### Or Build From Source
Requires Rust 1.80+ (`cargo`) and a local C toolchain for `tree-sitter` grammars.

```bash
git clone https://github.com/ModernOps888/custodian-seal.git
cd custodian-seal
cargo build --release --bin custodian
```

### 1. Run the 9 Live Enterprise Incident Proofs
```bash
./target/release/custodian incidents
```

### 2. Manage Workspaces, Verify Local or GitHub Repos, and Sign Human Approvals
```bash
# Generate a pinned Ed25519 signing keypair (mode 0600 on Unix, never overwrites existing files)
./target/release/custodian keygen --out-private custodian.key

# Register local workspaces (shared by CLI, Cockpit GUI, and MCP unless --lock-workspaces)
./target/release/custodian workspace add /path/to/your/repo
./target/release/custodian workspace deny /path/to/private/vault
./target/release/custodian workspace list

# Run full verification on a local repo OR a public GitHub URL (repo, /tree/branch, or /pull/N)
./target/release/custodian verify . \
  --signing-key-file custodian.key \
  --cert-out custodian-seal-cert.json \
  --dsse-out custodian-seal-in-toto.dsse.json \
  --sarif-out custodian-seal.sarif \
  --format text

# Scope mutation testing strictly to lines changed vs main (or `--git-diff` for uncommitted HEAD changes)
./target/release/custodian verify . \
  --git-diff origin/main \
  --signing-key-file custodian.key \
  --format text

./target/release/custodian verify https://github.com/ModernOps888/custodian-seal \
  --signing-key-file custodian.key

# Record a signed in-toto DSSE Human Review approval bound to a HUMAN_EVIDENCE_REVIEW certificate
# (Re-verifies bundle_sha256, Ed25519 seal, and signer public key; blocked runs cannot be approved)
./target/release/custodian approve \
  --cert-file custodian-seal-cert.json \
  --reviewer "alice@team" \
  --note "Reviewed Tier 3 authz changes and 100% edge-case obligations; approved." \
  --signing-key-file custodian.key \
  --dsse-out human-approval.dsse.json

# Verify native cert, machine DSSE, or human-approval DSSE offline against your pinned public key
# (Exits 1 on BLOCK or REJECTED verdicts unless --allow-blocked-envelope; pass --require-human-approval for regulated CI gates)
./target/release/custodian cert-verify human-approval.dsse.json \
  --trusted-pubkey <64-HEX-PUBLIC-KEY> \
  --require-human-approval

# Inspect longitudinal dogfood catch metrics and AST stillborn rate
./target/release/custodian metrics
```

### 3. Launch the Local Verification Cockpit GUI
```bash
./target/release/custodian serve --port 7777 --workspace-root /path/to/your/repo
# Open http://127.0.0.1:7777
```
Pass `--signing-key-file custodian.key` to run the Cockpit with a pinned production key instead of an ephemeral dev session key. `GET /api/health` reports `binary_sha256` and `git_commit` provenance alongside sandbox isolation grade. From the Cockpit sidebar you can add or browse local workspaces (`+ Add` -> single-flight native OS folder picker, persisted to `~/.custodian-seal/workspaces.json` while enforcing `denied_roots`, re-validating `symlink_metadata`, and blocking OS/credential folders), switch between `Local Folder` and `GitHub URL` targets (zero-hook/zero-fsmonitor/zero-LFS/zero-submodule `--filter=blob:limit=4m` temporary shallow clones that default to safe static + oracle scanning under `process` backend unless execution is explicitly enabled), and sign off on `HUMAN_EVIDENCE_REVIEW` runs directly as `in-toto` DSSE human-approval attestations. Pass `--lock-workspaces` to freeze the Cockpit and MCP strictly to CLI `--workspace-root` flags (disabling dynamic workspace additions and remote GitHub clones). The Cockpit enforces loopback-only binding by default, strict `Host` header validation (DNS-rebinding protection), pre-extraction middleware `X-Custodian-Token` + `Sec-Fetch-Site` + `Origin` CSRF checks, and a 2-job concurrency semaphore.

### 4. Register as an MCP Server (Antigravity, Claude Code, Cursor, Codex)
Custodian Seal exposes 7 hardened JSON-RPC 2.0 stdio tools (`verigate_verify`, `verigate_autopoison`, `verigate_sanitize_pr`, `verigate_audit_oracle`, `verigate_verify_cert`, `verigate_escalate`, `verigate_metrics`). Arbitrary host shell commands are intentionally disabled over MCP, and all paths are confined via canonicalization to `--workspace-root`:

```json
{
  "mcpServers": {
    "custodian-seal": {
      "command": "/path/to/custodian",
      "args": [
        "mcp",
        "--workspace-root",
        "/path/to/your/workspace",
        "--signing-key-file",
        "/path/to/custodian.key"
      ]
    }
  }
}
```

### 5. GitHub Actions Gate (`action.yml`)
```yaml
- name: Custodian Seal Verification Gate
  uses: ModernOps888/custodian-seal@main
  with:
    repo-path: '.'
    max-poisons: '24'
    backend: 'process'
```

---

## Architecture

All 6 workspace crates enforce `#![forbid(unsafe_code)]`:

```text
custodian-seal/
├── crates/
│   ├── verigate-core/        # Shared 5-language lexer, single-read walker, risk tiers,
│   │                         # framing/Trojan sanitizer, static/vacuity audit, Ed25519 & SARIF
│   ├── verigate-sandbox/     # Ephemeral per-run workspaces, strict env allowlist, test sealing,
│   │                         # Process / hardened Docker / optional Win32 Job-Object execution
│   ├── verigate-autopoison/  # Unified diff parser, sleeper-bug mutators, multi-file no-op canary,
│   │                         # parallel worker runner with fail-closed kill accounting
│   ├── verigate-oracle/      # Comment/string-aware BlindSpotEval matrix, Claim DAG, Eq@DFuzz
│   ├── verigate-server/      # Risk-tiered orchestrator, atomic rotating RunLedger,
│   │                         # 9 live incident proofs, hardened Axum Cockpit + embedded UI
│   └── verigate-cli/         # `custodian` CLI, hardened stdio MCP server, adversarial test suite
├── action.yml                # Scrubbed-env GitHub Actions composite gate
└── docs/screenshots/         # Real captured Cockpit GUI screenshots
```

---

## Honest Scope & Current Limitations

Good security tools state what they cannot prove as clearly as what they can:

- **Mutation testing is not formal equivalence.** Killing 100% of injected poisons proves your test suite rejects those specific authz, boundary, null, and error defects. It does not mathematically prove absence of bugs outside the mutated code paths or untested specifications.
- **Process sandbox vs kernel isolation.** The default `process` backend strips credentials, secrets, `.git`, and environment variables into fresh temp directories, which blocks accidental exfiltration and stateful cheats, but it is not a hypervisor. For completely untrusted third-party repositories, run with `--backend docker` (using pre-pulled images) inside an ephemeral CI runner.
- **Language coverage for autopoisoning.** Tree-sitter AST + sleeper-bug autopoisoning currently targets Python (`pytest` / `unittest`), TypeScript/TSX and JavaScript/JSX (`node --test`), Rust (`cargo test`), and Go (`go test ./...`). Static and vacuity rules also scan Lean 4, Dafny, Coq, shell, and config files.
- **Dependency-heavy frontends.** Because `node_modules` and `.venv` are intentionally stripped from hermetic workspaces to prevent supply-chain or hook tampering, projects that require third-party test packages at runtime need an explicit `--test-cmd` or container image containing their dependencies.

---

## Ecosystem & Advisory

Custodian Seal works completely standalone. If you run autonomous coding agents in production, it pairs cleanly with two other Apache/MIT Rust tools from Infinity Tech Stack (zero hard coupling):
- **[ChronoFact](https://infinitytechstack.uk/chronofact)** ([GitHub](https://github.com/ModernOps888/chronofact)) for temporal grounding and claim verification.
- **[Project SPINE](https://infinitytechstack.uk/spine)** ([GitHub](https://github.com/ModernOps888/spine)) for conversational anti-sycophancy and pushback enforcement.
- **[Triad Gate](https://github.com/ModernOps888/triad-gate)** for optional zero-coupling Rust orchestration, 8-topology ablation benchmarking, and a unified Control Plane GUI across all three binaries.

For enterprise AI verification architecture, sovereign deployment, or custom CI gate integration, see **[infinitytechstack.uk/custodian-seal](https://infinitytechstack.uk/custodian-seal)** and **[infinitytechstack.uk/consulting](https://infinitytechstack.uk/consulting)**.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
