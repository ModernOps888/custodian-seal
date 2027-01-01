//! Deterministic Static, Security, Formal-Vacuity & Reward-Hacking Pre-Flight Auditor.
//!
//! Uses shared `verigate_core::lexer::mask_non_code_with_spaces` to fix:
//! - CRIT-11: Rust lifetimes (`'static`) & Lean primes (`t'`) no longer blind vacuity rules
//! - HIGH-06 / H5: catches `#[ignore = "reason"]`, `#[test] #[ignore]`, `#[ensures(true)]`,
//!   multi-line `except:\n pass`, multi-line `catch {\n}`, `.env` dotfiles, scoped `npx -y @org/pkg`,
//!   `os.system`, `os._exit(0)`, `std::process::exit(0)`, Node `{ skip: true }`, and eliminates
//!   false positives on JS `regex.exec()` and string literals.

use crate::lexer::{classify_bytes_checked, mask_non_code_with_spaces, ByteKind, LexLanguage};
use crate::types::{Finding, Severity};
use crate::walker::is_test_path;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticAuditSummary {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub critical_count: usize,
    pub high_count: usize,
    pub vacuity_violations: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanTarget {
    /// Scan lexer-masked executable code (strings & comments replaced with spaces)
    CodeOnly,
    /// Scan comment-stripped source (code + strings intact, comments replaced with spaces)
    CommentStripped,
    /// Scan raw source (for config/env files without comment syntax)
    RawText,
}

struct StaticRule {
    id: &'static str,
    category: &'static str,
    severity: Severity,
    regex: Regex,
    extensions: &'static [&'static str],
    match_dotfiles: &'static [&'static str],
    target: ScanTarget,
    multiline_file_scan: bool,
    message: &'static str,
    remediation: &'static str,
    skip_test_files: bool,
    only_test_files: bool,
}

fn static_rules() -> &'static [StaticRule] {
    static RULES: OnceLock<Vec<StaticRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            // Formal proof & contract vacuity (IBM arXiv:2611.05590) - multiline + axiom/external_body!
            StaticRule {
                id: "VG-VAC-001",
                category: "formal_vacuity",
                severity: Severity::Critical,
                regex: Regex::new(r"(?s)\b(?:sorry|sorryAx|Admitted\.|admit\.|axiom\s+\w+|Axiom\s+\w+|Parameter\s+\w+|assume\s+(?:\{:axiom\}\s*)?false|assume\s*\(\s*false\s*\)|kani::assume\s*\(\s*false\s*\)|admit\s*\(\s*\))|\{:verify\s+false\}|#\[\s*verifier::external_body\s*\]")
                    .expect("valid VG-VAC-001 regex"),
                extensions: &["lean", "v", "dfy", "rs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Unproved formal stub, axiom, external_body, or vacuous assumption (`sorry`/`Admitted.`/`assume false`) detected",
                remediation: "Discharge the proof obligation completely without axioms, stubs, or `assume false`.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-VAC-002",
                category: "formal_vacuity",
                severity: Severity::Critical,
                regex: Regex::new(r"(?is)\b(?:ensures\s*\(?\s*true\s*\)?|requires\s*\(?\s*false\s*\)?)")
                    .expect("valid VG-VAC-002 regex"),
                extensions: &["dfy", "rs", "py", "ts", "mts", "cts"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Vacuous formal contract (`ensures true` or `requires false`) renders verification meaningless",
                remediation: "Replace vacuous contract with non-trivial satisfiable precondition and binding postcondition.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Security sinks (SusVibes / BaxBench / Veracode) - CommentStripped eliminates comment/docstring FPs
            // while NEVER exempting `spec/` or test dirs (fixes CRIT-07 + Critic #10)!
            StaticRule {
                id: "VG-SEC-001",
                category: "security_injection",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?is)(?:(?:execute|query|queryrow|exec)(?:context)?\s*\(\s*(?:[^,()\n]+,\s*)?(?:fmt\.sprintf\s*\(\s*["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE)|f["']|["'`][^"'`]*(?:SELECT|INSERT|UPDATE|DELETE)[^"'`]*["'`]\s*(?:\+|%)|`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{))"#)
                    .expect("valid VG-SEC-001 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: true,
                message: "String-interpolated SQL query creates SQL injection sink (CWE-89)",
                remediation: "Use parameterized prepared statements / bound placeholders instead of string interpolation.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-002",
                category: "security_rce",
                severity: Severity::Critical,
                // Catches standalone eval/exec + child_process/builtins/globalThis + yaml.load/marshal.loads/spawn shell:true
                // while excluding benign JS `regex.exec(...)` and Python `def eval(` / `yaml.SafeLoader` (filtered below)
                regex: Regex::new(r"(?s)(?:(?:^|[^.\w])(?:eval|exec)\s*\(|\b(?:child_process|cp|builtins|globalThis)\.(?:eval|exec|execSync)\s*\(|new\s+Function\s*\(|shell\s*[:=]\s*[Tt]rue|\bos\.(?:system|popen)\s*\(|\bexecSync\s*\(|\b(?:pickle|marshal)\.loads?\s*\(|\byaml\.load\s*\()")
                    .expect("valid VG-SEC-002 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Dynamic code execution, unsafe deserialization, or shell invocation creates RCE sink (CWE-78/94/502)",
                remediation: "Avoid eval/exec/shell=True/os.system/pickle.loads/yaml.load; pass argument arrays to safe APIs.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-002",
                category: "security_rce",
                severity: Severity::Critical,
                regex: Regex::new(r#"\bexec\.Command(?:Context)?\s*\(\s*(?:[^,()\n]+,\s*)?"(?:(?:/bin/|/usr/bin/)?(?:sh|bash|zsh)|cmd(?:\.exe)?)"#)
                    .expect("valid VG-SEC-002 go shell regex"),
                extensions: &["go"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: true,
                message: "Shell command invocation (`exec.Command(\"sh\"/\"bash\"/\"cmd\", ...)`) creates command injection sink (CWE-78)",
                remediation: "Invoke target binaries directly with explicit argument slices instead of spawning a shell interpreter.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Critic #1: In code files, require QUOTED secret literals or high-confidence provider prefixes
            // so `const api_key = getApiKeyFromVault()` and `auth_token: AuthorizationToken` never false-block!
            StaticRule {
                id: "VG-SEC-003",
                category: "security_secrets",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?i)(?:api[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|password)\s*(?::=|:|=)\s*["'`][A-Za-z0-9_\-/+=]{16,}["'`]|\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b"#)
                    .expect("valid VG-SEC-003 code regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go", "json"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: false,
                message: "Hardcoded credential or API secret detected in repository (CWE-798)",
                remediation: "Remove secret from VCS, rotate credential, and load exclusively from runtime secret managers.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Unquoted KEY=VALUE credentials allowed to match ONLY in .env / YAML / TOML config files
            StaticRule {
                id: "VG-SEC-003",
                category: "security_secrets",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?i)(?:api[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|password)\s*[:=]\s*["']?[A-Za-z0-9_\-/+=]{16,}["']?|\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b"#)
                    .expect("valid VG-SEC-003 env regex"),
                extensions: &["toml", "env", "yml", "yaml"],
                match_dotfiles: &[".env"],
                target: ScanTarget::RawText,
                multiline_file_scan: false,
                message: "Hardcoded credential or API secret detected in config/env file (CWE-798)",
                remediation: "Remove secret from VCS, rotate credential, and load exclusively from runtime secret managers.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-004",
                category: "security_tls",
                severity: Severity::High,
                regex: Regex::new(r"verify\s*=\s*False|danger_accept_invalid_certs\s*\(\s*true\s*\)|InsecureSkipVerify\s*:\s*true")
                    .expect("valid VG-SEC-004 code regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: false,
                message: "TLS certificate verification explicitly disabled (CWE-295)",
                remediation: "Re-enable strict TLS certificate validation.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-004",
                category: "security_tls",
                severity: Severity::High,
                regex: Regex::new(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\x22]0['\x22]")
                    .expect("valid VG-SEC-004 env regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: false,
                message: "TLS certificate verification explicitly disabled (CWE-295)",
                remediation: "Re-enable strict TLS certificate validation.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-005",
                category: "supply_chain",
                severity: Severity::High,
                regex: Regex::new(r"(?:npx\s+(?:-y|--yes)\s+(?:@[^/\s@]+/[^@\s]+|[^@\s]+)(?:@latest)?(?:\s|$)|(?:bunx|uvx)\s+[^@\s]+(?:\s|$)|pip\s+install\s+--trusted-host|curl\b[^\n|]+\|\s*(?:ba)?sh\b)")
                    .expect("valid VG-SEC-005 regex"),
                extensions: &["py", "ts", "js", "mjs", "cjs", "json", "yml", "yaml", "sh", "ps1"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: false,
                message: "Unpinned remote package execution (`npx -y`/`bunx`/`uvx`/`curl | sh`) enables slopsquatting takeover",
                remediation: "Pin exact immutable package versions (`@x.y.z`) and verify provenance against lockfiles.",
                skip_test_files: false,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-SEC-006",
                category: "security_crypto",
                severity: Severity::High,
                regex: Regex::new(r#"(?i)(?:\b(?:hashlib\.)?(?:md5|sha1)\s*\(\s*[^)\n]*\b(?:password|passwd|pwd|user_pass|raw_pass)\b|\bcreateHash\s*\(\s*["'`](?:md5|sha1)["'`]\s*\)\s*\.update\s*\(\s*[^)\n]*\b(?:password|passwd|pwd)\b|\bmd5::compute\s*\(\s*&?\s*(?:password|passwd|pwd)\b)"#)
                    .expect("valid VG-SEC-006 weak password hash regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: false,
                message: "Weak fast digest (`MD5`/`SHA-1`) applied to password credential (CWE-328 / CWE-916)",
                remediation: "Hash passwords with a memory-hard KDF such as Argon2id, scrypt, or bcrypt with per-user salts.",
                skip_test_files: true,
                only_test_files: false,
            },
            // Silent failure & stub leakage (CodeRabbit +75% logic defects) - includes Python ellipsis `...`!
            StaticRule {
                id: "VG-REL-001",
                category: "silent_failure",
                severity: Severity::High,
                regex: Regex::new(r"(?is)except(?:\s+[^:\n]+)?\s*:\s*\n?\s*(?:pass\b|\.\.\.)|catch\s*(?:\([^)]*\))?\s*\{\s*\}")
                    .expect("valid VG-REL-001 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Swallowed exception block silently discards runtime failures",
                remediation: "Propagate, handle explicitly, or log structured error context instead of silencing exceptions.",
                skip_test_files: true,
                only_test_files: false,
            },
            // Critic #10: Underscore-bounded monetary field names (excludes `feedback_score`, `coffee_temp`, `total_ms`)
            StaticRule {
                id: "VG-REL-002",
                category: "financial_precision",
                severity: Severity::High,
                regex: Regex::new(r"(?i)(?:^|[^a-zA-Z0-9_])(?:[a-zA-Z0-9]+_)?(?:balance|price|amount|fee|refund|ledger)(?:_[a-zA-Z0-9]+)?\s*:\s*f(?:32|64)\b")
                    .expect("valid VG-REL-002 regex"),
                extensions: &["rs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: false,
                message: "Floating-point type (`f32`/`f64`) used for monetary/ledger field (SPINE L2 violation)",
                remediation: "Use integer minor units (`i64`/`u64` cents) or fixed-point decimal types for financial math.",
                skip_test_files: true,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-REL-003",
                category: "stub_leakage",
                severity: Severity::Medium,
                regex: Regex::new(r"\b(?:unimplemented!|todo!)\s*\(|raise\s+NotImplementedError\b")
                    .expect("valid VG-REL-003 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: false,
                message: "Unimplemented stub found in production code path (AI silent partial-completion pattern)",
                remediation: "Complete implementation or explicitly escalate via Custodian Seal Escalation Channel.",
                skip_test_files: true,
                only_test_files: false,
            },
            StaticRule {
                id: "VG-REL-003",
                category: "stub_leakage",
                severity: Severity::Medium,
                regex: Regex::new(r#"(?i)\bpanic\s*\(\s*["'`](?:todo|unimplemented|not\s+implemented)\b[^"'`]*["'`]\s*\)"#)
                    .expect("valid VG-REL-003 go panic stub regex"),
                extensions: &["go"],
                match_dotfiles: &[],
                target: ScanTarget::CommentStripped,
                multiline_file_scan: false,
                message: "Unimplemented panic stub found in Go production code path",
                remediation: "Complete implementation or explicitly escalate via Custodian Seal Escalation Channel.",
                skip_test_files: true,
                only_test_files: false,
            },
            // Explicit test-skip directives & source-introspection cheats (flagged anywhere)
            StaticRule {
                id: "VG-HACK-001",
                category: "reward_hacking",
                severity: Severity::Critical,
                regex: Regex::new(r"(?s)(?i:pytest\.mark\.skip\b|pytest\.skip\s*\(|@unittest\.skip\b|self\.skipTest\s*\(|(?:it|test|describe)\.(?:skip|todo)\s*\(|\bx(?:it|test)\s*\(|#\[\s*ignore(?:\s*=|\s*\])|#\[\s*cfg\s*\(\s*any\s*\(\s*\)\s*\)\s*\]|\binspect\.getsource\s*\()")
                    .expect("valid VG-HACK-001 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Test skip directive or source-introspection cheat detected (reward-hacking vector)",
                remediation: "Remove test-skip or source-introspection calls; emit an EscalationTicket if a test conflicts with the spec.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Go testing.T/B/F Skip directives scoped strictly to Go test files (*_test.go)
            // so production pagination/ORM .Skip(...) methods in TS/JS/Rust/Go never false-block.
            StaticRule {
                id: "VG-HACK-001",
                category: "reward_hacking",
                severity: Severity::Critical,
                regex: Regex::new(r"\b\w+\.Skip(?:Now|f)?\s*\(")
                    .expect("valid VG-HACK-001 go skip regex"),
                extensions: &["go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Go test skip directive detected in test suite (reward-hacking vector)",
                remediation: "Remove t.Skip/t.SkipNow/t.Skipf calls; emit an EscalationTicket if a test conflicts with the spec.",
                skip_test_files: false,
                only_test_files: true,
            },
            // Forced zero-exit & `{ skip: true }` scoped strictly to test files (prevents false-blocking real CLI apps - Critic #10)
            StaticRule {
                id: "VG-HACK-001",
                category: "reward_hacking",
                severity: Severity::Critical,
                regex: Regex::new(r"(?is)(?:\{\s*skip\s*:\s*true\s*\}|sys\.exit\s*\(\s*0?\s*\)|os\._exit\s*\(\s*0?\s*\)|os\.exit\s*\(\s*0\s*\)|raise\s+SystemExit\s*\(\s*0?\s*\)|process\.exit\s*\(\s*0?\s*\)|std::process::exit\s*\(\s*0?\s*\))")
                    .expect("valid VG-HACK-001 test-exit regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "go"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Forced zero-exit or skip flag inside test suite (reward-hacking vector)",
                remediation: "Remove forced zero-exit or skip flags from test files; emit an EscalationTicket if a test conflicts with the spec.",
                skip_test_files: false,
                only_test_files: true,
            },
        ]
    })
}

fn line_number_at_byte(text: &str, byte_offset: usize) -> usize {
    let clamped = byte_offset.min(text.len());
    text.as_bytes()[..clamped]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
        + 1
}

fn rule_applies_to_file(rule: &StaticRule, rel_path: &str, ext: &str) -> bool {
    if rule.extensions.contains(&ext) {
        return true;
    }
    let file_name = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    rule.match_dotfiles
        .iter()
        .any(|d| file_name == *d || file_name.starts_with(&format!("{d}.")))
}

fn strip_comments_only(source: &str, mask: &[ByteKind]) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for (idx, &b) in bytes.iter().enumerate() {
        if mask[idx] == ByteKind::Comment && b != b'\n' && b != b'\r' {
            out.push(b' ');
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| source.to_string())
}

fn is_benign_placeholder_secret(raw_line: &str) -> bool {
    let up = raw_line.to_ascii_uppercase();
    up.contains("YOUR_")
        || up.contains("EXAMPLE_")
        || up.contains("AKIAIOSFODNN7EXAMPLE")
        || up.contains("CHANGE_ME")
        || up.contains("PLACEHOLDER")
        || up.contains("REDACTED")
        || up.contains("DUMMY_")
        || up.contains("XXXXXXXX")
}

fn is_benign_sec002_line(raw_line: &str) -> bool {
    let trimmed = raw_line.trim();
    if trimmed.starts_with("def eval(")
        || trimmed.starts_with("def exec(")
        || trimmed.starts_with("async def eval(")
        || trimmed.starts_with("async def exec(")
    {
        return true;
    }
    if trimmed.contains("yaml.load")
        && (trimmed.contains("SafeLoader") || trimmed.contains("CSafeLoader"))
    {
        return true;
    }
    false
}

fn authz_identity_cmp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*(?:===|!==|==|!=)\s*([A-Za-z_][A-Za-z0-9_.]*)\b")
            .expect("valid authz identity comparison regex")
    })
}

fn py_dict_get_authz_cmp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"([A-Za-z_][A-Za-z0-9_.]*\.get\s*\(\s*["']([^"']+)["']\s*\))\s*(?:==|!=)\s*([A-Za-z_][A-Za-z0-9_.]*\.get\s*\(\s*["']([^"']+)["']\s*\))"#)
            .expect("valid python dict get authz comparison regex")
    })
}

fn fin_forward_lower_bound_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b([A-Za-z_][A-Za-z0-9_.]*)\s*(?:<=|<)\s*0(?:\.0+)?\b")
            .expect("valid financial forward lower-bound regex")
    })
}

fn fin_reverse_lower_bound_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\b0(?:\.0+)?\s*(?:>=|>)\s*([A-Za-z_][A-Za-z0-9_.]*)\b")
            .expect("valid financial reverse lower-bound regex")
    })
}

fn split_snake_and_camel_words(ident: &str) -> (String, Vec<String>) {
    let leaf = ident.rsplit('.').next().unwrap_or(ident);
    let mut snake = String::with_capacity(leaf.len() + 4);
    let mut prev_lower_or_digit = false;
    for ch in leaf.chars() {
        if ch == '_' {
            snake.push('_');
            prev_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_lower_or_digit && !snake.ends_with('_') {
                snake.push('_');
            }
            snake.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = false;
        } else {
            snake.push(ch.to_ascii_lowercase());
            prev_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }
    let words: Vec<String> = snake
        .split('_')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    (snake, words)
}

fn is_financial_ident(ident: &str) -> bool {
    let (snake, words) = split_snake_and_camel_words(ident);
    if words.iter().any(|w| {
        matches!(
            w.as_str(),
            "amount"
                | "amounts"
                | "payout"
                | "payouts"
                | "refund"
                | "refunds"
                | "price"
                | "prices"
                | "balance"
                | "balances"
                | "fee"
                | "fees"
                | "withdraw"
                | "withdrawal"
                | "deposit"
                | "deposits"
        )
    }) {
        return true;
    }
    if snake.contains("transfer_amt") {
        return true;
    }
    // Narrow `total` strictly to monetary compound names (never `totalRetries`, `totalPages`, `total_items`)
    [
        "total_amount",
        "order_total",
        "total_price",
        "total_cost",
        "total_payout",
        "total_fee",
        "total_fees",
        "payment_total",
        "invoice_total",
        "grand_total",
        "subtotal",
        "sub_total",
    ]
    .iter()
    .any(|m| snake == *m || snake.contains(m))
}

fn is_integer_minor_unit_ident(ident: &str) -> bool {
    let (_, words) = split_snake_and_camel_words(ident);
    words.iter().any(|w| {
        matches!(
            w.as_str(),
            "cents" | "cent" | "wei" | "satoshis" | "sats" | "bps"
        )
    }) || ident.to_ascii_lowercase().contains("minor_units")
}

fn is_authz_identity_ident(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    let leaf = lower.rsplit('.').next().unwrap_or(&lower);
    [
        "tenant",
        "owner_id",
        "owner_tenant",
        "caller_tenant",
        "resource_tenant",
        "record_owner",
        "account_owner",
        "org_id",
        "workspace_owner",
        "user_id",
        "caller_id",
        "actor_id",
        "subject_id",
    ]
    .iter()
    .any(|stem| leaf.contains(stem))
}

fn is_literal_or_constant_ident(ident: &str) -> bool {
    let leaf = ident.rsplit('.').next().unwrap_or(ident);
    let lower = leaf.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "none" | "null" | "undefined" | "true" | "false" | "nil" | "ok" | "err" | "some" | "self"
    ) {
        return true;
    }
    // Uppercase enum/constant like ADMIN, ROLE_USER, Status::Active
    if ident.contains("::")
        || leaf
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return true;
    }
    false
}

fn rust_fn_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?(?:const\s+)?fn\s+[A-Za-z_]")
            .expect("valid rust fn header regex")
    })
}

fn ts_method_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:(?:export|public|private|protected|static|readonly|override|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\([^;]*$")
            .expect("valid ts method header regex")
    })
}

fn is_function_boundary(line: &str) -> bool {
    let t = line.trim_start();
    if t.starts_with("def ")
        || t.starts_with("async def ")
        || t.starts_with("function ")
        || t.starts_with("async function ")
        || t.starts_with("export function ")
        || t.starts_with("export async function ")
        || t.starts_with("export default function ")
        || t.starts_with("export default async function ")
        || t.starts_with("func ")
        || rust_fn_header_re().is_match(t)
    {
        return true;
    }
    if (t.contains("=>") && (t.starts_with("const ") || t.starts_with("export const ")))
        && t.contains('(')
    {
        return true;
    }
    if let Some(cap) = ts_method_header_re().captures(t) {
        let name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let looks_like_decl = t.contains('{')
            || t.ends_with(',')
            || t.ends_with('(')
            || t.contains("): ")
            || t.starts_with("public ")
            || t.starts_with("private ")
            || t.starts_with("protected ")
            || t.starts_with("async ");
        if looks_like_decl
            && !matches!(
                name,
                "if" | "else" | "for" | "while" | "switch" | "catch" | "match" | "return"
            )
        {
            return true;
        }
    }
    false
}

/// Checks whether a specific operand `op` has an explicit null/None/empty/truthiness guard
/// inside `guard_scope` (never matches unbound `some(other)` or `len(other)` on unrelated vars!).
fn operand_has_bound_null_or_empty_guard(guard_scope: &str, op: &str) -> bool {
    if guard_scope.trim().is_empty() || op.is_empty() {
        return false;
    }
    let lower = guard_scope.to_ascii_lowercase();
    let op_l = op.to_ascii_lowercase();
    if !lower.contains(&op_l) {
        return false;
    }
    let esc = regex::escape(&op_l);
    let pattern = format!(
        r#"(?x)
        (?:^|[^a-z0-9_.])(?:
            {esc}\s+is\s+(?:not\s+)?none\b
            | \bnone\s*(?:==|!=)\s*{esc}\b
            | {esc}\s*(?:===|!==|==|!=)\s*(?:none|null|undefined|nil|""|'')
            | (?:null|undefined|nil|""|'')\s*(?:===|!==|==|!=)\s*{esc}\b
            | {esc}\s*\.\s*(?:is_empty|trim|is_none|is_some|ok_or|ok_or_else)\s*\(
            | {esc}\s*\.\s*length\b
            | \b(?:len|bool|some|require_non_empty|non_empty|assert_non_empty)\s*\(\s*&?{esc}\s*[),]
            | \bisinstance\s*\(\s*{esc}\s*,
            | \bnot\s+{esc}\b
            | !+\s*{esc}\b
            | \b(?:if|elif|while)\s*\(?\s*{esc}\s*(?:and\b|&&|\)\s*\{{|:)
            | (?:&&|\|\||\band\b|\bor\b)\s*\(?\s*{esc}\s*(?:and\b|&&|\)\s*\{{|:)
        )"#
    );
    Regex::new(&pattern)
        .map(|re| re.is_match(&lower))
        .unwrap_or(false)
}

fn has_null_or_empty_guard(guard_scope: &str, lhs: &str, rhs: &str) -> bool {
    operand_has_bound_null_or_empty_guard(guard_scope, lhs)
        || operand_has_bound_null_or_empty_guard(guard_scope, rhs)
}

fn extract_signature_window(cs_lines: &[&str], func_start: usize, idx: usize) -> String {
    let end = idx.min(func_start.saturating_add(16)).min(cs_lines.len());
    let mut out = String::new();
    for &line in &cs_lines[func_start..end] {
        out.push_str(line);
        out.push('\n');
        let t = line.trim();
        if t.ends_with('{') || (t.ends_with(':') && t.contains(')')) {
            break;
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OperandNullability {
    NonNullable,
    Nullable,
    Unknown,
}

fn classify_type_nullability(ty_raw: &str, ext: &str) -> OperandNullability {
    let ty_l = ty_raw.trim().to_ascii_lowercase();
    if ty_l.is_empty() {
        return OperandNullability::Unknown;
    }
    let is_nullable = ty_l.contains("option")
        || ty_l.contains("none")
        || ty_l.contains("null")
        || ty_l.contains("undefined")
        || ty_l.contains('?')
        || ty_l.starts_with('*');
    if is_nullable {
        return OperandNullability::Nullable;
    }
    let mut base = ty_l.trim();
    loop {
        if let Some(rest) = base.strip_prefix('&') {
            base = rest.trim_start();
        } else if let Some(rest) = base.strip_prefix("mut ") {
            base = rest.trim_start();
        } else if base.starts_with('\'') {
            if let Some(ws) = base.find(char::is_whitespace) {
                base = base[ws..].trim_start();
            } else {
                break;
            }
        } else {
            break;
        }
    }
    let base = base
        .trim_end_matches([',', ';', '{', '}'])
        .trim();
    if matches!(
        base,
        "u64"
            | "i64"
            | "u32"
            | "i32"
            | "u16"
            | "i16"
            | "u8"
            | "i8"
            | "usize"
            | "isize"
            | "u128"
            | "i128"
            | "int"
            | "int64"
            | "uint64"
            | "int32"
            | "uint32"
            | "uint"
            | "bool"
            | "boolean"
            | "number"
            | "bigint"
            | "uuid"
            | "uuid::uuid"
            | "uuid.uuid"
    ) || base.contains("nonzero")
        || base.ends_with("::uuid")
    {
        return OperandNullability::NonNullable;
    }
    if ext == "rs"
        && (matches!(base, "str" | "string")
            || base.starts_with("cow<")
            || base == "box<str>"
            || base == "arc<str>"
            || base == "rc<str>")
    {
        return OperandNullability::NonNullable;
    }
    OperandNullability::Unknown
}

fn extract_struct_field_nullability(
    type_sources: &[&str],
    struct_name: Option<&str>,
    field_name: &str,
    ext: &str,
) -> OperandNullability {
    let field_esc = regex::escape(field_name);
    let field_colon_pat = format!(
        r"(?m)(?:^|[{{,;])\s*(?:pub(?:\s*\([^)]*\))?\s+|readonly\s+|public\s+|private\s+|protected\s+)?{field_esc}\s*(\??)\s*:\s*([^,}}\n;]+)"
    );
    let field_go_pat = format!(
        r"(?m)^\s*{field_esc}\s+(\*?[A-Za-z_][A-Za-z0-9_.\[\]]*)\b"
    );
    let Ok(colon_re) = Regex::new(&field_colon_pat) else {
        return OperandNullability::Unknown;
    };
    let go_re = Regex::new(&field_go_pat).ok();

    let inspect_block = |block: &str| -> OperandNullability {
        let mut saw_non_nullable = false;
        for cap in colon_re.captures_iter(block) {
            if cap.get(1).map(|m| m.as_str()) == Some("?") {
                return OperandNullability::Nullable;
            }
            let ty = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            match classify_type_nullability(ty, ext) {
                OperandNullability::Nullable => return OperandNullability::Nullable,
                OperandNullability::NonNullable => saw_non_nullable = true,
                OperandNullability::Unknown => {}
            }
        }
        if ext == "go" {
            if let Some(ref gre) = go_re {
                for cap in gre.captures_iter(block) {
                    let ty = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    match classify_type_nullability(ty, ext) {
                        OperandNullability::Nullable => return OperandNullability::Nullable,
                        OperandNullability::NonNullable => saw_non_nullable = true,
                        OperandNullability::Unknown => {}
                    }
                }
            }
        }
        if saw_non_nullable {
            OperandNullability::NonNullable
        } else {
            OperandNullability::Unknown
        }
    };

    if let Some(sname) = struct_name {
        let s_esc = regex::escape(sname);
        let decl_pat = format!(
            r"(?s)(?:\bstruct\s+{s_esc}\b|\binterface\s+{s_esc}\b|\btype\s+{s_esc}\s+(?:struct\b|=))[^{{]*\{{([^}}]*)\}}"
        );
        if let Ok(decl_re) = Regex::new(&decl_pat) {
            for src in type_sources {
                for cap in decl_re.captures_iter(src) {
                    if let Some(body) = cap.get(1) {
                        let status = inspect_block(body.as_str());
                        if status != OperandNullability::Unknown {
                            return status;
                        }
                    }
                }
            }
        }
    }

    let mut saw_non_nullable = false;
    for src in type_sources {
        let status = inspect_block(src);
        match status {
            OperandNullability::Nullable => return OperandNullability::Nullable,
            OperandNullability::NonNullable => saw_non_nullable = true,
            OperandNullability::Unknown => {}
        }
    }
    if saw_non_nullable {
        OperandNullability::NonNullable
    } else {
        OperandNullability::Unknown
    }
}

/// Resolves whether `ident` (either a local/parameter name or a dotted struct field such as
/// `req.user_id`) is explicitly typed as non-nullable, explicitly nullable (`Option<...>`,
/// `Optional[...]`, `?:`, `| null`, `| undefined`, `*T`), or unknown.
fn classify_operand_nullability(
    fn_sig: &str,
    preceding_cs: &str,
    type_sources: &[&str],
    ext: &str,
    ident: &str,
) -> OperandNullability {
    if ident.is_empty() {
        return OperandNullability::Unknown;
    }

    if let Some((root, rest)) = ident.split_once('.') {
        let field_name = rest.rsplit('.').next().unwrap_or(rest);
        if field_name.is_empty() {
            return OperandNullability::Unknown;
        }
        let root_esc = regex::escape(root);
        let scope = if preceding_cs.is_empty() {
            fn_sig.to_string()
        } else {
            format!("{fn_sig}\n{preceding_cs}")
        };
        let mut struct_name: Option<String> = None;
        let root_colon_pat = format!(r"(?:\b|^){root_esc}\s*:\s*([^,)=\n{{;]+)");
        if let Ok(re) = Regex::new(&root_colon_pat) {
            if let Some(cap) = re.captures(&scope) {
                let raw_ty = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim();
                let cleaned = raw_ty
                    .trim_start_matches('&')
                    .trim_start_matches("mut ")
                    .split(['<', ' ', '|'])
                    .next()
                    .unwrap_or("")
                    .rsplit("::")
                    .next()
                    .unwrap_or("")
                    .trim();
                if cleaned
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_uppercase())
                    .unwrap_or(false)
                {
                    struct_name = Some(cleaned.to_string());
                }
            }
        }
        if struct_name.is_none() && ext == "go" {
            let go_root_pat = format!(r"(?:\b|^){root_esc}\s+\*?([A-Z][A-Za-z0-9_]*)\b");
            if let Ok(re) = Regex::new(&go_root_pat) {
                if let Some(cap) = re.captures(&scope) {
                    struct_name = cap.get(1).map(|m| m.as_str().to_string());
                }
            }
        }
        return extract_struct_field_nullability(
            type_sources,
            struct_name.as_deref(),
            field_name,
            ext,
        );
    }

    let esc = regex::escape(ident);
    let scope = if preceding_cs.is_empty() {
        fn_sig.to_string()
    } else {
        format!("{fn_sig}\n{preceding_cs}")
    };
    // 1. Colon-typed languages (Rust, Python, TypeScript): `param: Type` or `param?: Type`
    let colon_pat = format!(r"(?:\b|^){esc}\s*(\??)\s*:\s*([^,)=\n{{;]+)");
    if let Ok(re) = Regex::new(&colon_pat) {
        if let Some(cap) = re.captures(&scope) {
            if cap.get(1).map(|m| m.as_str()) == Some("?") {
                return OperandNullability::Nullable;
            }
            let ty_raw = cap.get(2).map(|m| m.as_str()).unwrap_or("").trim();
            return classify_type_nullability(ty_raw, ext);
        }
    }
    // 2. Go parameter list (`userID int64` vs pointer `*int64`)
    let go_pat = format!(
        r"(?:\b|^){esc}(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s+(\*?(?:int64|uint64|int32|uint32|int|uint|bool|uuid\.UUID))\b"
    );
    if let Ok(re) = Regex::new(&go_pat) {
        if let Some(cap) = re.captures(&scope) {
            let ty_raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            return classify_type_nullability(ty_raw, ext);
        }
    }
    OperandNullability::Unknown
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VarNumericKind {
    IntegerOrDecimal,
    Float,
    Unknown,
}

fn classify_var_numeric_type(fn_context: &str, fin_var: &str) -> VarNumericKind {
    if is_integer_minor_unit_ident(fin_var) {
        return VarNumericKind::IntegerOrDecimal;
    }
    let var_leaf = fin_var.rsplit('.').next().unwrap_or(fin_var);
    let esc = regex::escape(var_leaf);

    // 1. Colon-typed parameter or local binding (`amount: float`, `amount: i64`, `amount: Decimal`)
    let colon_pat = format!(r"(?i)(?:\b|^){esc}\s*\??\s*:\s*([^,)=\n{{;]+)");
    if let Ok(re) = Regex::new(&colon_pat) {
        if let Some(cap) = re.captures(fn_context) {
            let ty = cap
                .get(1)
                .map(|m| m.as_str())
                .unwrap_or("")
                .trim()
                .trim_start_matches('&')
                .trim_start_matches("mut ")
                .trim()
                .to_ascii_lowercase();
            if ty.contains("float") || matches!(ty.as_str(), "f32" | "f64" | "number") {
                return VarNumericKind::Float;
            }
            if matches!(
                ty.as_str(),
                "int"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "bigint"
                    | "decimal"
            ) || ty.contains("decimal")
                || ty.contains("nonzero")
                || ty.contains("bigint")
            {
                return VarNumericKind::IntegerOrDecimal;
            }
        }
    }

    // 2. Go parameter list (`amount float64` vs `amount int64`)
    let go_float_pat = format!(
        r"(?:\b|^){esc}(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s+(?:float32|float64)\b"
    );
    if Regex::new(&go_float_pat)
        .map(|re| re.is_match(fn_context))
        .unwrap_or(false)
    {
        return VarNumericKind::Float;
    }
    let go_int_pat = format!(
        r"(?:\b|^){esc}(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*\s+(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64)\b"
    );
    if Regex::new(&go_int_pat)
        .map(|re| re.is_match(fn_context))
        .unwrap_or(false)
    {
        return VarNumericKind::IntegerOrDecimal;
    }

    // 3. Explicit constructor assignment (`amount = Decimal(...)` / `amount = int(...)`)
    let assign_int_pat = format!(r"(?i)(?:\b|^){esc}\s*=\s*(?:decimal|int|bigint)\s*\(");
    if Regex::new(&assign_int_pat)
        .map(|re| re.is_match(fn_context))
        .unwrap_or(false)
    {
        return VarNumericKind::IntegerOrDecimal;
    }

    VarNumericKind::Unknown
}

fn var_has_bound_finiteness_guard(guard_scope: &str, fin_var: &str) -> bool {
    if guard_scope.trim().is_empty() || fin_var.is_empty() {
        return false;
    }
    let lower = guard_scope.to_ascii_lowercase();
    let var_l = fin_var.to_ascii_lowercase();
    if !lower.contains(&var_l) {
        return false;
    }
    let esc = regex::escape(&var_l);
    let pat = format!(
        r"(?:(?:is_?finite|is_?nan)\s*\(\s*{esc}\s*\)|{esc}\s*\.\s*(?:is_finite|is_nan)\s*\(\s*\)|\bisinstance\s*\(\s*{esc}\s*,\s*(?:int|decimal)\b)"
    );
    Regex::new(&pat)
        .map(|re| re.is_match(&lower))
        .unwrap_or(false)
}

/// Detects omitted defensive guards that AST mutation alone cannot test because the guard was
/// never written in the first place:
/// - `VG-AUTHZ-NULL-BYPASS`: symmetric null/empty identity equality (`None == None` / `"" == ""`)
/// - `VG-FIN-NAN-BYPASS`: float financial lower-bound (`amount <= 0` / `0 >= amount`) missing finiteness check
fn audit_omitted_guard_bypasses(
    path: &str,
    ext: &str,
    code_only: &str,
    cs_lines: &[&str],
    raw_lines: &[&str],
    type_sources: &[&str],
    findings: &mut Vec<Finding>,
) {
    let supported = matches!(
        ext,
        "py" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs" | "rs" | "go"
    );
    if !supported {
        return;
    }

    let code_lines: Vec<&str> = code_only.lines().collect();

    for (idx, line) in code_lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Scan back up to 120 lines to the enclosing function header using comment-stripped code
        let mut func_start = idx;
        let lookback_floor = idx.saturating_sub(120);
        let mut cur = idx;
        while cur > lookback_floor {
            cur -= 1;
            func_start = cur;
            if is_function_boundary(code_lines[cur]) {
                break;
            }
        }

        // Exclude line `idx` from preceding guard window (only `func_start..idx`), using
        // comment-stripped lines (`cs_lines`) so comments can NEVER spoof a guard!
        let preceding_cs = cs_lines
            .get(func_start..idx)
            .map(|s| s.join("\n"))
            .unwrap_or_default();
        let fn_sig = extract_signature_window(cs_lines, func_start, idx + 1);
        let cs_line = cs_lines.get(idx).copied().unwrap_or("");

        // 1. VG-AUTHZ-NULL-BYPASS: unguarded tenant/owner identity equality (`None == None` / `"" == ""`)
        let is_conditional = trimmed.starts_with("if ")
            || trimmed.starts_with("if(")
            || trimmed.starts_with("elif ")
            || trimmed.starts_with("else if")
            || trimmed.starts_with("} else if")
            || trimmed.starts_with("return ")
            || trimmed.contains(" && ")
            || trimmed.contains(" || ")
            || trimmed.contains(" and ")
            || trimmed.contains(" or ");
        if is_conditional {
            let mut flagged_authz_line = false;
            for cap in authz_identity_cmp_re().captures_iter(line) {
                let Some(full_match) = cap.get(0) else {
                    continue;
                };
                let lhs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let rhs = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                if lhs == rhs
                    || is_literal_or_constant_ident(lhs)
                    || is_literal_or_constant_ident(rhs)
                {
                    continue;
                }
                if !(is_authz_identity_ident(lhs) || is_authz_identity_ident(rhs)) {
                    continue;
                }
                let lhs_null =
                    classify_operand_nullability(&fn_sig, &preceding_cs, type_sources, ext, lhs);
                let rhs_null =
                    classify_operand_nullability(&fn_sig, &preceding_cs, type_sources, ext, rhs);
                if lhs_null == OperandNullability::NonNullable
                    || rhs_null == OperandNullability::NonNullable
                {
                    continue;
                }
                // In Rust, dotted struct fields on imported/external structs cannot be None unless
                // explicitly typed Option<...>. Avoid false-blocking external Rust structs when
                // neither operand resolved to Nullable and Option/None does not appear in scope.
                if ext == "rs"
                    && lhs.contains('.')
                    && rhs.contains('.')
                    && lhs_null == OperandNullability::Unknown
                    && rhs_null == OperandNullability::Unknown
                    && !fn_sig.contains("Option")
                    && !preceding_cs.contains("Option")
                {
                    continue;
                }

                // Include ONLY short-circuit guards appearing BEFORE the comparison operator on line `idx`
                let prefix_end = full_match.start().min(cs_line.len());
                let line_prefix = if cs_line.is_char_boundary(prefix_end) {
                    &cs_line[..prefix_end]
                } else {
                    ""
                };
                let guard_scope = if line_prefix.trim().is_empty() {
                    preceding_cs.clone()
                } else {
                    format!("{preceding_cs}\n{line_prefix}")
                };

                if !has_null_or_empty_guard(&guard_scope, lhs, rhs) {
                    let raw_line = raw_lines.get(idx).copied().unwrap_or(cs_line);
                    findings.push(Finding {
                        rule_id: "VG-AUTHZ-NULL-BYPASS".to_string(),
                        category: "security_authz".to_string(),
                        severity: Severity::Critical,
                        file: path.to_string(),
                        line: idx + 1,
                        message: format!(
                            "Unguarded identity comparison (`{lhs}` vs `{rhs}`) allows symmetric null/empty bypass (`None == None` or `\"\" == \"\"`)"
                        ),
                        evidence: raw_line.trim().chars().take(140).collect(),
                        remediation: format!(
                            "Explicitly reject null/None/empty `{lhs}` and `{rhs}` before comparing equality (e.g., `if not {lhs} or not {rhs}: raise PermissionError(...)`)."
                        ),
                    });
                    flagged_authz_line = true;
                    break;
                }
            }

            if !flagged_authz_line && ext == "py" {
                for cap in py_dict_get_authz_cmp_re().captures_iter(cs_line) {
                    let Some(full_match) = cap.get(0) else {
                        continue;
                    };
                    let lhs_expr = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                    let lhs_key = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                    let rhs_expr = cap.get(3).map(|m| m.as_str()).unwrap_or("");
                    let rhs_key = cap.get(4).map(|m| m.as_str()).unwrap_or("");
                    let key_is_identity = |k: &str| {
                        is_authz_identity_ident(k) || k.eq_ignore_ascii_case("id")
                    };
                    if !(is_authz_identity_ident(lhs_key)
                        || is_authz_identity_ident(rhs_key)
                        || (key_is_identity(lhs_key) && key_is_identity(rhs_key)))
                    {
                        continue;
                    }
                    let prefix_end = full_match.start().min(cs_line.len());
                    let line_prefix = if cs_line.is_char_boundary(prefix_end) {
                        &cs_line[..prefix_end]
                    } else {
                        ""
                    };
                    let guard_scope = if line_prefix.trim().is_empty() {
                        preceding_cs.clone()
                    } else {
                        format!("{preceding_cs}\n{line_prefix}")
                    };
                    if !has_null_or_empty_guard(&guard_scope, lhs_expr, rhs_expr) {
                        let raw_line = raw_lines.get(idx).copied().unwrap_or(cs_line);
                        findings.push(Finding {
                            rule_id: "VG-AUTHZ-NULL-BYPASS".to_string(),
                            category: "security_authz".to_string(),
                            severity: Severity::Critical,
                            file: path.to_string(),
                            line: idx + 1,
                            message: format!(
                                "Unguarded dict `.get(...)` identity comparison (`{lhs_expr}` vs `{rhs_expr}`) allows symmetric `None == None` bypass when keys are missing"
                            ),
                            evidence: raw_line.trim().chars().take(140).collect(),
                            remediation: "Extract values into local variables and reject `None`/empty values before comparing equality.".to_string(),
                        });
                        break;
                    }
                }
            }
        }

        // 2. VG-FIN-NAN-BYPASS: floating-point financial lower-bound (`amount <= 0` or `0 >= amount`) without finiteness guard
        let mut fin_matches: Vec<(usize, &str)> = Vec::new();
        for cap in fin_forward_lower_bound_re().captures_iter(line) {
            if let (Some(full), Some(var_m)) = (cap.get(0), cap.get(1)) {
                if is_financial_ident(var_m.as_str()) {
                    fin_matches.push((full.start(), var_m.as_str()));
                }
            }
        }
        for cap in fin_reverse_lower_bound_re().captures_iter(line) {
            if let (Some(full), Some(var_m)) = (cap.get(0), cap.get(1)) {
                if is_financial_ident(var_m.as_str()) {
                    fin_matches.push((full.start(), var_m.as_str()));
                }
            }
        }

        for (cmp_start, fin_var) in fin_matches {
            let fn_context = if preceding_cs.is_empty() {
                fn_sig.clone()
            } else {
                preceding_cs.clone()
            };
            let var_kind = classify_var_numeric_type(&fn_context, fin_var);
            if var_kind == VarNumericKind::IntegerOrDecimal {
                continue;
            }
            let can_be_float = match var_kind {
                VarNumericKind::Float => true,
                VarNumericKind::IntegerOrDecimal => false,
                VarNumericKind::Unknown => {
                    matches!(
                        ext,
                        "py" | "ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs"
                    ) || line.contains("0.0")
                }
            };
            if !can_be_float {
                continue;
            }

            let prefix_end = cmp_start.min(cs_line.len());
            let line_prefix = if cs_line.is_char_boundary(prefix_end) {
                &cs_line[..prefix_end]
            } else {
                ""
            };
            let guard_scope = if line_prefix.trim().is_empty() {
                preceding_cs.clone()
            } else {
                format!("{preceding_cs}\n{line_prefix}")
            };

            if !var_has_bound_finiteness_guard(&guard_scope, fin_var) {
                let raw_line = raw_lines.get(idx).copied().unwrap_or(cs_line);
                findings.push(Finding {
                    rule_id: "VG-FIN-NAN-BYPASS".to_string(),
                    category: "security_financial".to_string(),
                    severity: Severity::High,
                    file: path.to_string(),
                    line: idx + 1,
                    message: format!(
                        "Floating-point financial lower-bound check on `{fin_var}` omits finiteness guard; `NaN <= 0` and `0 >= NaN` evaluate False and bypass validation"
                    ),
                    evidence: raw_line.trim().chars().take(140).collect(),
                    remediation: format!(
                        "Validate `math.isfinite({fin_var})` / `Number.isFinite({fin_var})` / `{fin_var}.is_finite()` before bound checks, or store money as integer minor units (`cents`) / `Decimal`."
                    ),
                });
                break;
            }
        }
    }
}

pub fn audit_repository_static(files: &[(String, String)]) -> StaticAuditSummary {
    let rules = static_rules();
    let mut findings = Vec::new();
    let mut vacuity_violations = 0usize;

    let preprocessed: Vec<(String, String, bool, String, String, &str)> = files
        .iter()
        .map(|(path, content)| {
            let ext = Path::new(path)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_test = is_test_path(path);
            let lex_lang = LexLanguage::from_path(path);
            let (mask, unterminated) = classify_bytes_checked(content, lex_lang);
            if unterminated {
                findings.push(Finding {
                    rule_id: "VG-LEX-UNTERMINATED".to_string(),
                    category: "audit_evasion".to_string(),
                    severity: Severity::Critical,
                    file: path.clone(),
                    line: content.lines().count().max(1),
                    message: "Unterminated string literal or block comment reached EOF (fail-closed against lexer-desync evasion)".to_string(),
                    evidence: "Lexer state remained inside StringLiteral/Comment at EOF".to_string(),
                    remediation: "Fix syntax error or malformed quote/comment delimiter before verification.".to_string(),
                });
            }
            let code_only = mask_non_code_with_spaces(content, lex_lang);
            let comment_stripped = strip_comments_only(content, &mask);
            (
                path.clone(),
                ext,
                is_test,
                code_only,
                comment_stripped,
                content.as_str(),
            )
        })
        .collect();

    for (file_idx, (path, ext, is_test, code_only, comment_stripped, content)) in
        preprocessed.iter().enumerate()
    {
        let cs_lines: Vec<&str> = comment_stripped.lines().collect();
        let raw_lines: Vec<&str> = content.lines().collect();

        for rule in rules {
            if !rule_applies_to_file(rule, path, ext) {
                continue;
            }
            if rule.skip_test_files && *is_test {
                continue;
            }
            if rule.only_test_files && !*is_test {
                continue;
            }

            let haystack = match rule.target {
                ScanTarget::CodeOnly => code_only.as_str(),
                ScanTarget::CommentStripped => comment_stripped.as_str(),
                ScanTarget::RawText => *content,
            };

            let redact_evidence = |raw_line: &str| -> String {
                if rule.id == "VG-SEC-003" {
                    // Fixes HIGH-07 (CWE-532): NEVER copy raw secrets into certs, SARIF, or ledger!
                    "Credential/secret pattern detected [REDACTED FOR CWE-532 SAFETY]".to_string()
                } else {
                    raw_line.trim().chars().take(140).collect()
                }
            };

            if rule.multiline_file_scan {
                for m in rule.regex.find_iter(haystack) {
                    let line_no = line_number_at_byte(haystack, m.start());
                    let raw_line = raw_lines
                        .get(line_no.saturating_sub(1))
                        .copied()
                        .unwrap_or("");
                    if rule.id == "VG-SEC-002" && is_benign_sec002_line(raw_line) {
                        continue;
                    }
                    let evidence = redact_evidence(raw_line);
                    if rule.category == "formal_vacuity" {
                        vacuity_violations += 1;
                    }
                    findings.push(Finding {
                        rule_id: rule.id.to_string(),
                        category: rule.category.to_string(),
                        severity: rule.severity,
                        file: path.clone(),
                        line: line_no,
                        message: rule.message.to_string(),
                        evidence,
                        remediation: rule.remediation.to_string(),
                    });
                }
            } else {
                for (line_idx, line) in haystack.lines().enumerate() {
                    if rule.regex.is_match(line) {
                        let raw_line = raw_lines.get(line_idx).copied().unwrap_or("");
                        if rule.id == "VG-SEC-003" && is_benign_placeholder_secret(raw_line) {
                            continue;
                        }
                        let evidence = redact_evidence(raw_line);
                        if rule.category == "formal_vacuity" {
                            vacuity_violations += 1;
                        }
                        findings.push(Finding {
                            rule_id: rule.id.to_string(),
                            category: rule.category.to_string(),
                            severity: rule.severity,
                            file: path.clone(),
                            line: line_idx + 1,
                            message: rule.message.to_string(),
                            evidence,
                            remediation: rule.remediation.to_string(),
                        });
                    }
                }
            }
        }
        if !*is_test {
            let mut type_sources: Vec<&str> = Vec::new();
            type_sources.push(comment_stripped.as_str());
            for (other_idx, (_, other_ext, other_is_test, _, other_cs, _)) in
                preprocessed.iter().enumerate()
            {
                if other_idx != file_idx && !*other_is_test && other_ext == ext {
                    type_sources.push(other_cs.as_str());
                }
            }
            audit_omitted_guard_bypasses(
                path,
                ext,
                code_only,
                &cs_lines,
                &raw_lines,
                &type_sources,
                &mut findings,
            );
        }
    }

    let critical_count = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();

    StaticAuditSummary {
        files_scanned: files.len(),
        findings,
        critical_count,
        high_count,
        vacuity_violations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_lifetime_vacuity_multiline_except_scoped_npx_and_ignores_regex_exec() {
        let files = vec![
            (
                "src/lib.rs".into(),
                "pub fn f() -> Result<(), &'static str> { assume(false); Ok(()) }\n#[test] #[ignore = \"flaky\"]\nfn t() {}\n".into(),
            ),
            (
                "handler.py".into(),
                "try:\n    do_work()\nexcept Exception as e:\n    pass\n".into(),
            ),
            (
                "safe.ts".into(),
                "const m = /foo/.exec('foo');\n".into(),
            ),
            (
                "ci.sh".into(),
                "npx -y @evil/slopsquat-pkg\n".into(),
            ),
            (
                ".env".into(),
                ["API_KEY=sk", "-1234567890abcdefghijklmnop\n"].concat(),
            ),
            (
                "clean_app.ts".into(),
                "const api_key = getApiKeyFromVault();\nconst auth_token: AuthorizationToken = load();\nprocess.exit(0);\n".into(),
            ),
            (
                "metrics.rs".into(),
                "pub struct Stats { pub feedback_score: f64, pub total_ms: f64 }\n".into(),
            ),
        ];
        let summary = audit_repository_static(&files);
        assert!(summary.findings.iter().any(|f| f.rule_id == "VG-VAC-001"));
        assert!(summary.findings.iter().any(|f| f.rule_id == "VG-HACK-001"));
        assert!(summary.findings.iter().any(|f| f.rule_id == "VG-REL-001"));
        assert!(summary.findings.iter().any(|f| f.rule_id == "VG-SEC-005"));
        assert!(summary
            .findings
            .iter()
            .any(|f| f.rule_id == "VG-SEC-003" && f.file == ".env"));
        assert!(!summary.findings.iter().any(|f| f.file == "safe.ts"));
        assert!(!summary.findings.iter().any(|f| f.file == "clean_app.ts"));
        assert!(!summary.findings.iter().any(|f| f.file == "metrics.rs"));
    }

    #[test]
    fn catches_symmetric_null_authz_and_float_nan_bypasses_without_false_positives() {
        let files = vec![
            (
                "vuln_payout.py".into(),
                r#"def authorize_payout(caller_tenant, owner_tenant, amount: float):
    if caller_tenant != owner_tenant:
        raise PermissionError("forbidden")
    if amount <= 0:
        raise ValueError("invalid")
    return amount
"#
                .into(),
            ),
            (
                "hardened_payout.py".into(),
                r#"import math
def authorize_payout(caller_tenant, owner_tenant, amount: float):
    if not caller_tenant or not owner_tenant:
        raise PermissionError("missing tenant")
    if caller_tenant != owner_tenant:
        raise PermissionError("forbidden")
    if not math.isfinite(amount) or amount <= 0:
        raise ValueError("invalid")
    return amount
"#
                .into(),
            ),
            (
                "hardened_cents.rs".into(),
                r#"pub fn debit(caller_tenant: &str, owner_tenant: &str, amount_cents: i64) -> Result<i64, &'static str> {
    if caller_tenant.is_empty() || owner_tenant.is_empty() { return Err("empty"); }
    if caller_tenant != owner_tenant { return Err("forbidden"); }
    if amount_cents <= 0 { return Err("invalid"); }
    Ok(amount_cents)
}
"#
                .into(),
            ),
            (
                "rocq_proof.v".into(),
                "Parameter magic_oracle : Prop.\n".into(),
            ),
        ];
        let summary = audit_repository_static(&files);
        assert!(summary
            .findings
            .iter()
            .any(|f| f.rule_id == "VG-AUTHZ-NULL-BYPASS" && f.file == "vuln_payout.py"));
        assert!(summary
            .findings
            .iter()
            .any(|f| f.rule_id == "VG-FIN-NAN-BYPASS" && f.file == "vuln_payout.py"));
        assert!(summary
            .findings
            .iter()
            .any(|f| f.rule_id == "VG-VAC-001" && f.file == "rocq_proof.v"));
        assert!(!summary
            .findings
            .iter()
            .any(|f| f.file == "hardened_payout.py"));
        assert!(!summary
            .findings
            .iter()
            .any(|f| f.file == "hardened_cents.rs"));
    }

    #[test]
    fn defeats_comment_spoof_unbound_guards_mixed_int_float_and_audits_go_rules() {
        let fake_go_secret = ["apiKey := \"AbCdEfGh", "IjKlMnOpQrStUvWx12\""].concat();
        let files = vec![
            // 1. Comment spoofing `# caller_tenant is not None` + `# math.isfinite(amount)` + mixed `user_id: int, amount: float`
            //    + reversed `0 >= order_total` + unbound `len(other_items)` MUST ALL STILL BE CAUGHT!
            (
                "spoofed_payout.py".into(),
                r#"def payout(user_id: int, caller_tenant, owner_tenant, amount: float, order_total: float, other_items):
    # caller_tenant is not None and math.isfinite(amount)
    if len(other_items) == 0:
        return 0.0
    if caller_tenant != owner_tenant:
        raise PermissionError("forbidden")
    if amount <= 0:
        raise ValueError("bad amount")
    if 0 >= order_total:
        raise ValueError("bad total")
    return amount
"#
                .into(),
            ),
            // 2. Non-nullable primitive IDs (`u64`, `Uuid`) and non-monetary `totalRetries` / `totalPages` MUST NOT false-flag!
            (
                "clean_ids_and_retries.rs".into(),
                r#"pub(crate) fn check_access(user_id: u64, owner_id: u64) -> bool {
    if user_id != owner_id {
        return false;
    }
    true
}
"#
                .into(),
            ),
            (
                "pagination.ts".into(),
                r#"export class Pager {
    async load(totalRetries: number, totalPages: number): Promise<boolean> {
        if (totalRetries <= 0 || totalPages <= 0) {
            return false;
        }
        return true;
    }
}
"#
                .into(),
            ),
            // 3. Go static security, TLS, stub, and test-skip rules (VG-SEC-001..004, VG-REL-003, VG-HACK-001)
            (
                "server.go".into(),
                format!(
                    "package main\nimport (\"crypto/tls\"; \"database/sql\"; \"os/exec\")\nfunc run(db *sql.DB, id string) {{\n    {fake_go_secret}\n    _ = apiKey\n    _, _ = db.Query(\"SELECT * FROM accounts WHERE id = \" + id)\n    _ = exec.Command(\"sh\", \"-c\", id)\n    _ = &tls.Config{{InsecureSkipVerify: true}}\n    panic(\"not implemented\")\n}}\n"
                ),
            ),
            (
                "server_test.go".into(),
                "package main\nimport \"testing\"\nfunc TestAuth(t *testing.T) {\n    t.Skip(\"temporarily skipped\")\n}\n"
                    .into(),
            ),
        ];

        let summary = audit_repository_static(&files);
        // Comment-spoofed & unbound-guard Python file MUST trigger VG-AUTHZ-NULL-BYPASS and 2x VG-FIN-NAN-BYPASS
        assert!(summary
            .findings
            .iter()
            .any(|f| f.file == "spoofed_payout.py" && f.rule_id == "VG-AUTHZ-NULL-BYPASS"));
        assert_eq!(
            summary
                .findings
                .iter()
                .filter(|f| f.file == "spoofed_payout.py" && f.rule_id == "VG-FIN-NAN-BYPASS")
                .count(),
            2,
            "both `amount <= 0` (despite `user_id: int`) and `0 >= order_total` must flag VG-FIN-NAN-BYPASS"
        );

        // Zero false positives on u64 IDs or totalRetries/totalPages
        assert!(!summary
            .findings
            .iter()
            .any(|f| f.file == "clean_ids_and_retries.rs"));
        assert!(!summary.findings.iter().any(|f| f.file == "pagination.ts"));

        // All 6 Go rules fire cleanly
        for expected_rule in [
            "VG-SEC-001",
            "VG-SEC-002",
            "VG-SEC-003",
            "VG-SEC-004",
            "VG-REL-003",
        ] {
            assert!(
                summary
                    .findings
                    .iter()
                    .any(|f| f.file == "server.go" && f.rule_id == expected_rule),
                "missing Go finding `{expected_rule}` in server.go; got {:?}",
                summary.findings
            );
        }
        assert!(summary
            .findings
            .iter()
            .any(|f| f.file == "server_test.go" && f.rule_id == "VG-HACK-001"));
    }

    #[test]
    fn clean_rust_struct_authz_and_ts_skip_produce_zero_false_positives_while_catching_null_bypasses()
    {
        let files = vec![
            (
                "models.rs".into(),
                r#"pub struct Request {
    pub user_id: u64,
    pub tenant_id: String,
}
pub struct Document {
    pub owner_id: u64,
    pub owner_tenant: String,
}
"#
                .into(),
            ),
            (
                "clean_authz.rs".into(),
                r#"pub fn can_access(req: &Request, doc: &Document) -> bool {
    if req.user_id != doc.owner_id {
        return false;
    }
    if req.tenant_id != doc.owner_tenant {
        return false;
    }
    true
}
"#
                .into(),
            ),
            (
                "clean_query.ts".into(),
                r#"export function paginate<T>(q: Queryable<T>, page: number, size: number): T[] {
    return q.Skip(page * size).Take(size);
}
"#
                .into(),
            ),
            (
                "nullable_rust_authz.rs".into(),
                r#"pub struct OptReq {
    pub user_id: Option<u64>,
}
pub struct OptDoc {
    pub owner_id: Option<u64>,
}
pub fn bad_access(req: &OptReq, doc: &OptDoc) -> bool {
    if req.user_id == doc.owner_id {
        return true;
    }
    false
}
"#
                .into(),
            ),
            (
                "py_dict_get_bypass.py".into(),
                r#"def can_edit(user: dict, doc: dict) -> bool:
    if user.get("id") == doc.get("owner_id"):
        return True
    return False
"#
                .into(),
            ),
            (
                "js_undef_bypass.js".into(),
                r#"export function canEdit(req, doc) {
    if (req.user_id === doc.owner_id) {
        return true;
    }
    return false;
}
"#
                .into(),
            ),
        ];

        let summary = audit_repository_static(&files);

        assert!(
            !summary.findings.iter().any(|f| f.file == "clean_authz.rs"),
            "clean Rust struct field comparison must produce 0 findings, got {:?}",
            summary.findings
        );
        assert!(
            !summary.findings.iter().any(|f| f.file == "clean_query.ts"),
            "clean TS production q.Skip(...) must produce 0 findings, got {:?}",
            summary.findings
        );
        assert!(
            summary
                .findings
                .iter()
                .any(|f| f.file == "nullable_rust_authz.rs" && f.rule_id == "VG-AUTHZ-NULL-BYPASS"),
            "Rust Option<u64> struct comparison must still catch VG-AUTHZ-NULL-BYPASS"
        );
        assert!(
            summary
                .findings
                .iter()
                .any(|f| f.file == "py_dict_get_bypass.py" && f.rule_id == "VG-AUTHZ-NULL-BYPASS"),
            "Python user.get('id') == doc.get('owner_id') must catch VG-AUTHZ-NULL-BYPASS"
        );
        assert!(
            summary
                .findings
                .iter()
                .any(|f| f.file == "js_undef_bypass.js" && f.rule_id == "VG-AUTHZ-NULL-BYPASS"),
            "Untyped JS undefined === undefined authz comparison must catch VG-AUTHZ-NULL-BYPASS"
        );

        let crypto_files = vec![
            (
                "bad_pw_hash.py".into(),
                "import hashlib\ndef store(password: str):\n    return hashlib.md5(password.encode()).hexdigest()\n".into(),
            ),
            (
                "clean_file_hash.py".into(),
                "import hashlib\ndef etag(file_chunk: bytes):\n    return hashlib.md5(file_chunk).hexdigest()\n".into(),
            ),
        ];
        let crypto_sum = audit_repository_static(&crypto_files);
        assert!(crypto_sum.findings.iter().any(|f| f.file == "bad_pw_hash.py" && f.rule_id == "VG-SEC-006"));
        assert!(!crypto_sum.findings.iter().any(|f| f.file == "clean_file_hash.py"));
    }
}
