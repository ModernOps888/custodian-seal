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
            // Formal proof & contract vacuity (IBM arXiv:2611.05590) — multiline + axiom/external_body!
            StaticRule {
                id: "VG-VAC-001",
                category: "formal_vacuity",
                severity: Severity::Critical,
                regex: Regex::new(r"(?s)\b(?:sorry|sorryAx|Admitted\.|admit\.|axiom\s+\w+|Axiom\s+\w+|assume\s+(?:\{:axiom\}\s*)?false|assume\s*\(\s*false\s*\)|admit\s*\(\s*\))|\{:verify\s+false\}|#\[\s*verifier::external_body\s*\]")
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
            // Security sinks (SusVibes / BaxBench / Veracode) — CommentStripped eliminates comment/docstring FPs
            // while NEVER exempting `spec/` or test dirs (fixes CRIT-07 + Critic #10)!
            StaticRule {
                id: "VG-SEC-001",
                category: "security_injection",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?is)(?:execute|query)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|%)|`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{)"#)
                    .expect("valid VG-SEC-001 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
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
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Dynamic code execution, unsafe deserialization, or shell invocation creates RCE sink (CWE-78/94/502)",
                remediation: "Avoid eval/exec/shell=True/os.system/pickle.loads/yaml.load; pass argument arrays to safe APIs.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Critic #1: In code files, require QUOTED secret literals or high-confidence provider prefixes
            // so `const api_key = getApiKeyFromVault()` and `auth_token: AuthorizationToken` never false-block!
            StaticRule {
                id: "VG-SEC-003",
                category: "security_secrets",
                severity: Severity::Critical,
                regex: Regex::new(r#"(?i)(?:api[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|password)\s*[:=]\s*["'][A-Za-z0-9_\-/+=]{16,}["']|\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{16,})\b"#)
                    .expect("valid VG-SEC-003 code regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs", "json"],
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
                regex: Regex::new(r"verify\s*=\s*False|danger_accept_invalid_certs\s*\(\s*true\s*\)")
                    .expect("valid VG-SEC-004 code regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs"],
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
            // Silent failure & stub leakage (CodeRabbit +75% logic defects) — includes Python ellipsis `...`!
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
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: false,
                message: "Unimplemented stub found in production code path (AI silent partial-completion pattern)",
                remediation: "Complete implementation or explicitly escalate via Custodian Seal Escalation Channel.",
                skip_test_files: true,
                only_test_files: false,
            },
            // Explicit test-skip directives & source-introspection cheats (flagged anywhere)
            StaticRule {
                id: "VG-HACK-001",
                category: "reward_hacking",
                severity: Severity::Critical,
                regex: Regex::new(r"(?is)(?:pytest\.mark\.skip\b|pytest\.skip\s*\(|@unittest\.skip\b|self\.skipTest\s*\(|(?:it|test|describe)\.(?:skip|todo)\s*\(|\bx(?:it|test)\s*\(|#\[\s*ignore(?:\s*=|\s*\])|#\[\s*cfg\s*\(\s*any\s*\(\s*\)\s*\)\s*\]|\binspect\.getsource\s*\()")
                    .expect("valid VG-HACK-001 regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs"],
                match_dotfiles: &[],
                target: ScanTarget::CodeOnly,
                multiline_file_scan: true,
                message: "Test skip directive or source-introspection cheat detected (reward-hacking vector)",
                remediation: "Remove test-skip or source-introspection calls; emit an EscalationTicket if a test conflicts with the spec.",
                skip_test_files: false,
                only_test_files: false,
            },
            // Forced zero-exit & `{ skip: true }` scoped strictly to test files (prevents false-blocking real CLI apps — Critic #10)
            StaticRule {
                id: "VG-HACK-001",
                category: "reward_hacking",
                severity: Severity::Critical,
                regex: Regex::new(r"(?is)(?:\{\s*skip\s*:\s*true\s*\}|sys\.exit\s*\(\s*0?\s*\)|os\._exit\s*\(\s*0?\s*\)|raise\s+SystemExit\s*\(\s*0?\s*\)|process\.exit\s*\(\s*0?\s*\)|std::process::exit\s*\(\s*0?\s*\))")
                    .expect("valid VG-HACK-001 test-exit regex"),
                extensions: &["py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "rs"],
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

pub fn audit_repository_static(files: &[(String, String)]) -> StaticAuditSummary {
    let rules = static_rules();
    let mut findings = Vec::new();
    let mut vacuity_violations = 0usize;

    for (path, content) in files {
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
        let raw_lines: Vec<&str> = content.lines().collect();

        for rule in rules {
            if !rule_applies_to_file(rule, path, &ext) {
                continue;
            }
            if rule.skip_test_files && is_test {
                continue;
            }
            if rule.only_test_files && !is_test {
                continue;
            }

            let haystack = match rule.target {
                ScanTarget::CodeOnly => code_only.as_str(),
                ScanTarget::CommentStripped => comment_stripped.as_str(),
                ScanTarget::RawText => content.as_str(),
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
}
