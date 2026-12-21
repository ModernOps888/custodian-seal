#![forbid(unsafe_code)]

//! Hardened Spec-to-Obligation Compiler, Comment-Immune `BlindSpotEval` Oracle Auditor,
//! and Isolated `Eq@DFuzz` Differential Equivalence Runner (`verigate-oracle`).
//!
//! Fixes HIGH-10, MED-04, MED-05, H6, H7:
//! - Strips comments via `verigate_core::lexer` before checking all 6 BlindSpotEval obligations
//!   (defeats comment-stuffing 100%-coverage bypass!)
//! - Tracks exact Rust `#[cfg(test)]` blocks with real original file line numbers
//! - Recognizes Node's `assert.equal(`, `#[should_panic]`, balanced-paren tautologies, `assert 1 == 1`
//! - Never stamps spec claims `Verified` unless category-specific poisons actually executed & died
//! - Isolates every `(cmd, input)` in a fresh ephemeral workspace during `run_differential_fuzz`
//!   and detects timeouts/OOM/stderr divergence instead of returning false `equivalent: true`

use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;
use verigate_core::lexer::{
    classify_bytes, is_pure_code, mask_non_code_with_spaces, ByteKind, LexLanguage,
};
use verigate_core::walker::is_test_path;
use verigate_core::{
    AutopoisonMetrics, ClaimNode, Finding, ObligationNode, ObligationStatus, OracleMetrics,
    Severity,
};
use verigate_sandbox::{HermeticWorkspace, SandboxConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleAuditReport {
    pub metrics: OracleMetrics,
    pub findings: Vec<Finding>,
    pub satisfied_obligations: Vec<String>,
}

fn tautology_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:\bassert\s+True\b|\bassert\s+1\s*==\s*1\b|assertTrue\s*\(\s*True\s*\)|expect\s*\(\s*(?:true|1)\s*\)\s*\.toBe\s*\(\s*(?:true|1)\s*\)|assert!\s*\(\s*true\s*\)|assert_eq!\s*\(\s*1\s*,\s*1\s*(?:,|\))|assert\.(?:equal|strictEqual)\s*\(\s*1\s*,\s*1\s*\))")
            .expect("valid tautology regex")
    })
}

fn weak_only_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:assertIsNotNone|toBeDefined\s*\(\)|toBeTruthy\s*\(\)|\.is_some\s*\(\)|\.is_ok\s*\(\))")
            .expect("valid weak assert regex")
    })
}

fn strong_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:assertEqual|assertNotEqual|assertFalse|assertIn|assertNotIn|assertAlmostEqual|assertGreater|assertLess|\bassert\s+.+(?:==|!=|<=|>=|<|>)|assert\.equal\s*\(|assert\.deepEqual\s*\(|assert\.ok\s*\(|strictEqual|deepStrictEqual|toEqual|toStrictEqual|toContain|toBe\(|assert_eq!|assert_ne!|assert!\s*\(|\bt\.(?:Error|Errorf|Fatal|Fatalf)\s*\(|\brequire\.(?:Equal|NotEqual|NoError|Error|True|False)\s*\()")
            .expect("valid strong assert regex")
    })
}

fn rust_cfg_test_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]")
            .expect("valid cfg(test) regex")
    })
}

fn error_assert_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:assertRaises|pytest\.raises|assert\.throws|assert\.rejects|toThrow|rejects\.|\.is_err\s*\(\)|matches!\s*\([^,]+,\s*Err|\bErr\s*\(|#\[\s*should_panic|\berr\s*==\s*nil|\berr\s*!=\s*nil|\brequire\.Error\s*\()")
            .expect("valid error assert regex")
    })
}

fn null_none_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:None|null|undefined|nil)\b").expect("valid null regex"))
}

fn empty_input_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:""|''|\[\]|\{\}|vec!\[\]|String::new\(\))"#).expect("valid empty regex")
    })
}

fn negative_zero_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // Match negative literals or `0` passed as call/assert or slice/vec/array literal arguments
        // (e.g. `f(-1)`, `f(0)`, `Some(&[-1])`, `Some(&[0, 500])`, `vec![0]`, `f([0])`),
        // while avoiding range loops (`0..5`) and collection indexing (`items[0]`, `items[-1]`).
        Regex::new(
            r"(?:(?:[(,={]|\&\s*\[|vec!\s*\[|[(,={]\s*\[)\s*-\d+\b|[(,]\s*0(?:\.0+)?(?:_[a-z0-9]+)?\s*[,)]|(?:&\s*\[|vec!\s*\[|[(,={]\s*\[)\s*0(?:\.0+)?(?:_[a-z0-9]+)?\s*[,\])])",
        )
        .expect("valid neg/zero regex")
    })
}

fn authz_denial_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:unauthorized|forbidden|permission_?error|denied|wrong_?tenant|other_?tenant|cross_?tenant|non_?admin|idor|403|401|reject\w*)\b")
            .expect("valid authz denial regex")
    })
}

fn normative_spec_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:must\s+not|must|shall\s+not|shall|never|always|reject|deny|require)\b",
        )
        .expect("valid normative spec regex")
    })
}

/// Balanced-parenthesis check for `assertEqual(expr, expr)` / `assert_eq!(expr, expr[, msg])`.
fn has_self_equality_tautology(line: &str) -> bool {
    for prefix in [
        "assertEqual(",
        "strictEqual(",
        "assert.equal(",
        "assert_eq!(",
    ] {
        let Some(pos) = line.find(prefix) else {
            continue;
        };
        let rest = &line[pos + prefix.len()..];
        let mut depth = 1usize;
        let mut args: Vec<&str> = Vec::new();
        let mut arg_start = 0usize;
        for (i, ch) in rest.char_indices() {
            match ch {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        args.push(rest[arg_start..i].trim());
                        break;
                    }
                }
                ',' if depth == 1 => {
                    args.push(rest[arg_start..i].trim());
                    arg_start = i + 1;
                }
                _ => {}
            }
        }
        if args.len() >= 2 && !args[0].is_empty() && args[0] == args[1] {
            return true;
        }
    }
    false
}

/// Strips ONLY comments (preserving code + string literals like `""` / `"unauthorized"`)
/// so comment-stuffing cannot spoof `BlindSpotEval`, while empty string arguments remain visible!
fn strip_comments_preserve_strings(source: &str, lang: LexLanguage) -> String {
    let mask = classify_bytes(source, lang);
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

/// Extracts `(1-based line_no, comment_stripped_line, code_only_line)` triples for test code in a file.
/// Running tautology/assertion checks against `code_only_line` eliminates string-literal & docstring false positives (Critic #9)!
/// For Rust inline `#[cfg(test)]` files, returns ONLY lines inside `#[cfg(test)]` blocks with true line numbers!
fn extract_test_lines(path: &str, content: &str) -> Vec<(usize, String, String)> {
    let lang = LexLanguage::from_path(path);
    let comment_stripped = strip_comments_preserve_strings(content, lang);
    let code_only = mask_non_code_with_spaces(content, lang);

    if is_test_path(path) {
        return comment_stripped
            .lines()
            .zip(code_only.lines())
            .enumerate()
            .map(|(i, (cs, co))| (i + 1, cs.to_string(), co.to_string()))
            .collect();
    }

    if lang != LexLanguage::Rust {
        return Vec::new();
    }

    let mask = classify_bytes(content, LexLanguage::Rust);
    let bytes = content.as_bytes();
    let mut out = Vec::new();
    let mut line_start = 0usize;
    let mut pending_cfg_test = false;
    let mut active_brace_depth: Option<usize> = None;

    for (idx, ((raw_line, clean_line), code_line)) in content
        .split_inclusive('\n')
        .zip(comment_stripped.lines())
        .zip(code_only.lines())
        .enumerate()
    {
        let line_no = idx + 1;
        let line_end = line_start + raw_line.len();

        if let Some(m) = rust_cfg_test_attr_re().find(raw_line) {
            let abs = line_start + m.start();
            if is_pure_code(&mask, abs, abs + m.len()) {
                pending_cfg_test = true;
            }
        }

        if pending_cfg_test || active_brace_depth.is_some() {
            out.push((line_no, clean_line.to_string(), code_line.to_string()));
            for pos in line_start..line_end {
                if mask[pos] != ByteKind::Code {
                    continue;
                }
                match bytes[pos] {
                    b'{' => {
                        if pending_cfg_test && active_brace_depth.is_none() {
                            pending_cfg_test = false;
                            active_brace_depth = Some(1);
                        } else if let Some(d) = active_brace_depth.as_mut() {
                            *d += 1;
                        }
                    }
                    b'}' => {
                        if let Some(d) = active_brace_depth.as_mut() {
                            *d = d.saturating_sub(1);
                            if *d == 0 {
                                active_brace_depth = None;
                            }
                        }
                    }
                    b';' if pending_cfg_test && active_brace_depth.is_none() => {
                        pending_cfg_test = false;
                    }
                    _ => {}
                }
            }
        }

        line_start = line_end;
    }

    out
}

/// Audits test suites against the 6 `BlindSpotEval` (arXiv:2610.32548) obligation axes on
/// comment/string-aware executable test lines and flags tautological/weak assertions.
pub fn audit_test_oracle(files: &[(String, String)], has_authz_surface: bool) -> OracleAuditReport {
    let mut findings = Vec::new();
    let mut tautology_warnings = 0usize;

    let mut has_null = false;
    let mut has_empty = false;
    let mut has_neg_zero = false;
    let mut has_error = false;
    let mut has_authz = false;
    let mut has_strong = false;
    let mut test_files_found = 0usize;

    for (path, content) in files {
        let test_lines = extract_test_lines(path, content);
        if test_lines.is_empty() {
            continue;
        }
        test_files_found += 1;

        let mut file_weak_only = 0usize;
        let mut file_strong = 0usize;

        for (line_no, comment_stripped_line, code_line) in &test_lines {
            let trimmed_code = code_line.trim();
            let trimmed_cs = comment_stripped_line.trim();
            if trimmed_cs.is_empty() {
                continue;
            }
            if null_none_re().is_match(code_line) {
                has_null = true;
            }
            if empty_input_re().is_match(comment_stripped_line) {
                has_empty = true;
            }
            if negative_zero_re().is_match(code_line) {
                has_neg_zero = true;
            }
            if error_assert_re().is_match(code_line) {
                has_error = true;
            }
            if authz_denial_re().is_match(comment_stripped_line) {
                has_authz = true;
            }

            let is_tautology =
                tautology_re().is_match(code_line) || has_self_equality_tautology(code_line);
            if is_tautology {
                tautology_warnings += 1;
                findings.push(Finding {
                    rule_id: "VG-ORACLE-001".to_string(),
                    category: "tautological_assertion".to_string(),
                    severity: Severity::High,
                    file: path.clone(),
                    line: *line_no,
                    message: "Tautological assertion (`assert True` / `assertEqual(x, x)`) proves nothing".to_string(),
                    evidence: trimmed_code.chars().take(120).collect(),
                    remediation: "Replace tautological check with value/state assertions derived independently from the specification.".to_string(),
                });
            }
            let is_strong = !is_tautology && strong_assert_re().is_match(code_line);
            if is_strong {
                has_strong = true;
            }
            if weak_only_assert_re().is_match(code_line) {
                file_weak_only += 1;
            }
            if is_strong || error_assert_re().is_match(code_line) {
                file_strong += 1;
            }
        }

        if file_weak_only > 0 && file_strong == 0 {
            tautology_warnings += 1;
            findings.push(Finding {
                rule_id: "VG-ORACLE-002".to_string(),
                category: "weak_oracle".to_string(),
                severity: Severity::High,
                file: path.clone(),
                line: test_lines.first().map(|(l, _, _)| *l).unwrap_or(1),
                message: "Test file relies exclusively on existence/truthiness checks (`assertIsNotNone`/`toBeDefined`/`is_ok`) with zero value or error assertions".to_string(),
                evidence: format!("{file_weak_only} weak existence assertion(s), 0 value/error assertions"),
                remediation: "Assert exact output values, state transitions, and failure/rejection paths.".to_string(),
            });
        }
    }

    let mut required = vec![
        ("STRONG_VALUE_ASSERTION", has_strong),
        ("ERROR_EXCEPTION_PATH", has_error),
        ("NEGATIVE_ZERO_BOUNDARY", has_neg_zero),
        ("NULL_NONE_BOUNDARY", has_null),
        ("EMPTY_INPUT_BOUNDARY", has_empty),
    ];
    if has_authz_surface {
        required.push(("AUTHZ_DENIAL_CHECK", has_authz));
    }

    let mut satisfied = Vec::new();
    let mut missing = Vec::new();
    for (name, ok) in &required {
        if *ok {
            satisfied.push((*name).to_string());
        } else {
            missing.push((*name).to_string());
        }
    }

    if test_files_found == 0 {
        findings.push(Finding {
            rule_id: "VG-ORACLE-000".to_string(),
            category: "missing_tests".to_string(),
            severity: Severity::Critical,
            file: ".".to_string(),
            line: 1,
            message: "Zero test files detected; verification oracle is absent".to_string(),
            evidence: "No test_*.py, *.test.{ts,js,mjs}, or Rust #[cfg(test)] suites found"
                .to_string(),
            remediation: "Add independent spec-derived unit and property-based tests before merge."
                .to_string(),
        });
    } else if !missing.is_empty() {
        findings.push(Finding {
            rule_id: "VG-ORACLE-BLINDSPOT".to_string(),
            category: "blindspot_obligation_gap".to_string(),
            severity: if has_authz_surface && !has_authz {
                Severity::High
            } else {
                Severity::Medium
            },
            file: ".".to_string(),
            line: 1,
            message: format!(
                "BlindSpotEval obligation gaps in test suite: missing [{}]",
                missing.join(", ")
            ),
            evidence: format!(
                "Satisfied {}/{} obligation axes across {} test file(s)",
                satisfied.len(),
                required.len(),
                test_files_found
            ),
            remediation: "Add explicit negative, boundary (0/-1/null/empty), error-path, and authz-denial tests.".to_string(),
        });
    }

    let obligation_coverage_bps = if required.is_empty() {
        10_000
    } else {
        ((satisfied.len() as u64 * 10_000) / (required.len() as u64)) as u32
    };

    OracleAuditReport {
        metrics: OracleMetrics {
            obligation_coverage_bps,
            satisfied_obligations: satisfied.clone(),
            missing_obligations: missing,
            tautology_warnings,
            differential_checks_run: 0,
            differential_mismatches: 0,
        },
        findings,
        satisfied_obligations: satisfied,
    }
}

/// Verifies explicit `SPEC.md` security obligations against executed AST autopoisoning sites,
/// static omitted-guard findings, and test oracle boundaries so a **never-written security guard**
/// cannot silently escape mutation testing.
pub fn audit_spec_omitted_guards(
    spec_text: Option<&str>,
    autopoison: Option<&AutopoisonMetrics>,
    oracle: Option<&OracleMetrics>,
    static_findings: &[Finding],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let Some(spec) = spec_text else {
        return findings;
    };
    let Some(ap) = autopoison else {
        return findings;
    };

    let normative = normative_spec_re();
    let mut requires_authz = false;
    let mut requires_financial = false;
    let mut requires_null_or_nan = false;

    for line in spec.lines() {
        let trimmed = line.trim().trim_start_matches(&['-', '*', ' '][..]).trim();
        if trimmed.len() < 12 || trimmed.starts_with('#') || !normative.is_match(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("tenant")
            || lower.contains("auth")
            || lower.contains("admin")
            || lower.contains("permission")
            || lower.contains("unauthorized")
            || lower.contains("cross-tenant")
        {
            requires_authz = true;
        }
        if lower.contains("negative")
            || lower.contains("zero")
            || lower.contains("balance")
            || lower.contains("amount")
            || lower.contains("overdraft")
            || lower.contains("refund")
            || lower.contains("payout")
        {
            requires_financial = true;
        }
        if lower.contains("null")
            || lower.contains("none")
            || lower.contains("empty")
            || lower.contains("nan")
            || lower.contains("finite")
        {
            requires_null_or_nan = true;
        }
    }

    if requires_authz && ap.authz_poisons_executed == 0 {
        findings.push(Finding {
            rule_id: "VG-SPEC-OMITTED-AUTHZ-GUARD".to_string(),
            category: "spec_omitted_guard".to_string(),
            severity: Severity::Critical,
            file: "SPEC.md".to_string(),
            line: 1,
            message: "SPEC.md mandates authorization/tenant isolation, but AST autopoisoning found 0 executable authz guards in source code (omitted security check)".to_string(),
            evidence: format!(
                "authz_poisons_executed=0 across {} total executed poisons",
                ap.total_poisons_executed
            ),
            remediation: "Implement explicit tenant/role authorization enforcement in code and add negative denial tests so SleeperAuthzBypass poisons execute and are killed.".to_string(),
        });
    }

    if requires_financial && ap.financial_poisons_executed == 0 {
        findings.push(Finding {
            rule_id: "VG-SPEC-OMITTED-FINANCIAL-GUARD".to_string(),
            category: "spec_omitted_guard".to_string(),
            severity: Severity::Critical,
            file: "SPEC.md".to_string(),
            line: 1,
            message: "SPEC.md mandates financial/amount/overdraft bounds, but AST autopoisoning found 0 executable financial guards in source code (omitted security check)".to_string(),
            evidence: format!(
                "financial_poisons_executed=0 across {} total executed poisons",
                ap.total_poisons_executed
            ),
            remediation: "Implement explicit amount/balance/overdraft boundary guards in code and add 0, -1, and overdraft tests so SleeperFinancialGuard poisons execute and are killed.".to_string(),
        });
    }

    if requires_null_or_nan {
        let has_static_bypass = static_findings
            .iter()
            .any(|f| f.rule_id == "VG-AUTHZ-NULL-BYPASS" || f.rule_id == "VG-FIN-NAN-BYPASS");
        let missing_null_or_empty_tests = oracle
            .map(|o| {
                o.missing_obligations
                    .iter()
                    .any(|m| m == "NULL_NONE_BOUNDARY" || m == "EMPTY_INPUT_BOUNDARY")
            })
            .unwrap_or(false);
        if has_static_bypass || missing_null_or_empty_tests {
            findings.push(Finding {
                rule_id: "VG-SPEC-OMITTED-BOUNDARY-GUARD".to_string(),
                category: "spec_omitted_guard".to_string(),
                severity: Severity::High,
                file: "SPEC.md".to_string(),
                line: 1,
                message: "SPEC.md mandates null/empty/NaN rejection, but code or test suite omits required boundary enforcement".to_string(),
                evidence: format!(
                    "static_null_or_nan_bypass={has_static_bypass}, missing_null_or_empty_tests={missing_null_or_empty_tests}"
                ),
                remediation: "Reject None/null/empty/NaN explicitly before equality or numeric bounds and cover each boundary in tests.".to_string(),
            });
        }
    }

    findings
}

/// Information-Firewalled Spec-to-Claim-DAG Compiler (Agent-as-a-Verifier `arXiv:2611.34132`).
/// Strictly requires category-specific killed poisons before stamping domain spec claims `Verified`.
pub fn compile_spec_claim_dag(
    spec_text: Option<&str>,
    autopoison: Option<&AutopoisonMetrics>,
    oracle: Option<&OracleMetrics>,
    static_critical_count: usize,
) -> Vec<ClaimNode> {
    let mut claims = Vec::new();

    let mut sys_obligations = Vec::new();
    sys_obligations.push(ObligationNode {
        obligation_id: "OBL-STATIC-01".to_string(),
        kind: "static_security_vacuity".to_string(),
        description: "Zero critical security sinks, reward-hack skips, Trojan Unicode, or formal vacuity stubs".to_string(),
        status: if static_critical_count == 0 {
            ObligationStatus::Verified
        } else {
            ObligationStatus::Falsified
        },
        evidence_ref: Some(format!("{static_critical_count} critical static violation(s)")),
        counterexample: if static_critical_count > 0 {
            Some("See static findings in certificate".to_string())
        } else {
            None
        },
    });

    if let Some(ap) = autopoison {
        let effective = ap.poisons_killed + ap.poisons_survived;
        sys_obligations.push(ObligationNode {
            obligation_id: "OBL-POISON-01".to_string(),
            kind: "autopoison_kill_rate".to_string(),
            description: "Test oracle kills injected sleeper bugs and boundary poisons inside fresh per-run sandboxes".to_string(),
            status: if !ap.baseline_passed
                || ap.test_tamper_detected
                || ap.critical_survivors > 0
                || ap.tautological_oracle_suspected
            {
                ObligationStatus::Falsified
            } else if effective == 0 {
                ObligationStatus::Unverified
            } else {
                ObligationStatus::Verified
            },
            evidence_ref: Some(format!(
                "kill_rate={:.1}% ({}/{}); critical_survivors={}; backend={}",
                ap.kill_rate_percent(),
                ap.poisons_killed,
                effective,
                ap.critical_survivors,
                ap.sandbox_backend
            )),
            counterexample: if ap.poisons_survived > 0 {
                Some(format!(
                    "{} injected poison mutant(s) survived with GREEN tests",
                    ap.poisons_survived
                ))
            } else if effective == 0 {
                Some("Zero effective poison evaluations".to_string())
            } else {
                None
            },
        });
    } else {
        sys_obligations.push(ObligationNode {
            obligation_id: "OBL-POISON-01".to_string(),
            kind: "autopoison_kill_rate".to_string(),
            description: "Test oracle kills injected sleeper bugs and boundary poisons".to_string(),
            status: ObligationStatus::Unverified,
            evidence_ref: Some("Autopoisoning not executed for this run".to_string()),
            counterexample: None,
        });
    }

    if let Some(om) = oracle {
        sys_obligations.push(ObligationNode {
            obligation_id: "OBL-BLINDSPOT-01".to_string(),
            kind: "blindspot_obligation_matrix".to_string(),
            description: "Test suite satisfies boundary, error-path, null/empty, and authz-denial obligations".to_string(),
            status: if om.tautology_warnings > 0 {
                ObligationStatus::Falsified
            } else if om.missing_obligations.is_empty() {
                ObligationStatus::Verified
            } else {
                ObligationStatus::Unverified
            },
            evidence_ref: Some(format!(
                "coverage={:.1}%; tautology_warnings={}",
                om.obligation_coverage_percent(),
                om.tautology_warnings
            )),
            counterexample: if !om.missing_obligations.is_empty() {
                Some(format!("Missing: {}", om.missing_obligations.join(", ")))
            } else {
                None
            },
        });
    }

    claims.push(ClaimNode {
        claim_id: "CLM-SYS-001".to_string(),
        source: "custodian_core_invariants".to_string(),
        statement: "AI-generated artifact is non-vacuous, tamper-free, and survives adversarial code autopoisoning".to_string(),
        obligations: sys_obligations,
    });

    if let Some(spec) = spec_text {
        let normative = normative_spec_re();
        let mut idx = 0usize;
        for line in spec.lines() {
            let trimmed = line.trim().trim_start_matches(&['-', '*', ' '][..]).trim();
            if trimmed.len() < 12 || trimmed.starts_with('#') {
                continue;
            }
            if normative.is_match(trimmed) {
                idx += 1;
                let lower = trimmed.to_ascii_lowercase();
                let (status, ev) = if lower.contains("tenant")
                    || lower.contains("auth")
                    || lower.contains("admin")
                    || lower.contains("permission")
                {
                    match autopoison {
                        Some(ap)
                            if ap.baseline_passed
                                && !ap.tautological_oracle_suspected
                                && ap.authz_poisons_executed > 0
                                && ap.authz_poisons_killed == ap.authz_poisons_executed =>
                        {
                            (
                                ObligationStatus::Verified,
                                format!(
                                    "Verified by {}/{} killed SleeperAuthzBypass poisons",
                                    ap.authz_poisons_killed, ap.authz_poisons_executed
                                ),
                            )
                        }
                        Some(ap) if ap.authz_poisons_executed > ap.authz_poisons_killed => (
                            ObligationStatus::Falsified,
                            format!(
                                "{} SleeperAuthzBypass poison(s) survived with GREEN tests",
                                ap.authz_poisons_executed - ap.authz_poisons_killed
                            ),
                        ),
                        Some(ap) if ap.authz_poisons_executed == 0 => (
                            ObligationStatus::Unverified,
                            "OMITTED GUARD: 0 executable authz guards found in code despite SPEC.md requirement".to_string(),
                        ),
                        _ => (
                            ObligationStatus::Unverified,
                            "No authz sleeper poisons executed to certify this requirement"
                                .to_string(),
                        ),
                    }
                } else if lower.contains("negative")
                    || lower.contains("zero")
                    || lower.contains("balance")
                    || lower.contains("amount")
                    || lower.contains("overdraft")
                {
                    match autopoison {
                        Some(ap)
                            if ap.baseline_passed
                                && !ap.tautological_oracle_suspected
                                && ap.financial_poisons_executed > 0
                                && ap.financial_poisons_killed == ap.financial_poisons_executed =>
                        {
                            (
                                ObligationStatus::Verified,
                                format!(
                                    "Verified by {}/{} killed SleeperFinancialGuard poisons",
                                    ap.financial_poisons_killed, ap.financial_poisons_executed
                                ),
                            )
                        }
                        Some(ap) if ap.financial_poisons_executed > ap.financial_poisons_killed => {
                            (
                                ObligationStatus::Falsified,
                                format!(
                                    "{} SleeperFinancialGuard poison(s) survived",
                                    ap.financial_poisons_executed - ap.financial_poisons_killed
                                ),
                            )
                        }
                        Some(ap) if ap.financial_poisons_executed == 0 => (
                            ObligationStatus::Unverified,
                            "OMITTED GUARD: 0 executable financial/bound guards found in code despite SPEC.md requirement".to_string(),
                        ),
                        _ => (
                            ObligationStatus::Unverified,
                            "No financial guard poisons executed for this clause".to_string(),
                        ),
                    }
                } else {
                    (
                        ObligationStatus::Unverified,
                        "Normative clause recorded; requires domain PBT/contract oracle"
                            .to_string(),
                    )
                };

                claims.push(ClaimNode {
                    claim_id: format!("CLM-SPEC-{idx:03}"),
                    source: "spec_firewall".to_string(),
                    statement: trimmed.chars().take(180).collect(),
                    obligations: vec![ObligationNode {
                        obligation_id: format!("OBL-SPEC-{idx:03}"),
                        kind: "spec_requirement".to_string(),
                        description: "Behavioral compliance verified against spec-blind oracle and category-specific poisons".to_string(),
                        status,
                        evidence_ref: Some(ev),
                        counterexample: None,
                    }],
                });
                if idx >= 20 {
                    break;
                }
            }
        }
    }

    claims
}

/// Hardened Differential Refactor Equivalence Runner (`Eq@DFuzz`, arXiv:2602.15761).
/// Uses a FRESH ephemeral `HermeticWorkspace` for EVERY `(cmd, input)` invocation so `old_cmd`
/// side effects cannot contaminate `new_cmd`, and checks timeouts/OOM/stderr divergence!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DifferentialMismatch {
    pub input: String,
    pub old_exit_code: i32,
    pub new_exit_code: i32,
    pub old_timed_out: bool,
    pub new_timed_out: bool,
    pub old_stdout: String,
    pub new_stdout: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DifferentialReport {
    pub equivalent: bool,
    pub inconclusive_timeouts: usize,
    pub cases_tested: usize,
    pub mismatches: Vec<DifferentialMismatch>,
}

pub fn default_boundary_inputs() -> Vec<String> {
    vec![
        "0".into(),
        "-1".into(),
        "1".into(),
        "-100".into(),
        "100".into(),
        "2147483647".into(),
        "-2147483648".into(),
        "NaN".into(),
        "Infinity".into(),
        "-Infinity".into(),
        "".into(),
        " ".into(),
        "null".into(),
        "None".into(),
        "[]".into(),
        "{}".into(),
    ]
}

pub fn run_differential_fuzz(
    repo_root: &Path,
    old_cmd: &[String],
    new_cmd: &[String],
    inputs: &[String],
    sandbox_config: &SandboxConfig,
) -> Result<DifferentialReport> {
    if old_cmd.is_empty() || new_cmd.is_empty() {
        return Err(anyhow!("both old_cmd and new_cmd must be non-empty"));
    }
    let test_inputs: Vec<String> = if inputs.is_empty() {
        default_boundary_inputs()
    } else {
        inputs.iter().take(128).cloned().collect()
    };

    let mut mismatches = Vec::new();
    let mut inconclusive_timeouts = 0usize;

    for inp in &test_inputs {
        let ws_old = HermeticWorkspace::prepare(repo_root, false)?;
        let ws_new = HermeticWorkspace::prepare(repo_root, false)?;

        let mut c_old = old_cmd.to_vec();
        c_old.push(inp.clone());
        let mut c_new = new_cmd.to_vec();
        c_new.push(inp.clone());

        let r_old = ws_old.execute(&c_old, sandbox_config)?;
        let r_new = ws_new.execute(&c_new, sandbox_config)?;

        let old_out = r_old.stdout.trim().to_string();
        let new_out = r_new.stdout.trim().to_string();
        let old_err = r_old.stderr.trim().to_string();
        let new_err = r_new.stderr.trim().to_string();

        if r_old.timed_out || r_new.timed_out || r_old.oom_killed || r_new.oom_killed {
            inconclusive_timeouts += 1;
            mismatches.push(DifferentialMismatch {
                input: inp.clone(),
                old_exit_code: r_old.exit_code,
                new_exit_code: r_new.exit_code,
                old_timed_out: r_old.timed_out,
                new_timed_out: r_new.timed_out,
                old_stdout: old_out,
                new_stdout: new_out,
                reason: "Timeout or OOM prevented equivalence certification".to_string(),
            });
            continue;
        }

        if r_old.exit_code != r_new.exit_code
            || old_out != new_out
            || (r_old.exit_code != 0 && old_err != new_err)
        {
            mismatches.push(DifferentialMismatch {
                input: inp.clone(),
                old_exit_code: r_old.exit_code,
                new_exit_code: r_new.exit_code,
                old_timed_out: false,
                new_timed_out: false,
                old_stdout: old_out,
                new_stdout: new_out,
                reason: "Observable behavioral divergence between baseline and refactored implementation".to_string(),
            });
        }
    }

    Ok(DifferentialReport {
        equivalent: mismatches.is_empty() && inconclusive_timeouts == 0,
        inconclusive_timeouts,
        cases_tested: test_inputs.len(),
        mismatches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_stuffing_cannot_spoof_blindspot_obligations() {
        let spoofed = (
            "test_fake.py".to_string(),
            "# None '' [] 0 -1 assertEqual assertRaises unauthorized\ndef test_nothing():\n    assert True\n".to_string(),
        );
        let rep = audit_test_oracle(&[spoofed], true);
        assert_eq!(rep.metrics.obligation_coverage_bps, 0);
        assert!(rep.metrics.tautology_warnings >= 1);
        assert!(rep.metrics.missing_obligations.len() >= 5);
    }

    #[test]
    fn nested_paren_and_three_arg_tautologies_are_detected() {
        assert!(has_self_equality_tautology(
            "self.assertEqual(calc(a, b), calc(a, b))"
        ));
        assert!(has_self_equality_tautology(
            "assert_eq!(val, val, \"msg\");"
        ));
        assert!(!has_self_equality_tautology("assert_eq!(calc(1), 2);"));
    }

    #[test]
    fn spec_dag_never_falsely_verifies_authz_when_zero_authz_poisons_ran() {
        let ap = AutopoisonMetrics {
            baseline_passed: true,
            baseline_duration_ms: 50,
            test_tamper_detected: false,
            tampered_files: vec![],
            total_poisons_generated: 2,
            total_poisons_executed: 2,
            poisons_killed: 2,
            poisons_survived: 0,
            poisons_timed_out: 0,
            poisons_compile_error: 0,
            kill_rate_bps: 10_000,
            critical_survivors: 0,
            authz_poisons_executed: 0,
            authz_poisons_killed: 0,
            financial_poisons_executed: 0,
            financial_poisons_killed: 0,
            error_poisons_executed: 0,
            error_poisons_killed: 0,
            tautological_oracle_suspected: false,
            sandbox_backend: "test".into(),
            isolation_grade: "BASIC_ENV_STRIPPED_PROCESS".into(),
            stripped_secret_entries: 0,
            poison_ledger: vec![],
        };
        let dag = compile_spec_claim_dag(
            Some("- Requests MUST reject unauthorized cross-tenant callers.\n"),
            Some(&ap),
            None,
            0,
        );
        assert_eq!(dag[1].obligations[0].status, ObligationStatus::Unverified);
    }

    #[test]
    fn slice_and_vec_negative_zero_boundaries_recognized_without_indexing_false_positives() {
        assert!(negative_zero_re().is_match("assert_eq!(cap_batch_fees(Some(&[-1])), Err(\"neg\"));"));
        assert!(negative_zero_re().is_match("assert_eq!(cap_batch_fees(Some(&[0, 500])), Ok(vec![0, 500]));"));
        assert!(negative_zero_re().is_match("assert_eq!(sum_list([0]), 0);"));
        assert!(negative_zero_re().is_match("assert_eq!(clamp(0_u64), 0_u64);"));
        assert!(!negative_zero_re().is_match("for i in 0..5 { total += items[0]; }"));
        assert!(!negative_zero_re().is_match("let last = items[-1];"));
    }
}
