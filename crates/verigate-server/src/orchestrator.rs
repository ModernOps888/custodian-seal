//! Hardened Unified Risk-Tiered Verification Control Plane Orchestrator.
//!
//! Fixes CRIT-01 (Zeroizing signing key + redacted Debug), CRIT-07 (streaming hash over ALL
//! files + fail-closed oversized executable files), CRIT-09 (never swallow run_autopoisoning errors!),
//! HIGH-09 (scan EVERY source file + spec for Trojan Source bidi/tag Unicode), and H8 (Tier0Trivial
//! docs-only PRs get AUTO_APPROVE without false VG-ORACLE-000; explicit rationale on trust < 60;
//! disallow AutoApprove when --skip-autopoison skips tests on Tier >= Tier1).

use anyhow::Result;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use verigate_autopoison::{
    parse_unified_diff, run_autopoisoning, AutopoisonConfig, AutopoisonReport,
    RunnerNotAutoDetectedError,
};
use verigate_core::walker::{walk_repository, RepoWalkConfig};
use verigate_core::{
    audit_repository_static, classify_risk_tier, is_auditable_file, sanitize_pr_metadata,
    scan_source_for_trojan_unicode, sha256_hex, sign_certificate_with_mode, EvidenceArtifact,
    Finding, GateDecision, RiskTier, Severity, SignedVerificationCertificate,
    UpstreamAttestationRef, VerificationBundle, PRODUCT_NAME, SCHEMA_VERSION, TOOL_VERSION,
};
use verigate_oracle::{audit_spec_omitted_guards, audit_test_oracle, compile_spec_claim_dag};
use verigate_sandbox::{SandboxBackend, SandboxConfig};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct VerifyOptions {
    pub test_cmd: Option<Vec<String>>,
    pub diff_text: Option<String>,
    pub pr_metadata_text: Option<String>,
    pub spec_text: Option<String>,
    pub max_poisons: usize,
    pub skip_autopoison: bool,
    pub signing_key_hex: Option<Zeroizing<String>>,
    /// Marks whether the provided signing key is an auto-generated session-ephemeral key (CRIT-05).
    pub signing_key_ephemeral: bool,
    pub sandbox_backend: Option<SandboxBackend>,
    pub require_strong_sandbox: bool,
    pub timeout_ms: u64,
    pub cert_ttl_hours: i64,
    pub target_name_override: Option<String>,
    pub git_commit_sha_override: Option<String>,
    pub upstream_attestations: Vec<UpstreamAttestationRef>,
}

/// Custom Debug implementation redacts signing key material (fixes CRIT-01).
impl fmt::Debug for VerifyOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyOptions")
            .field("test_cmd", &self.test_cmd)
            .field("has_diff", &self.diff_text.is_some())
            .field("has_pr_metadata", &self.pr_metadata_text.is_some())
            .field("has_spec", &self.spec_text.is_some())
            .field("max_poisons", &self.max_poisons)
            .field("skip_autopoison", &self.skip_autopoison)
            .field(
                "signing_key_hex",
                &self.signing_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("signing_key_ephemeral", &self.signing_key_ephemeral)
            .field("sandbox_backend", &self.sandbox_backend)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            test_cmd: None,
            diff_text: None,
            pr_metadata_text: None,
            spec_text: None,
            max_poisons: 24,
            skip_autopoison: false,
            signing_key_hex: None,
            signing_key_ephemeral: false,
            sandbox_backend: None,
            require_strong_sandbox: false,
            timeout_ms: 25_000,
            cert_ttl_hours: 24,
            target_name_override: None,
            git_commit_sha_override: None,
            upstream_attestations: Vec::new(),
        }
    }
}

pub fn run_verification_pipeline(
    repo_root: &Path,
    opts: &VerifyOptions,
) -> Result<(SignedVerificationCertificate, Option<AutopoisonReport>)> {
    let (repo_files, walk_summary) = walk_repository(repo_root, &RepoWalkConfig::default())?;
    let target_name = opts
        .target_name_override
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            repo_root
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("repository")
                .to_string()
        });

    let text_files: Vec<(String, String)> = repo_files
        .iter()
        .filter_map(|rf| {
            rf.content
                .as_ref()
                .map(|c| (rf.rel_path.clone(), c.clone()))
        })
        .collect();

    let mut findings: Vec<Finding> = Vec::new();
    let mut evidence_artifacts: Vec<EvidenceArtifact> = Vec::new();

    // Fail-closed check for oversized and non-UTF-8 auditable files (fixes CRIT-01, CRIT-07, HIGH-09!)
    let mut audit_evasion_detected = false;
    for path in &walk_summary.oversized_source_files {
        if is_auditable_file(path) {
            audit_evasion_detected = true;
            findings.push(Finding {
                rule_id: "VG-WALK-OVERSIZED".to_string(),
                category: "audit_evasion".to_string(),
                severity: Severity::Critical,
                file: path.clone(),
                line: 1,
                message: "Executable source file exceeds text scan limit (potential padding evasion); hashed into target_sha256 and blocked fail-closed".to_string(),
                evidence: format!("File {path} exceeded max_text_file_bytes"),
                remediation: "Split oversized generated files or review manually before granting approval.".to_string(),
            });
        }
    }
    for path in &walk_summary.non_utf8_files {
        if is_auditable_file(path) {
            audit_evasion_detected = true;
            findings.push(Finding {
                rule_id: "VG-WALK-NON-UTF8".to_string(),
                category: "audit_evasion".to_string(),
                severity: Severity::Critical,
                file: path.clone(),
                line: 1,
                message: "Auditable source/config file contains non-UTF-8 bytes (e.g., PEP 263 latin-1 or binary-smuggled code); hashed into target_sha256 and blocked fail-closed".to_string(),
                evidence: format!("File {path} failed strict UTF-8 decoding and cannot be statically verified"),
                remediation: "Convert source files to valid UTF-8 so every executable line is statically and dynamically audited.".to_string(),
            });
        }
    }

    // Layer 1A: SPINE-aligned PR Framing & Unicode Bias Stripper
    let mut framing_biases_stripped = 0usize;
    if let Some(ref raw_pr) = opts.pr_metadata_text {
        let sanitized = sanitize_pr_metadata(raw_pr);
        framing_biases_stripped = sanitized.biases.len();
        for b in &sanitized.biases {
            findings.push(Finding {
                rule_id: format!("VG-FRAME-{}", b.kind),
                category: "framing_bias_injection".to_string(),
                severity: if b.kind == "TROJAN_SOURCE_BIDI"
                    || b.kind == "PROMPT_INJECTION_OVERRIDE"
                    || b.kind == "INVISIBLE_UNICODE_SMUGGLING"
                {
                    Severity::Critical
                } else {
                    Severity::High
                },
                file: ".".to_string(),
                line: b.line,
                message: format!("Stripped untrusted PR framing/smuggling: `{}`", b.snippet),
                evidence: b.reason.clone(),
                remediation: "Evaluate diffs strictly on sanitized code and execution proofs; never pass raw PR claims to reviewer LLMs.".to_string(),
            });
        }
        evidence_artifacts.push(EvidenceArtifact {
            artifact_id: "EV-FRAME-01".to_string(),
            kind: "spine_framing_sanitization".to_string(),
            sha256: sha256_hex(sanitized.sanitized_text.as_bytes()),
            summary: format!(
                "Stripped {} framing bias(es), {} invisible/selector char(s), {} bidi override(s)",
                sanitized.biases.len(),
                sanitized.invisible_chars_removed,
                sanitized.bidi_overrides_removed
            ),
            replay_command: None,
        });
    }

    // Layer 1B: Source-wide Trojan Source & Invisible Tag Unicode Scan (fixes HIGH-09!)
    for (rel_path, content) in &text_files {
        findings.extend(scan_source_for_trojan_unicode(rel_path, content));
    }
    if let Some(ref spec) = opts.spec_text {
        findings.extend(scan_source_for_trojan_unicode("SPEC.md", spec));
    }

    // Risk Tier Routing (elevated if oversized or non-UTF-8 auditable file was detected!)
    let mut risk = classify_risk_tier(&text_files);
    if audit_evasion_detected && risk.tier < RiskTier::Tier3SecurityStateful {
        risk.tier = RiskTier::Tier3SecurityStateful;
        risk.reasons
            .push("Elevated due to oversized or non-UTF-8 auditable source file".to_string());
    }

    // Layer 1C: Deterministic Static, Security, Reward-Hack & Formal Vacuity Audit
    let static_summary = audit_repository_static(&text_files);
    findings.extend(static_summary.findings.iter().cloned());
    evidence_artifacts.push(EvidenceArtifact {
        artifact_id: "EV-STATIC-01".to_string(),
        kind: "static_security_and_vacuity".to_string(),
        sha256: sha256_hex(serde_json::to_string(&static_summary)?.as_bytes()),
        summary: format!(
            "Scanned {} files ({} hashed): {} critical, {} high, {} formal vacuity violation(s)",
            static_summary.files_scanned,
            walk_summary.total_files_hashed,
            static_summary.critical_count,
            static_summary.high_count,
            static_summary.vacuity_violations
        ),
        replay_command: None,
    });

    // Layer 2: Spec-Blind BlindSpotEval Obligation Audit (skip on Tier0Trivial docs-only PRs! Fixes H8)
    let oracle_metrics = if risk.tier >= RiskTier::Tier1Standard {
        let has_authz = risk.tier >= RiskTier::Tier3SecurityStateful;
        let oracle_report = audit_test_oracle(&text_files, has_authz);
        findings.extend(oracle_report.findings);
        Some(oracle_report.metrics)
    } else {
        None
    };

    // Layer 3: Hermetic Parallel Per-Worker Polyglot Code & Oracle Autopoisoning
    let mut autopoison_report: Option<AutopoisonReport> = None;
    let mut autopoison_error: Option<String> = None;
    let mut unsupported_test_runner: Option<String> = None;
    if !opts.skip_autopoison && risk.tier >= RiskTier::Tier1Standard {
        let diff_lines: Option<HashMap<String, HashSet<usize>>> = opts
            .diff_text
            .as_deref()
            .map(parse_unified_diff)
            .filter(|m| !m.is_empty());

        let mut sb_cfg = SandboxConfig::default();
        if let Some(b) = opts.sandbox_backend {
            sb_cfg.backend = b;
        }
        if opts.require_strong_sandbox {
            sb_cfg.require_strong_sandbox = true;
        }
        sb_cfg.timeout_ms = opts.timeout_ms;

        let ap_cfg = AutopoisonConfig {
            max_poisons: opts.max_poisons.clamp(1, 256),
            test_command: opts.test_cmd.clone(),
            diff_lines,
            sandbox: sb_cfg,
            ..AutopoisonConfig::default()
        };

        // Explicit match — NEVER swallow sandbox/config/IO errors (fixes CRIT-09 / C4!)
        match run_autopoisoning(repo_root, &ap_cfg) {
            Ok(rep) => {
                findings.extend(rep.findings.iter().cloned());
                evidence_artifacts.push(EvidenceArtifact {
                    artifact_id: "EV-POISON-01".to_string(),
                    kind: "polyglot_autopoisoning".to_string(),
                    sha256: sha256_hex(serde_json::to_string(&rep.metrics)?.as_bytes()),
                    summary: format!(
                        "kill_rate={:.1}% ({} killed, {} survived, {} critical survivors) via {}",
                        rep.metrics.kill_rate_percent(),
                        rep.metrics.poisons_killed,
                        rep.metrics.poisons_survived,
                        rep.metrics.critical_survivors,
                        rep.metrics.sandbox_backend
                    ),
                    replay_command: Some(rep.test_command.join(" ")),
                });
                autopoison_report = Some(rep);
            }
            Err(e) => {
                if let Some(unsupported) = e.downcast_ref::<RunnerNotAutoDetectedError>() {
                    findings.push(Finding {
                        rule_id: "VG-POISON-UNSUPPORTED-RUNNER".to_string(),
                        category: "unverified_surface".to_string(),
                        severity: Severity::Info,
                        file: ".".to_string(),
                        line: 1,
                        message: format!(
                            "OBL-POISON-01 UNVERIFIED: {} (degraded to HUMAN_EVIDENCE_REVIEW instead of false BLOCK)",
                            unsupported.message
                        ),
                        evidence: match &unsupported.detected_harness {
                            Some(harness) => format!(
                                "Detected unsupported test harness `{harness}` ({} test file(s)); safe auto-detection skipped",
                                unsupported.test_files_found
                            ),
                            None => format!(
                                "No auto-detected test runner matched ({} test file(s) found)",
                                unsupported.test_files_found
                            ),
                        },
                        remediation: "Run via CLI with explicit `--test-cmd` for dynamic autopoisoning, or pass `skip_autopoison: true` over MCP for static + oracle review.".to_string(),
                    });
                    unsupported_test_runner = Some(unsupported.message.clone());
                } else {
                    let msg = format!("{e:#}");
                    findings.push(Finding {
                        rule_id: "VG-SANDBOX-ERROR".to_string(),
                        category: "execution_error".to_string(),
                        severity: Severity::Critical,
                        file: ".".to_string(),
                        line: 1,
                        message: format!("Autopoisoning execution failed: {msg}"),
                        evidence: "Sandbox or test-runner failure prevented verification"
                            .to_string(),
                        remediation:
                            "Verify test runner availability, sandbox backend, or pass --test-cmd."
                                .to_string(),
                    });
                    autopoison_error = Some(msg);
                }
            }
        }
    }

    let ap_metrics = autopoison_report.as_ref().map(|r| r.metrics.clone());
    // Layer 3B: Explicit SPEC.md Omitted-Guard Audit (defeats never-written security checks!)
    findings.extend(audit_spec_omitted_guards(
        opts.spec_text.as_deref(),
        ap_metrics.as_ref(),
        oracle_metrics.as_ref(),
        &static_summary.findings,
    ));

    // Count ALL critical static/trojan/oversized/omitted-spec-guard violations for Claim DAG
    let total_static_critical = findings
        .iter()
        .filter(|f| {
            f.severity == Severity::Critical
                && !matches!(
                    f.category.as_str(),
                    "autopoison_survivor" | "weak_test_oracle" | "baseline_failure"
                )
        })
        .count();

    let claim_dag = compile_spec_claim_dag(
        opts.spec_text.as_deref(),
        ap_metrics.as_ref(),
        oracle_metrics.as_ref(),
        total_static_critical,
    );

    // Composite Trust Index & Fail-Closed Risk-Tiered Merge Gate
    let mut trust: i32 = 100;
    let mut decision_reasons = Vec::new();
    let mut hard_block = false;

    for f in &findings {
        match f.severity {
            Severity::Critical => trust -= 30,
            Severity::High => trust -= 12,
            Severity::Medium => trust -= 5,
            Severity::Low => trust -= 2,
            Severity::Info => {}
        }
    }

    if total_static_critical > 0 {
        hard_block = true;
        decision_reasons.push(format!(
            "BLOCK: {total_static_critical} critical static/security/Trojan-Unicode/vacuity/missing-test violation(s)"
        ));
    }

    if let Some(ref err_msg) = autopoison_error {
        hard_block = true;
        decision_reasons.push(format!("BLOCK: Autopoisoning execution error: {err_msg}"));
    }

    if let Some(ref ap) = ap_metrics {
        if !ap.baseline_passed {
            hard_block = true;
            decision_reasons
                .push("BLOCK: Baseline test suite failed in hermetic sandbox".to_string());
        }
        if ap.test_tamper_detected {
            hard_block = true;
            decision_reasons
                .push("BLOCK: Test-file tampering detected during sandbox run".to_string());
        }
        if ap.critical_survivors > 0 {
            hard_block = true;
            decision_reasons.push(format!(
                "BLOCK: {} critical AI sleeper-bug poison(s) survived with GREEN tests (tautological oracle)",
                ap.critical_survivors
            ));
        }
        let effective = ap.poisons_killed + ap.poisons_survived;
        let required_kill_bps = risk.tier.min_poison_kill_bps();
        if ap.total_poisons_executed > 0 && effective == 0 {
            hard_block = true;
            decision_reasons.push(format!(
                "BLOCK: Fail-closed — 0 effective poison evaluations ({} compile errors, {} timeouts)",
                ap.poisons_compile_error, ap.poisons_timed_out
            ));
        } else if effective > 0 && ap.kill_rate_bps < required_kill_bps {
            hard_block = true;
            decision_reasons.push(format!(
                "BLOCK: Poison kill rate {:.1}% is below {} minimum threshold ({:.1}%)",
                ap.kill_rate_percent(),
                risk.tier.label(),
                f64::from(required_kill_bps) / 100.0
            ));
        }
    }

    if let Some(ref om) = oracle_metrics {
        if om.tautology_warnings > 0 {
            decision_reasons.push(format!(
                "Oracle warning: {} tautological or existence-only assertion warning(s)",
                om.tautology_warnings
            ));
        }
    }

    let trust_score = trust.clamp(0, 100) as u32;
    if !hard_block && trust_score < 60 {
        decision_reasons.push(format!(
            "BLOCK: Composite Trust Index ({trust_score}/100) fell below minimum release threshold (60)"
        ));
    }

    let skipped_exec_on_code = opts.skip_autopoison && risk.tier >= RiskTier::Tier1Standard;
    let diff_scoped = opts
        .diff_text
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let zero_effective_poisons = risk.tier >= RiskTier::Tier1Standard
        && ap_metrics
            .as_ref()
            .map(|a| a.poisons_killed + a.poisons_survived == 0)
            .unwrap_or(true);

    let decision = if hard_block || trust_score < 60 {
        GateDecision::Block
    } else if risk.tier >= RiskTier::Tier2FullStack
        || trust_score < 85
        || skipped_exec_on_code
        || zero_effective_poisons
        || (diff_scoped && risk.tier >= RiskTier::Tier1Standard)
    {
        if let Some(ref reason) = unsupported_test_runner {
            decision_reasons.push(format!(
                "HUMAN_EVIDENCE_REVIEW: OBL-POISON-01 UNVERIFIED ({reason}); run CLI with --test-cmd or complete manual evidence review"
            ));
        }
        if diff_scoped && risk.tier >= RiskTier::Tier1Standard {
            decision_reasons.push(
                "HUMAN_EVIDENCE_REVIEW: Caller-supplied diff scoped autopoisoning to a subset of lines; full repo assay required for AUTO_APPROVE".to_string(),
            );
        }
        decision_reasons.push(format!(
            "HUMAN_EVIDENCE_REVIEW: {} requires human inspection of signed evidence packet before merge",
            risk.tier.label()
        ));
        GateDecision::HumanEvidenceReview
    } else {
        decision_reasons.push(format!(
            "AUTO_APPROVE: {} satisfied all static, oracle, and autopoisoning gates",
            risk.tier.label()
        ));
        GateDecision::AutoApprove
    };

    let now = chrono::Utc::now();
    let expires = now + chrono::Duration::hours(opts.cert_ttl_hours.max(1));

    let bundle = VerificationBundle {
        schema_version: SCHEMA_VERSION.to_string(),
        product_name: PRODUCT_NAME.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        bundle_id: format!("CS-{}", uuid::Uuid::new_v4().simple()),
        nonce: uuid::Uuid::new_v4().to_string(),
        timestamp_utc: now.to_rfc3339(),
        expires_at_utc: expires.to_rfc3339(),
        target_name,
        target_sha256: walk_summary.target_sha256,
        git_commit_sha: opts.git_commit_sha_override.clone(),
        risk_tier: risk.tier,
        risk_reasons: risk.reasons,
        decision,
        trust_score,
        decision_reasons,
        framing_biases_stripped,
        findings,
        autopoison: ap_metrics,
        oracle: oracle_metrics,
        claim_dag,
        evidence_artifacts,
        upstream_attestations: opts.upstream_attestations.clone(),
        escalations: Vec::new(),
    };

    let force_ephemeral = opts.signing_key_hex.is_none() || opts.signing_key_ephemeral;
    let cert = sign_certificate_with_mode(
        bundle,
        opts.signing_key_hex.as_deref().map(|s| s.as_str()),
        force_ephemeral,
    )?;
    Ok((cert, autopoison_report))
}
