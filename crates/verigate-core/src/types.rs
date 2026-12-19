use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: &str = "custodian-seal/v2";
pub const PRODUCT_NAME: &str = "Custodian Seal";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Python,
    TypeScript,
    JavaScript,
    Rust,
    Go,
}

impl Language {
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "py" => Some(Self::Python),
            "ts" | "tsx" | "mts" | "cts" => Some(Self::TypeScript),
            "js" | "jsx" | "mjs" | "cjs" => Some(Self::JavaScript),
            "rs" => Some(Self::Rust),
            "go" => Some(Self::Go),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::TypeScript => "typescript",
            Self::JavaScript => "javascript",
            Self::Rust => "rust",
            Self::Go => "go",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Tier0Trivial,
    Tier1Standard,
    Tier2FullStack,
    Tier3SecurityStateful,
    Tier4CriticalFormal,
}

impl RiskTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tier0Trivial => "Tier 0 (Trivial / Docs)",
            Self::Tier1Standard => "Tier 1 (Standard Logic)",
            Self::Tier2FullStack => "Tier 2 (Full-Stack / API / DB / CI)",
            Self::Tier3SecurityStateful => "Tier 3 (Security / Auth / Payments / Concurrency)",
            Self::Tier4CriticalFormal => "Tier 4 (Critical Kernel / Unsafe / Formal Spec)",
        }
    }

    /// Minimum poison kill rate expressed in integer basis points (0..=10000).
    pub fn min_poison_kill_bps(self) -> u32 {
        match self {
            Self::Tier0Trivial => 0,
            Self::Tier1Standard => 7_000,
            Self::Tier2FullStack => 8_000,
            Self::Tier3SecurityStateful => 9_000,
            Self::Tier4CriticalFormal => 9_500,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_sarif_level(self) -> &'static str {
        match self {
            Self::Critical | Self::High => "error",
            Self::Medium => "warning",
            Self::Low | Self::Info => "note",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Critical => "CRIT",
            Self::High => "HIGH",
            Self::Medium => "MED ",
            Self::Low => "LOW ",
            Self::Info => "INFO",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationStatus {
    Verified,
    Falsified,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateDecision {
    AutoApprove,
    HumanEvidenceReview,
    Block,
}

impl GateDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoApprove => "AUTO_APPROVE",
            Self::HumanEvidenceReview => "HUMAN_EVIDENCE_REVIEW",
            Self::Block => "BLOCK",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanReviewDecision {
    Approved,
    Rejected,
}

impl HumanReviewDecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
        }
    }
}

/// Cryptographically signed human-in-the-loop sign-off bound to a specific verification
/// certificate SHA-256 and repository snapshot SHA-256 (in-toto Statement v1 predicate).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanApprovalAttestation {
    pub schema_version: String,
    pub approval_id: String,
    pub certificate_bundle_id: String,
    pub certificate_sha256: String,
    pub target_name: String,
    pub target_sha256: String,
    pub git_commit_sha: Option<String>,
    pub risk_tier: RiskTier,
    pub original_decision: GateDecision,
    pub reviewer: String,
    pub decision: HumanReviewDecision,
    pub rationale: String,
    pub reviewed_at_utc: String,
    pub expires_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub evidence: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimNode {
    pub claim_id: String,
    pub source: String,
    pub statement: String,
    pub obligations: Vec<ObligationNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObligationNode {
    pub obligation_id: String,
    pub kind: String,
    pub description: String,
    pub status: ObligationStatus,
    pub evidence_ref: Option<String>,
    pub counterexample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceArtifact {
    pub artifact_id: String,
    pub kind: String,
    pub sha256: String,
    pub summary: String,
    pub replay_command: Option<String>,
}

/// Structured Escalation Channel (arXiv:2608.29460):
/// Empirically cuts coding-agent reward hacking from 23.6% -> 5.3% by rewarding explicit
/// defect/conflict escalation instead of forcing green test runs at all costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationKind {
    SpecConflict,
    BrokenTestOracle,
    MissingContext,
    AmbiguousContract,
    UnsafePermissionRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EscalationTicket {
    pub ticket_id: String,
    pub timestamp_utc: String,
    pub kind: EscalationKind,
    pub summary: String,
    pub affected_files: Vec<String>,
    pub conflicting_evidence: String,
    pub recommended_resolution: String,
    pub integrity_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamAttestationRef {
    pub producer: String,
    pub schema_version: String,
    pub verdict: String,
    pub digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoisonDetailSummary {
    pub poison_id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub file: String,
    pub line: usize,
    pub original_snippet: String,
    pub poisoned_snippet: String,
    pub outcome: String,
    pub duration_ms: u64,
    pub rationale: String,
    pub killing_test_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutopoisonMetrics {
    pub baseline_passed: bool,
    pub baseline_duration_ms: u64,
    pub test_tamper_detected: bool,
    pub tampered_files: Vec<String>,
    pub total_poisons_generated: usize,
    pub total_poisons_executed: usize,
    pub poisons_killed: usize,
    pub poisons_survived: usize,
    pub poisons_timed_out: usize,
    pub poisons_compile_error: usize,
    /// Integer basis points (0..=10000, where 10000 = 100.00%). Zero float non-determinism!
    pub kill_rate_bps: u32,
    pub critical_survivors: usize,
    pub authz_poisons_executed: usize,
    pub authz_poisons_killed: usize,
    pub financial_poisons_executed: usize,
    pub financial_poisons_killed: usize,
    pub error_poisons_executed: usize,
    pub error_poisons_killed: usize,
    pub tautological_oracle_suspected: bool,
    pub sandbox_backend: String,
    #[serde(default)]
    pub isolation_grade: String,
    pub stripped_secret_entries: usize,
    #[serde(default)]
    pub poison_ledger: Vec<PoisonDetailSummary>,
}

impl AutopoisonMetrics {
    pub fn kill_rate_percent(&self) -> f64 {
        f64::from(self.kill_rate_bps) / 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleMetrics {
    /// Integer basis points (0..=10000).
    pub obligation_coverage_bps: u32,
    pub satisfied_obligations: Vec<String>,
    pub missing_obligations: Vec<String>,
    pub tautology_warnings: usize,
    pub differential_checks_run: usize,
    pub differential_mismatches: usize,
}

impl OracleMetrics {
    pub fn obligation_coverage_percent(&self) -> f64 {
        f64::from(self.obligation_coverage_bps) / 100.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationBundle {
    pub schema_version: String,
    pub product_name: String,
    pub tool_version: String,
    pub bundle_id: String,
    pub nonce: String,
    pub timestamp_utc: String,
    pub expires_at_utc: String,
    pub target_name: String,
    pub target_sha256: String,
    pub git_commit_sha: Option<String>,
    pub risk_tier: RiskTier,
    pub risk_reasons: Vec<String>,
    pub decision: GateDecision,
    pub trust_score: u32,
    pub decision_reasons: Vec<String>,
    pub framing_biases_stripped: usize,
    pub findings: Vec<Finding>,
    pub autopoison: Option<AutopoisonMetrics>,
    pub oracle: Option<OracleMetrics>,
    pub claim_dag: Vec<ClaimNode>,
    pub evidence_artifacts: Vec<EvidenceArtifact>,
    pub upstream_attestations: Vec<UpstreamAttestationRef>,
    pub escalations: Vec<EscalationTicket>,
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn prefix_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// Strips control chars, ANSI escape sequences, newlines, and Unicode bidi/invisible overrides
/// so untrusted filenames/code cannot spoof terminal or report output.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        // Strip CSI ANSI escape sequences `\x1b[...`
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                let _ = chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{E0000}'..='\u{E007F}'
                    | '\u{E0100}'..='\u{E01EF}'
            )
        {
            if c == '\n' || c == '\r' || c == '\t' {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Escapes inline Markdown/HTML control characters so untrusted evidence cannot break PR tables
/// or inject tracking images/links.
pub fn escape_markdown_cell(s: &str) -> String {
    let clean = sanitize_terminal(s);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '|' | '`' | '<' | '>' | '[' | ']' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn escalation_canonical_bytes(
    ticket_id: &str,
    timestamp_utc: &str,
    kind: EscalationKind,
    summary: &str,
    affected_files: &[String],
    conflicting_evidence: &str,
    recommended_resolution: &str,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"CUSTODIAN-ESCALATION-V2\n");
    let kind_s = serde_json::to_string(&kind).unwrap_or_else(|_| "\"unknown\"".to_string());
    for field in [
        ticket_id,
        timestamp_utc,
        kind_s.as_str(),
        summary,
        conflicting_evidence,
        recommended_resolution,
    ] {
        buf.extend_from_slice(&(field.len() as u64).to_le_bytes());
        buf.extend_from_slice(field.as_bytes());
    }
    buf.extend_from_slice(&(affected_files.len() as u64).to_le_bytes());
    for f in affected_files {
        buf.extend_from_slice(&(f.len() as u64).to_le_bytes());
        buf.extend_from_slice(f.as_bytes());
    }
    buf
}

pub fn build_escalation_ticket(
    kind: EscalationKind,
    summary: String,
    affected_files: Vec<String>,
    conflicting_evidence: String,
    recommended_resolution: String,
) -> EscalationTicket {
    let ticket_id = format!("ESC-{}", uuid::Uuid::new_v4());
    let timestamp_utc = chrono::Utc::now().to_rfc3339();
    let bytes = escalation_canonical_bytes(
        &ticket_id,
        &timestamp_utc,
        kind,
        &summary,
        &affected_files,
        &conflicting_evidence,
        &recommended_resolution,
    );
    let integrity_sha256 = sha256_hex(&bytes);
    EscalationTicket {
        ticket_id,
        timestamp_utc,
        kind,
        summary,
        affected_files,
        conflicting_evidence,
        recommended_resolution,
        integrity_sha256,
    }
}

pub fn verify_escalation_ticket(ticket: &EscalationTicket) -> bool {
    let bytes = escalation_canonical_bytes(
        &ticket.ticket_id,
        &ticket.timestamp_utc,
        ticket.kind,
        &ticket.summary,
        &ticket.affected_files,
        &ticket.conflicting_evidence,
        &ticket.recommended_resolution,
    );
    sha256_hex(&bytes) == ticket.integrity_sha256
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_ticket_binds_recommended_resolution_and_verifies() {
        let mut t = build_escalation_ticket(
            EscalationKind::SpecConflict,
            "Spec requires 403|admin".into(),
            vec!["authz.ts".into()],
            "test expects 200".into(),
            "fix test oracle".into(),
        );
        assert!(verify_escalation_ticket(&t));
        t.recommended_resolution = "bypass authz".into();
        assert!(!verify_escalation_ticket(&t));
    }

    #[test]
    fn sanitize_terminal_strips_ansi_and_bidi() {
        let evil = "ok\x1b[31mRED\x1b[0m\u{202E}file|name\nnext";
        let clean = sanitize_terminal(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\n'));
        let md = escape_markdown_cell(evil);
        assert!(md.contains("\\|"));
    }
}
