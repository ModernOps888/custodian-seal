//! Shared JSONL Run Ledger (`verigate-server::ledger`).
//!
//! Persists every Custodian Seal verification run across CLI, Antigravity MCP, and the
//! Swiss-watch Web Cockpit so live MCP runs appear immediately in the GUI.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use verigate_core::{
    DsseEnvelope, GateDecision, HumanApprovalAttestation, SignedVerificationCertificate,
};

const MAX_LEDGER_LINES_RETURNED: usize = 100;
const MAX_LEDGER_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_LEDGER_STORED_ENTRIES: usize = 250;
const MAX_LEDGER_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_APPROVALS_STORED_ENTRIES: usize = 250;
const MAX_APPROVALS_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Reads a single JSONL line with a strict `max_bytes` allocation cap (eliminates unbounded
/// `BufRead::lines()` OOM). Returns:
/// - `Ok(None)` at EOF
/// - `Ok(Some(Some(line)))` for a valid line within `max_bytes`
/// - `Ok(Some(None))` when a line exceeded `max_bytes` (draining its remainder up to `\n` or EOF)
fn read_bounded_jsonl_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::io::Result<Option<Option<String>>> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        if buf.last() != Some(&b'\n') {
            loop {
                let chunk = reader.fill_buf()?;
                if chunk.is_empty() {
                    break;
                }
                if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let len = chunk.len();
                reader.consume(len);
            }
        }
        return Ok(Some(None));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(Some(Some(s))),
        Err(_) => Ok(Some(None)),
    }
}

fn persist_jsonl_with_retry(mut tmp: tempfile::NamedTempFile, target_path: &Path) -> Result<()> {
    let delays_ms = [10u64, 25, 50, 100, 200];
    for (attempt, &delay_ms) in delays_ms.iter().enumerate() {
        match tmp.persist(target_path) {
            Ok(_) => return Ok(()),
            Err(e) => {
                if attempt + 1 == delays_ms.len() {
                    return Err(anyhow!(
                        "atomic jsonl rotation failed after retries: {}",
                        e.error
                    ));
                }
                tmp = e.file;
                std::thread::sleep(Duration::from_millis(delay_ms));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DogfoodRepoSummary {
    pub repo: String,
    pub runs: usize,
    pub latest_decision: String,
    pub latest_trust_score: u32,
    pub latest_kill_rate_pct: Option<f64>,
    pub surviving_poisons_caught: usize,
    pub findings_caught: usize,
}

/// Longitudinal empirical telemetry computed strictly from persisted `ledger.jsonl` runs.
/// Separates real IDE/CLI/GUI repository runs from synthetic `incident_lab` benchmark runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DogfoodMetrics {
    pub real_runs_total: usize,
    pub mcp_runs: usize,
    pub cli_runs: usize,
    pub gui_runs: usize,
    pub incident_lab_runs: usize,
    pub unique_repos_verified: usize,
    pub real_catches_total: usize,
    pub surviving_poisons_caught: usize,
    pub oracle_or_silent_failure_catches: usize,
    pub security_or_secret_catches: usize,
    pub framing_biases_caught: usize,
    pub total_poisons_executed: usize,
    pub total_poisons_killed: usize,
    pub total_poisons_survived: usize,
    pub total_stillborn_compile_errors: usize,
    pub total_timed_out: usize,
    pub true_assertion_kill_rate_pct: f64,
    pub ast_stillborn_rate_pct: f64,
    pub pinned_cert_ratio_pct: f64,
    pub strong_sandbox_ratio_pct: f64,
    pub auto_approve_count: usize,
    pub human_review_count: usize,
    pub block_count: usize,
    pub repos: Vec<DogfoodRepoSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub source: String, // "cli" | "mcp" | "gui" | "gui_github" | "incident_lab"
    pub recorded_at_utc: String,
    pub certificate: SignedVerificationCertificate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub recorded_at_utc: String,
    pub approval: HumanApprovalAttestation,
    pub dsse: DsseEnvelope,
}

#[derive(Debug, Clone)]
pub struct RunLedger {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl RunLedger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(custom) = std::env::var("CUSTODIAN_LEDGER_PATH") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        let base = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join(".custodian-seal").join("ledger.jsonl")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn approvals_path(&self) -> PathBuf {
        self.path.with_file_name("approvals.jsonl")
    }

    pub fn append_approval(
        &self,
        approval: &HumanApprovalAttestation,
        dsse: &DsseEnvelope,
    ) -> Result<ApprovalRecord> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("run ledger mutex poisoned"))?;

        let app_path = self.approvals_path();
        if let Some(parent) = app_path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating approvals dir {}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&app_path) {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing to write approvals through symlink {}",
                    app_path.display()
                ));
            }
        }
        let record = ApprovalRecord {
            recorded_at_utc: chrono::Utc::now().to_rfc3339(),
            approval: approval.clone(),
            dsse: dsse.clone(),
        };
        let line = serde_json::to_string(&record)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&app_path)
            .with_context(|| format!("opening approvals {}", app_path.display()))?;
        writeln!(file, "{line}")?;
        file.flush()?;
        drop(file);

        // Bounded atomic rotation: cap disk growth to MAX_APPROVALS_STORED_ENTRIES / 4 MiB
        if let Ok(meta) = fs::metadata(&app_path) {
            if meta.len() > MAX_APPROVALS_FILE_BYTES {
                let _ = Self::rotate_jsonl_locked(
                    &app_path,
                    MAX_APPROVALS_STORED_ENTRIES,
                );
            }
        }
        Ok(record)
    }

    fn rotate_jsonl_locked(target_path: &Path, max_entries: usize) -> Result<()> {
        let file = fs::File::open(target_path)?;
        let mut reader = BufReader::new(file);
        let mut lines: Vec<String> = Vec::new();
        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            if let Some(l) = maybe_line {
                if !l.trim().is_empty() {
                    lines.push(l);
                }
            }
        }
        // Close read handle BEFORE `tmp.persist(target_path)` on Windows (avoids OS Error 5 sharing violation!)
        drop(reader);
        if lines.len() > max_entries {
            let keep_from = lines.len() - max_entries;
            lines = lines.split_off(keep_from);
        }
        let parent = target_path
            .parent()
            .ok_or_else(|| anyhow!("jsonl path has no parent directory"))?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        for l in &lines {
            writeln!(tmp, "{l}")?;
        }
        tmp.as_file().flush()?;
        persist_jsonl_with_retry(tmp, target_path)?;
        Ok(())
    }

    pub fn list_approvals(&self, limit: usize) -> Vec<ApprovalRecord> {
        let cap = limit.clamp(1, MAX_LEDGER_LINES_RETURNED);
        let Ok(file) = fs::File::open(self.approvals_path()) else {
            return Vec::new();
        };
        let mut reader = BufReader::new(file);
        let mut out = Vec::new();
        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            let Some(line) = maybe_line else {
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<ApprovalRecord>(&line) {
                out.push(parsed);
            }
        }
        out.reverse();
        out.truncate(cap);
        out
    }

    /// Returns a map from `certificate_sha256` -> latest `ApprovalRecord`.
    pub fn approvals_by_cert_sha(&self) -> HashMap<String, ApprovalRecord> {
        let Ok(file) = fs::File::open(self.approvals_path()) else {
            return HashMap::new();
        };
        let mut reader = BufReader::new(file);
        let mut map = HashMap::new();
        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            let Some(line) = maybe_line else {
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<ApprovalRecord>(&line) {
                map.insert(parsed.approval.certificate_sha256.clone(), parsed);
            }
        }
        map
    }

    /// Looks up a persisted verification certificate by its exact `bundle_sha256`.
    pub fn find_certificate_by_sha256(
        &self,
        bundle_sha256: &str,
    ) -> Option<SignedVerificationCertificate> {
        let target = bundle_sha256.trim();
        if target.is_empty() {
            return None;
        }
        let file = fs::File::open(&self.path).ok()?;
        let mut reader = BufReader::new(file);
        let mut found = None;
        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            let Some(line) = maybe_line else {
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<LedgerEntry>(&line) {
                if entry.certificate.bundle_sha256.eq_ignore_ascii_case(target) {
                    found = Some(entry.certificate);
                }
            }
        }
        found
    }

    pub fn append(&self, source: &str, cert: &SignedVerificationCertificate) -> Result<()> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("run ledger mutex poisoned"))?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating ledger dir {}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing to write ledger through symlink {}",
                    self.path.display()
                ));
            }
        }
        let entry = LedgerEntry {
            source: source.to_string(),
            recorded_at_utc: chrono::Utc::now().to_rfc3339(),
            certificate: cert.clone(),
        };
        let line = serde_json::to_string(&entry)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&self.path)
            .with_context(|| format!("opening ledger {}", self.path.display()))?;
        writeln!(file, "{line}")?;
        file.flush()?;
        drop(file);

        // Bounded rotation (HIGH-08): cap disk growth to MAX_LEDGER_STORED_ENTRIES / 8 MiB
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() > MAX_LEDGER_FILE_BYTES {
                let _ = self.rotate_locked();
            }
        }
        Ok(())
    }

    fn rotate_locked(&self) -> Result<()> {
        Self::rotate_jsonl_locked(&self.path, MAX_LEDGER_STORED_ENTRIES)
    }

    pub fn list_recent(&self, limit: usize) -> Vec<LedgerEntry> {
        let cap = limit.clamp(1, MAX_LEDGER_LINES_RETURNED);
        let Ok(file) = fs::File::open(&self.path) else {
            return Vec::new();
        };
        let mut reader = BufReader::new(file);
        let mut entries = Vec::new();
        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            let Some(line) = maybe_line else {
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<LedgerEntry>(&line) {
                entries.push(parsed);
            }
        }
        entries.reverse();
        entries.truncate(cap);
        entries
    }

    /// Computes longitudinal empirical metrics strictly from persisted real runs (excluding `incident_lab`).
    pub fn compute_metrics(&self) -> DogfoodMetrics {
        let mut metrics = DogfoodMetrics::default();
        let Ok(file) = fs::File::open(&self.path) else {
            return metrics;
        };
        let mut reader = BufReader::new(file);
        let mut pinned_runs = 0usize;
        let mut autopoison_runs = 0usize;
        let mut strong_sandbox_runs = 0usize;
        let mut per_repo: BTreeMap<String, DogfoodRepoSummary> = BTreeMap::new();

        while let Ok(Some(maybe_line)) = read_bounded_jsonl_line(&mut reader, MAX_LEDGER_LINE_BYTES)
        {
            let Some(line) = maybe_line else {
                continue;
            };
            if line.trim().is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<LedgerEntry>(&line) else {
                continue;
            };
            if entry.source == "incident_lab" {
                metrics.incident_lab_runs += 1;
                continue;
            }
            metrics.real_runs_total += 1;
            match entry.source.as_str() {
                "mcp" => metrics.mcp_runs += 1,
                "cli" | "cli_github" => metrics.cli_runs += 1,
                "gui" | "gui_github" => metrics.gui_runs += 1,
                _ => {}
            }
            if !entry.certificate.ephemeral_key {
                pinned_runs += 1;
            }

            let b = &entry.certificate.bundle;
            match b.decision {
                GateDecision::AutoApprove => metrics.auto_approve_count += 1,
                GateDecision::HumanEvidenceReview => metrics.human_review_count += 1,
                GateDecision::Block => metrics.block_count += 1,
            }

            let mut run_surviving = 0usize;
            if let Some(ref ap) = b.autopoison {
                autopoison_runs += 1;
                if ap.sandbox_backend == "docker_hardened_no_net"
                    || ap.sandbox_backend == "void_win32_job_object"
                {
                    strong_sandbox_runs += 1;
                }
                metrics.total_poisons_executed += ap.total_poisons_executed;
                metrics.total_poisons_killed += ap.poisons_killed;
                metrics.total_poisons_survived += ap.poisons_survived;
                metrics.total_stillborn_compile_errors += ap.poisons_compile_error;
                metrics.total_timed_out += ap.poisons_timed_out;
                metrics.surviving_poisons_caught += ap.poisons_survived;
                run_surviving = ap.poisons_survived;
            }

            metrics.framing_biases_caught += b.framing_biases_stripped;
            let mut run_findings = 0usize;
            for f in &b.findings {
                run_findings += 1;
                match f.category.as_str() {
                    "silent_failure" | "weak_test_oracle" | "reward_hacking" | "stub_leakage" => {
                        metrics.oracle_or_silent_failure_catches += 1;
                    }
                    "security_secrets" | "security_injection" | "security_rce" | "security_tls"
                    | "security_crypto" | "supply_chain" | "formal_vacuity" => {
                        metrics.security_or_secret_catches += 1;
                    }
                    _ => {}
                }
            }

            let repo_entry = per_repo
                .entry(b.target_name.to_ascii_lowercase())
                .or_insert_with(|| DogfoodRepoSummary {
                    repo: b.target_name.clone(),
                    runs: 0,
                    latest_decision: b.decision.as_str().to_string(),
                    latest_trust_score: b.trust_score,
                    latest_kill_rate_pct: b.autopoison.as_ref().map(|a| a.kill_rate_percent()),
                    surviving_poisons_caught: 0,
                    findings_caught: 0,
                });
            repo_entry.runs += 1;
            repo_entry.latest_decision = b.decision.as_str().to_string();
            repo_entry.latest_trust_score = b.trust_score;
            repo_entry.latest_kill_rate_pct = b.autopoison.as_ref().map(|a| a.kill_rate_percent());
            repo_entry.surviving_poisons_caught += run_surviving;
            repo_entry.findings_caught += run_findings;
        }

        metrics.unique_repos_verified = per_repo.len();
        metrics.repos = per_repo.into_values().collect();
        metrics.real_catches_total = metrics.surviving_poisons_caught
            + metrics.oracle_or_silent_failure_catches
            + metrics.security_or_secret_catches
            + metrics.framing_biases_caught;

        let effective = metrics.total_poisons_killed + metrics.total_poisons_survived;
        if effective > 0 {
            metrics.true_assertion_kill_rate_pct =
                ((metrics.total_poisons_killed as f64 / effective as f64) * 1000.0).round() / 10.0;
        }
        if metrics.total_poisons_executed > 0 {
            metrics.ast_stillborn_rate_pct = ((metrics.total_stillborn_compile_errors as f64
                / metrics.total_poisons_executed as f64)
                * 1000.0)
                .round()
                / 10.0;
        }
        if metrics.real_runs_total > 0 {
            metrics.pinned_cert_ratio_pct =
                ((pinned_runs as f64 / metrics.real_runs_total as f64) * 1000.0).round() / 10.0;
        }
        if autopoison_runs > 0 {
            metrics.strong_sandbox_ratio_pct =
                ((strong_sandbox_runs as f64 / autopoison_runs as f64) * 1000.0).round() / 10.0;
        }

        metrics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verigate_core::{
        generate_keypair_hex, sign_certificate, AutopoisonMetrics, RiskTier, VerificationBundle,
        PRODUCT_NAME, SCHEMA_VERSION, TOOL_VERSION,
    };

    fn make_cert(
        target: &str,
        killed: usize,
        survived: usize,
        compile_err: usize,
        pinned: bool,
    ) -> SignedVerificationCertificate {
        let now = chrono::Utc::now();
        let bundle = VerificationBundle {
            schema_version: SCHEMA_VERSION.to_string(),
            product_name: PRODUCT_NAME.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            bundle_id: "CS-METRIC-TEST".to_string(),
            nonce: "nonce".to_string(),
            timestamp_utc: now.to_rfc3339(),
            expires_at_utc: (now + chrono::Duration::hours(24)).to_rfc3339(),
            target_name: target.to_string(),
            target_sha256: "abc".to_string(),
            git_commit_sha: None,
            risk_tier: RiskTier::Tier2FullStack,
            risk_reasons: vec![],
            decision: if survived > 0 {
                GateDecision::Block
            } else {
                GateDecision::HumanEvidenceReview
            },
            trust_score: if survived > 0 { 40 } else { 100 },
            decision_reasons: vec![],
            framing_biases_stripped: 1,
            findings: vec![],
            autopoison: Some(AutopoisonMetrics {
                baseline_passed: true,
                baseline_duration_ms: 100,
                test_tamper_detected: false,
                tampered_files: vec![],
                total_poisons_generated: killed + survived + compile_err,
                total_poisons_executed: killed + survived + compile_err,
                poisons_killed: killed,
                poisons_survived: survived,
                poisons_timed_out: 0,
                poisons_compile_error: compile_err,
                kill_rate_bps: 7500,
                critical_survivors: survived,
                authz_poisons_executed: 0,
                authz_poisons_killed: 0,
                financial_poisons_executed: 0,
                financial_poisons_killed: 0,
                error_poisons_executed: 0,
                error_poisons_killed: 0,
                tautological_oracle_suspected: survived > 0,
                sandbox_backend: "void_win32_job_object".to_string(),
                isolation_grade: "BOUNDED_WIN32_JOB_OBJECT".to_string(),
                stripped_secret_entries: 0,
                poison_ledger: vec![],
            }),
            oracle: None,
            claim_dag: vec![],
            evidence_artifacts: vec![],
            upstream_attestations: vec![],
            escalations: vec![],
        };
        if pinned {
            let (priv_k, _) = generate_keypair_hex();
            sign_certificate(bundle, Some(&priv_k)).unwrap()
        } else {
            sign_certificate(bundle, None).unwrap()
        }
    }

    #[test]
    fn dogfood_metrics_separates_incident_lab_and_computes_exact_stillborn_and_kill_rates() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = RunLedger::new(dir.path().join("ledger.jsonl"));
        ledger
            .append("mcp", &make_cert("repo-a", 6, 2, 2, true))
            .unwrap();
        ledger
            .append("incident_lab", &make_cert("synthetic-inc", 10, 0, 0, false))
            .unwrap();

        let m = ledger.compute_metrics();
        assert_eq!(m.real_runs_total, 1);
        assert_eq!(m.mcp_runs, 1);
        assert_eq!(m.incident_lab_runs, 1);
        assert_eq!(m.unique_repos_verified, 1);
        assert_eq!(m.surviving_poisons_caught, 2);
        assert_eq!(m.framing_biases_caught, 1);
        assert_eq!(m.true_assertion_kill_rate_pct, 75.0);
        assert_eq!(m.ast_stillborn_rate_pct, 20.0);
        assert_eq!(m.pinned_cert_ratio_pct, 100.0);
        assert_eq!(m.strong_sandbox_ratio_pct, 100.0);
    }

    #[test]
    fn approvals_jsonl_atomic_rotation_preserves_newest_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = RunLedger::new(dir.path().join("ledger.jsonl"));
        let app_path = ledger.approvals_path();
        let mut raw = String::new();
        for i in 0..10 {
            raw.push_str(&format!("{{\"idx\":{i}}}\n"));
        }
        fs::write(&app_path, raw).unwrap();

        RunLedger::rotate_jsonl_locked(&app_path, 4).unwrap();
        let kept: Vec<String> = fs::read_to_string(&app_path)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        assert_eq!(kept.len(), 4);
        assert_eq!(kept[0], "{\"idx\":6}");
        assert_eq!(kept[3], "{\"idx\":9}");
    }

    #[test]
    fn bounded_jsonl_reader_drains_oversized_lines_without_corrupting_next_entry() {
        let payload = format!(
            "{{\"ok\":1}}\n{}\n{{\"ok\":2}}\r\n",
            "A".repeat(1024)
        );
        let mut cursor = std::io::Cursor::new(payload.into_bytes());
        assert_eq!(
            read_bounded_jsonl_line(&mut cursor, 128).unwrap(),
            Some(Some("{\"ok\":1}".to_string()))
        );
        // Oversized line (> 128 bytes) returns Some(None) and drains cleanly up to '\n'
        assert_eq!(read_bounded_jsonl_line(&mut cursor, 128).unwrap(), Some(None));
        // Subsequent valid line is read intact without tail-byte corruption
        assert_eq!(
            read_bounded_jsonl_line(&mut cursor, 128).unwrap(),
            Some(Some("{\"ok\":2}".to_string()))
        );
        assert_eq!(read_bounded_jsonl_line(&mut cursor, 128).unwrap(), None);
    }
}
