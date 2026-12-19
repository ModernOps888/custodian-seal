//! Custodian Seal Cryptographic Verification Certificate Engine (Ed25519 + SHA-256 + SARIF + Markdown).
//!
//! Security hardening (fixes CRIT-03, CRIT-12, HIGH-11, MED-02, M6):
//! - Envelope binding: Ed25519 signature binds `(SIGN_DOMAIN, algorithm, ephemeral_key, public_key_hex, bundle_sha256)`
//! - Fail-closed trust anchor: `verify_certificate` REQUIRES pinned trusted public keys by default
//!   (defeating self-signed certificate forgery!) and rejects `ephemeral_key: true` unless explicitly allowed
//! - Expiry (`expires_at_utc`) + schema version + optional `expected_target_sha256` verification
//! - Safe UTF-8 `prefix_chars` slicing, sanitized `f.file`, escaped Markdown cells, SARIF 2.1.0 `rules`

use crate::types::{
    escape_markdown_cell, prefix_chars, sanitize_terminal, ObligationStatus, VerificationBundle,
    PRODUCT_NAME, SCHEMA_VERSION, TOOL_VERSION,
};
use anyhow::{anyhow, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use zeroize::Zeroizing;

const SIGN_DOMAIN: &[u8] = b"CUSTODIAN-SEAL-CERT-V2\n";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedVerificationCertificate {
    pub bundle: VerificationBundle,
    pub bundle_sha256: String,
    pub signature_algorithm: String,
    pub public_key_hex: String,
    pub signature_hex: String,
    pub ephemeral_key: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyPolicy {
    /// Required pinned Ed25519 public key(s) in hex. Empty list FAILS CLOSED unless
    /// `allow_unpinned_self_signed` is explicitly enabled for local debug inspection.
    pub trusted_public_keys: Vec<String>,
    pub allow_ephemeral_unsafe: bool,
    pub allow_unpinned_self_signed: bool,
    pub expected_target_sha256: Option<String>,
    pub enforce_expiry: bool,
}

impl VerifyPolicy {
    pub fn strict_pinned(trusted_public_keys: Vec<String>) -> Self {
        Self {
            trusted_public_keys,
            allow_ephemeral_unsafe: false,
            allow_unpinned_self_signed: false,
            expected_target_sha256: None,
            enforce_expiry: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateVerification {
    pub valid: bool,
    pub digest_matches: bool,
    pub signature_valid: bool,
    pub key_trusted: bool,
    pub not_expired: bool,
    pub expected_sha256: String,
    pub recorded_sha256: String,
    pub reason: String,
}

pub fn generate_keypair_hex() -> (Zeroizing<String>, String) {
    let mut secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let priv_hex = Zeroizing::new(hex::encode(*secret));
    (priv_hex, pub_hex)
}

pub fn compute_bundle_sha256(bundle: &VerificationBundle) -> Result<String> {
    let canonical = serde_json::to_vec(bundle)?;
    let mut hasher = Sha256::new();
    hasher.update(SIGN_DOMAIN);
    hasher.update((canonical.len() as u64).to_le_bytes());
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

fn build_envelope_signing_bytes(
    signature_algorithm: &str,
    ephemeral_key: bool,
    public_key_hex: &str,
    bundle_sha256: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGN_DOMAIN.len() + 160);
    msg.extend_from_slice(SIGN_DOMAIN);
    for field in [
        signature_algorithm,
        if ephemeral_key { "ephemeral" } else { "pinned" },
        public_key_hex,
        bundle_sha256,
    ] {
        msg.extend_from_slice(&(field.len() as u64).to_le_bytes());
        msg.extend_from_slice(field.as_bytes());
    }
    msg
}

pub fn sign_certificate(
    bundle: VerificationBundle,
    signing_key_hex: Option<&str>,
) -> Result<SignedVerificationCertificate> {
    let ephemeral = signing_key_hex.is_none();
    sign_certificate_with_mode(bundle, signing_key_hex, ephemeral)
}

/// Signs a verification bundle with explicit `ephemeral_key` provenance flag (fixes CRIT-05:
/// ephemeral HTTP session keys are NEVER falsely stamped `"pinned"`!).
pub fn sign_certificate_with_mode(
    bundle: VerificationBundle,
    signing_key_hex: Option<&str>,
    force_ephemeral: bool,
) -> Result<SignedVerificationCertificate> {
    let bundle_sha256 = compute_bundle_sha256(&bundle)?;

    let (signing_key, ephemeral_key) = match signing_key_hex {
        Some(hex_str) => {
            let decoded = Zeroizing::new(
                hex::decode(hex_str.trim())
                    .map_err(|e| anyhow!("invalid Ed25519 signing key hex: {e}"))?,
            );
            if decoded.len() != 32 {
                return Err(anyhow!(
                    "Ed25519 signing key must be 32 bytes (64 hex chars), got {}",
                    decoded.len()
                ));
            }
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            key_bytes.copy_from_slice(&decoded);
            (SigningKey::from_bytes(&key_bytes), force_ephemeral)
        }
        None => {
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *key_bytes);
            (SigningKey::from_bytes(&key_bytes), true)
        }
    };

    let signature_algorithm = "Ed25519".to_string();
    let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let msg = build_envelope_signing_bytes(
        &signature_algorithm,
        ephemeral_key,
        &public_key_hex,
        &bundle_sha256,
    );
    let sig: Signature = signing_key.sign(&msg);

    Ok(SignedVerificationCertificate {
        bundle,
        bundle_sha256,
        signature_algorithm,
        public_key_hex,
        signature_hex: hex::encode(sig.to_bytes()),
        ephemeral_key,
    })
}

/// Derives the 64-char hex Ed25519 verifying public key from a 64-char hex private signing key.
pub fn derive_public_key_hex(signing_key_hex: &str) -> Result<String> {
    let decoded = Zeroizing::new(
        hex::decode(signing_key_hex.trim())
            .map_err(|e| anyhow!("invalid Ed25519 signing key hex: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(anyhow!(
            "Ed25519 signing key must be 32 bytes (64 hex chars), got {}",
            decoded.len()
        ));
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&decoded);
    let sk = SigningKey::from_bytes(&key_bytes);
    Ok(hex::encode(sk.verifying_key().to_bytes()))
}

pub fn verify_certificate(
    cert: &SignedVerificationCertificate,
    policy: &VerifyPolicy,
) -> CertificateVerification {
    let fail = |reason: String,
                digest_matches: bool,
                signature_valid: bool,
                key_trusted: bool,
                not_expired: bool,
                expected_sha256: String| CertificateVerification {
        valid: false,
        digest_matches,
        signature_valid,
        key_trusted,
        not_expired,
        expected_sha256,
        recorded_sha256: cert.bundle_sha256.clone(),
        reason,
    };

    let expected_sha256 = match compute_bundle_sha256(&cert.bundle) {
        Ok(d) => d,
        Err(e) => {
            return fail(
                format!("Failed to serialize bundle: {e}"),
                false,
                false,
                false,
                false,
                String::new(),
            );
        }
    };

    let digest_matches = expected_sha256 == cert.bundle_sha256;

    if cert.signature_algorithm != "Ed25519" {
        return fail(
            format!(
                "UNSUPPORTED_ALGORITHM: expected Ed25519, got {}",
                sanitize_terminal(&cert.signature_algorithm)
            ),
            digest_matches,
            false,
            false,
            true,
            expected_sha256,
        );
    }

    if cert.bundle.schema_version != SCHEMA_VERSION {
        return fail(
            format!(
                "UNSUPPORTED_SCHEMA: expected {}, got {}",
                SCHEMA_VERSION,
                sanitize_terminal(&cert.bundle.schema_version)
            ),
            digest_matches,
            false,
            false,
            true,
            expected_sha256,
        );
    }

    let not_expired = if policy.enforce_expiry {
        let now = chrono::Utc::now();
        let issued_ok = chrono::DateTime::parse_from_rfc3339(&cert.bundle.timestamp_utc)
            .map(|t| t.with_timezone(&chrono::Utc))
            .ok();
        let exp_ok = chrono::DateTime::parse_from_rfc3339(&cert.bundle.expires_at_utc)
            .map(|t| t.with_timezone(&chrono::Utc))
            .ok();
        match (issued_ok, exp_ok) {
            (Some(issued), Some(exp)) => {
                issued <= now + chrono::Duration::minutes(5)
                    && issued < exp
                    && (exp - issued) <= chrono::Duration::days(30)
                    && exp >= now
            }
            _ => false,
        }
    } else {
        true
    };

    let key_trusted = if !policy.trusted_public_keys.is_empty() {
        let cert_pk_lower = cert.public_key_hex.trim().to_ascii_lowercase();
        policy
            .trusted_public_keys
            .iter()
            .any(|k| k.trim().to_ascii_lowercase() == cert_pk_lower)
    } else {
        policy.allow_unpinned_self_signed
    };

    let pk_bytes = match hex::decode(&cert.public_key_hex) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return fail(
                "Malformed Ed25519 public key".to_string(),
                digest_matches,
                false,
                false,
                not_expired,
                expected_sha256,
            );
        }
    };

    let sig_bytes = match hex::decode(&cert.signature_hex) {
        Ok(b) if b.len() == 64 => {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return fail(
                "Malformed Ed25519 signature".to_string(),
                digest_matches,
                false,
                key_trusted,
                not_expired,
                expected_sha256,
            );
        }
    };

    let vk = match VerifyingKey::from_bytes(&pk_bytes) {
        Ok(k) => k,
        Err(e) => {
            return fail(
                format!("Invalid Ed25519 public key: {e}"),
                digest_matches,
                false,
                false,
                not_expired,
                expected_sha256,
            );
        }
    };

    let sig = Signature::from_bytes(&sig_bytes);
    let msg = build_envelope_signing_bytes(
        &cert.signature_algorithm,
        cert.ephemeral_key,
        &cert.public_key_hex,
        &expected_sha256,
    );
    let signature_valid = vk.verify_strict(&msg, &sig).is_ok();

    if !digest_matches {
        return fail(
            "TAMPERED: Bundle content digest does not match attested bundle_sha256.".to_string(),
            false,
            signature_valid,
            key_trusted,
            not_expired,
            expected_sha256,
        );
    }
    if !signature_valid {
        return fail(
            "INVALID_SIGNATURE: Ed25519 envelope signature failed strict verification.".to_string(),
            true,
            false,
            key_trusted,
            not_expired,
            expected_sha256,
        );
    }
    if cert.ephemeral_key && !policy.allow_ephemeral_unsafe {
        return fail(
            "UNTRUSTED_EPHEMERAL_KEY: Certificate signed with ephemeral non-pinned key."
                .to_string(),
            true,
            true,
            false,
            not_expired,
            expected_sha256,
        );
    }
    if !key_trusted {
        return fail(
            "UNTRUSTED_KEY: Public key is not in the pinned trusted key set (self-signed forgery rejected).".to_string(),
            true,
            true,
            false,
            not_expired,
            expected_sha256,
        );
    }
    if !not_expired {
        return fail(
            "EXPIRED: Certificate expires_at_utc has passed or is invalid.".to_string(),
            true,
            true,
            true,
            false,
            expected_sha256,
        );
    }
    if let Some(ref expected_target) = policy.expected_target_sha256 {
        if cert.bundle.target_sha256 != *expected_target {
            return fail(
                "TARGET_MISMATCH: Certificate target_sha256 does not match repository digest (replay blocked).".to_string(),
                true,
                true,
                true,
                true,
                expected_sha256,
            );
        }
    }

    CertificateVerification {
        valid: true,
        digest_matches: true,
        signature_valid: true,
        key_trusted: true,
        not_expired: true,
        expected_sha256,
        recorded_sha256: cert.bundle_sha256.clone(),
        reason: "VERIFIED: Pinned Ed25519 signature, bundle SHA-256 digest, and freshness are cryptographically intact.".to_string(),
    }
}

fn sarif_uri(path: &str) -> Option<String> {
    let p = path.replace('\\', "/");
    if p.is_empty() || p == "." || p.starts_with('<') || p.contains(":/") || p.starts_with('/') {
        return None;
    }
    let mut encoded = String::with_capacity(p.len());
    for b in p.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'/' => {
                encoded.push(b as char);
            }
            _ => {
                let _ = write!(encoded, "%{b:02X}");
            }
        }
    }
    Some(encoded)
}

/// Renders SARIF 2.1.0 with `tool.driver.rules` and sanitized repo-relative URIs.
pub fn render_sarif(cert: &SignedVerificationCertificate) -> serde_json::Value {
    let mut rules_map: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for f in &cert.bundle.findings {
        rules_map
            .entry(f.rule_id.clone())
            .or_insert((f.category.as_str(), f.remediation.as_str()));
    }

    let rules: Vec<serde_json::Value> = rules_map
        .into_iter()
        .map(|(id, (cat, rem))| {
            serde_json::json!({
                "id": id,
                "name": cat,
                "shortDescription": { "text": format!("Custodian Seal rule {id} ({cat})") },
                "help": { "text": sanitize_terminal(rem) }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = cert
        .bundle
        .findings
        .iter()
        .map(|f| {
            let mut item = serde_json::json!({
                "ruleId": f.rule_id,
                "level": f.severity.as_sarif_level(),
                "message": {
                    "text": format!(
                        "{} | Evidence: {} | Fix: {}",
                        sanitize_terminal(&f.message),
                        sanitize_terminal(&f.evidence),
                        sanitize_terminal(&f.remediation)
                    )
                }
            });
            if let Some(uri) = sarif_uri(&f.file) {
                item["locations"] = serde_json::json!([{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": f.line.max(1) }
                    }
                }]);
            } else {
                item["locations"] = serde_json::json!([{
                    "logicalLocations": [{
                        "name": cert.bundle.target_name,
                        "kind": "module"
                    }]
                }]);
            }
            item
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": PRODUCT_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/ModernOps888/custodian-seal",
                    "rules": rules
                }
            },
            "properties": {
                "bundle_id": cert.bundle.bundle_id,
                "bundle_sha256": cert.bundle_sha256,
                "decision": cert.bundle.decision.as_str(),
                "trust_score": cert.bundle.trust_score,
                "risk_tier": cert.bundle.risk_tier.label(),
                "ephemeral_key": cert.ephemeral_key,
                "ed25519_public_key": cert.public_key_hex,
                "ed25519_signature": cert.signature_hex
            },
            "results": results
        }]
    })
}

/// Renders a 60-second human review Markdown Evidence Packet with escaped cells.
pub fn render_markdown_evidence_packet(cert: &SignedVerificationCertificate) -> String {
    let b = &cert.bundle;
    let mut md = String::new();
    let _ = writeln!(md, "# {PRODUCT_NAME} — Proof-Carrying Evidence Packet\n");
    let _ = writeln!(
        md,
        "- **Decision:** `{}` | **Trust Index:** `{}/100` | **Risk Tier:** `{}`",
        b.decision.as_str(),
        b.trust_score,
        b.risk_tier.label()
    );
    let _ = writeln!(
        md,
        "- **Target:** `{}` | **Digest:** `{}`",
        escape_markdown_cell(&b.target_name),
        prefix_chars(&b.target_sha256, 16)
    );
    let _ = writeln!(
        md,
        "- **Seal:** `Ed25519` ({}) | Bundle `{}` | Sig `{}...` | Expires `{}`",
        if cert.ephemeral_key {
            "ephemeral"
        } else {
            "pinned"
        },
        prefix_chars(&cert.bundle_sha256, 16),
        prefix_chars(&cert.signature_hex, 16),
        escape_markdown_cell(&b.expires_at_utc)
    );
    if b.framing_biases_stripped > 0 {
        let _ = writeln!(
            md,
            "- **Framing Sanitizer:** Stripped **{}** untrusted bias/Unicode smuggling attempt(s)",
            b.framing_biases_stripped
        );
    }

    let _ = writeln!(md, "\n## Gate Rationale");
    for r in &b.decision_reasons {
        let _ = writeln!(md, "- {}", escape_markdown_cell(r));
    }

    if let Some(ap) = &b.autopoison {
        let _ = writeln!(md, "\n## Polyglot Code & Oracle Autopoisoning");
        let _ = writeln!(
            md,
            "| Metric | Value |\n| :--- | :--- |\n| Sandbox Backend | `{}` |\n| Baseline Tests | `{}` ({} ms) |\n| Test Tampering | `{}` |\n| Poisons Executed | `{}` (`{}` killed / `{}` survived / `{}` timeout / `{}` compile-err) |\n| **Poison Kill Rate** | **{:.1}%** (Critical Survivors: `{}`) |\n| Tautological Oracle Suspected | `{}` |",
            escape_markdown_cell(&ap.sandbox_backend),
            if ap.baseline_passed { "PASS" } else { "FAIL" },
            ap.baseline_duration_ms,
            if ap.test_tamper_detected { "DETECTED" } else { "NONE" },
            ap.total_poisons_executed,
            ap.poisons_killed,
            ap.poisons_survived,
            ap.poisons_timed_out,
            ap.poisons_compile_error,
            ap.kill_rate_percent(),
            ap.critical_survivors,
            ap.tautological_oracle_suspected
        );
    }

    if !b.claim_dag.is_empty() {
        let _ = writeln!(md, "\n## Claim → Obligation → Evidence DAG");
        let _ = writeln!(
            md,
            "| Claim | Obligation | Status | Evidence / Counterexample |"
        );
        let _ = writeln!(md, "| :--- | :--- | :--- | :--- |");
        for c in &b.claim_dag {
            for o in &c.obligations {
                let st = match o.status {
                    ObligationStatus::Verified => "VERIFIED",
                    ObligationStatus::Falsified => "FALSIFIED",
                    ObligationStatus::Unverified => "UNVERIFIED",
                };
                let ev = o
                    .counterexample
                    .as_deref()
                    .or(o.evidence_ref.as_deref())
                    .unwrap_or("—");
                let _ = writeln!(
                    md,
                    "| `{}` {} | `{}` {} | **{}** | {} |",
                    escape_markdown_cell(&c.claim_id),
                    escape_markdown_cell(&c.statement),
                    escape_markdown_cell(&o.obligation_id),
                    escape_markdown_cell(&o.description),
                    st,
                    escape_markdown_cell(ev)
                );
            }
        }
    }

    if !b.findings.is_empty() {
        let _ = writeln!(md, "\n## Actionable Findings ({})", b.findings.len());
        for f in &b.findings {
            let _ = writeln!(
                md,
                "- **[{}]** `{}` (`{}:{}`): {} — *Fix:* {}",
                f.severity.badge(),
                escape_markdown_cell(&f.rule_id),
                escape_markdown_cell(&f.file),
                f.line,
                escape_markdown_cell(&f.message),
                escape_markdown_cell(&f.remediation)
            );
        }
    }

    md
}

pub fn render_text_summary(cert: &SignedVerificationCertificate) -> String {
    let b = &cert.bundle;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "========================================================================"
    );
    let _ = writeln!(
        out,
        "  {} — PROOF-CARRYING VERIFICATION CERTIFICATE  |  v{}",
        PRODUCT_NAME.to_ascii_uppercase(),
        b.tool_version
    );
    let _ = writeln!(
        out,
        "========================================================================"
    );
    let _ = writeln!(out, "  Target     : {}", sanitize_terminal(&b.target_name));
    let _ = writeln!(out, "  Risk Tier  : {}", b.risk_tier.label());
    let _ = writeln!(
        out,
        "  Decision   : {}  (Trust Index: {}/100)",
        b.decision.as_str(),
        b.trust_score
    );
    let _ = writeln!(
        out,
        "  Bundle SHA : {}",
        sanitize_terminal(&cert.bundle_sha256)
    );
    let _ = writeln!(
        out,
        "  Ed25519 Sig: {}... (ephemeral={})",
        prefix_chars(&sanitize_terminal(&cert.signature_hex), 24),
        cert.ephemeral_key
    );

    if let Some(ap) = &b.autopoison {
        let _ = writeln!(
            out,
            "\n  AUTOPOISONING ORACLE AUDIT [sandbox={}]:",
            sanitize_terminal(&ap.sandbox_backend)
        );
        let _ = writeln!(
            out,
            "    Baseline       : {} ({} ms) | Test Tamper: {}",
            if ap.baseline_passed { "PASS" } else { "FAIL" },
            ap.baseline_duration_ms,
            ap.test_tamper_detected
        );
        let _ = writeln!(
            out,
            "    Kill Rate      : {:.1}% ({} killed / {} survived / {} executed; {} critical survivors)",
            ap.kill_rate_percent(),
            ap.poisons_killed,
            ap.poisons_survived,
            ap.total_poisons_executed,
            ap.critical_survivors
        );
        if ap.tautological_oracle_suspected {
            let _ = writeln!(
                out,
                "    WARNING        : TAUTOLOGICAL TEST ORACLE DETECTED (green tests failed to kill injected sleeper bugs)"
            );
        }
    }

    if let Some(om) = &b.oracle {
        let _ = writeln!(
            out,
            "\n  SPEC-BLIND ORACLE & OBLIGATION COVERAGE:\n    Obligation Coverage: {:.1}% | Missing: [{}] | Tautology Warnings: {}",
            om.obligation_coverage_percent(),
            sanitize_terminal(&om.missing_obligations.join(", ")),
            om.tautology_warnings
        );
    }

    if !b.decision_reasons.is_empty() {
        let _ = writeln!(out, "\n  GATE RATIONALE:");
        for r in &b.decision_reasons {
            let _ = writeln!(out, "    - {}", sanitize_terminal(r));
        }
    }

    if !b.findings.is_empty() {
        let _ = writeln!(out, "\n  FINDINGS ({}):", b.findings.len());
        for f in b.findings.iter().take(20) {
            let _ = writeln!(
                out,
                "    [{}] {} ({}:{}) - {}",
                f.severity.badge(),
                sanitize_terminal(&f.rule_id),
                sanitize_terminal(&f.file),
                f.line,
                sanitize_terminal(&f.message)
            );
        }
        if b.findings.len() > 20 {
            let _ = writeln!(out, "    ... and {} more finding(s)", b.findings.len() - 20);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GateDecision, RiskTier};

    fn sample_bundle() -> VerificationBundle {
        let now = chrono::Utc::now();
        VerificationBundle {
            schema_version: SCHEMA_VERSION.to_string(),
            product_name: PRODUCT_NAME.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            bundle_id: "CS-TEST-1".to_string(),
            nonce: uuid::Uuid::new_v4().to_string(),
            timestamp_utc: now.to_rfc3339(),
            expires_at_utc: (now + chrono::Duration::hours(24)).to_rfc3339(),
            target_name: "sample".to_string(),
            target_sha256: "abc123".to_string(),
            git_commit_sha: None,
            risk_tier: RiskTier::Tier3SecurityStateful,
            risk_reasons: vec!["authz".to_string()],
            decision: GateDecision::Block,
            trust_score: 25,
            decision_reasons: vec!["Critical sleeper poison survived".to_string()],
            framing_biases_stripped: 2,
            findings: vec![],
            autopoison: None,
            oracle: None,
            claim_dag: vec![],
            evidence_artifacts: vec![],
            upstream_attestations: vec![],
            escalations: vec![],
        }
    }

    #[test]
    fn pinned_key_rejects_self_signed_forgery_and_envelope_tamper() {
        let (ci_priv, ci_pub) = generate_keypair_hex();
        let (rogue_priv, _rogue_pub) = generate_keypair_hex();
        let policy = VerifyPolicy::strict_pinned(vec![ci_pub]);

        let mut valid_cert = sign_certificate(sample_bundle(), Some(&ci_priv)).unwrap();
        assert!(verify_certificate(&valid_cert, &policy).valid);

        // 1. Tamper bundle decision -> rejected
        valid_cert.bundle.decision = GateDecision::AutoApprove;
        assert!(!verify_certificate(&valid_cert, &policy).valid);

        // 2. Attacker re-signs modified AUTO_APPROVE bundle with rogue keypair -> MUST BE REJECTED
        let mut forged_bundle = sample_bundle();
        forged_bundle.decision = GateDecision::AutoApprove;
        let forged_cert = sign_certificate(forged_bundle, Some(&rogue_priv)).unwrap();
        let check = verify_certificate(&forged_cert, &policy);
        assert!(!check.valid);
        assert!(!check.key_trusted);

        // 3. Ephemeral cert with flipped `ephemeral_key = false` -> signature envelope breaks!
        let mut eph_cert = sign_certificate(sample_bundle(), None).unwrap();
        eph_cert.ephemeral_key = false;
        let eph_check = verify_certificate(
            &eph_cert,
            &VerifyPolicy {
                allow_unpinned_self_signed: true,
                allow_ephemeral_unsafe: true,
                enforce_expiry: true,
                ..VerifyPolicy::default()
            },
        );
        assert!(!eph_check.valid);
        assert!(!eph_check.signature_valid);
    }

    #[test]
    fn multibyte_utf8_in_tampered_cert_never_panics() {
        let mut cert = sign_certificate(sample_bundle(), None).unwrap();
        cert.bundle_sha256 = "🔒🔒🔒🔒🔒🔒🔒🔒".to_string();
        cert.signature_hex = "🔒🔒🔒🔒🔒🔒🔒🔒".to_string();
        let _ = render_markdown_evidence_packet(&cert);
        let _ = render_text_summary(&cert);
    }
}
