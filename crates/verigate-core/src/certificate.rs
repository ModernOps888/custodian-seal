//! Custodian Seal Cryptographic Verification Certificate Engine (Ed25519 + SHA-256 + SARIF + Markdown).
//!
//! Security hardening (fixes CRIT-03, CRIT-12, HIGH-11, MED-02, M6):
//! - Envelope binding: Ed25519 signature binds `(SIGN_DOMAIN, algorithm, ephemeral_key, public_key_hex, bundle_sha256)`
//! - Fail-closed trust anchor: `verify_certificate` REQUIRES pinned trusted public keys by default
//!   (defeating self-signed certificate forgery!) and rejects `ephemeral_key: true` unless explicitly allowed
//! - Expiry (`expires_at_utc`) + schema version + optional `expected_target_sha256` verification
//! - Safe UTF-8 `prefix_chars` slicing, sanitized `f.file`, escaped Markdown cells, SARIF 2.1.0 `rules`

use crate::types::{
    escape_markdown_cell, prefix_chars, sanitize_terminal, GateDecision, HumanApprovalAttestation,
    HumanReviewDecision, ObligationStatus, VerificationBundle, PRODUCT_NAME, SCHEMA_VERSION,
    TOOL_VERSION,
};
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use zeroize::Zeroizing;

const SIGN_DOMAIN: &[u8] = b"CUSTODIAN-SEAL-CERT-V2\n";
const APPROVAL_SIGN_DOMAIN: &[u8] = b"CUSTODIAN-SEAL-APPROVAL-V1\n";
pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const DSSE_IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
pub const CUSTODIAN_IN_TOTO_PREDICATE_TYPE: &str = "https://custodian-seal.dev/verification/v1";
pub const CUSTODIAN_HUMAN_APPROVAL_PREDICATE_TYPE: &str =
    "https://custodian-seal.dev/human-approval/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoApprovalStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: HumanApprovalAttestation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: VerificationBundle,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// Industry-standard DSSE (Dead Simple Signing Envelope) wrapping an in-toto Statement v1
/// for direct interoperability with Sigstore, SLSA, OPA, and Kyverno policy engines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// Exact DSSE v1 Pre-Authentication Encoding (PAE):
/// `DSSEv1 <LEN(type)> <type> <LEN(body)> <body>`
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload_bytes.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload_bytes.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload_bytes);
    out
}

/// Alias for `dsse_pae` returning exact DSSEv1 PAE byte vector.
pub fn dsse_pae_bytes(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    dsse_pae(payload_type, payload_bytes)
}

fn gate_decision_snake(d: GateDecision) -> &'static str {
    match d {
        GateDecision::AutoApprove => "auto_approve",
        GateDecision::HumanEvidenceReview => "human_evidence_review",
        GateDecision::Block => "block",
    }
}

fn human_decision_snake(d: HumanReviewDecision) -> &'static str {
    match d {
        HumanReviewDecision::Approved => "approved",
        HumanReviewDecision::Rejected => "rejected",
    }
}

fn is_sha256_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Wraps a `VerificationBundle` in a standard `in-toto` Statement v1 and signs it using
/// DSSEv1 PAE + Ed25519 (pinned key recommended; ephemeral key only for local debugging).
pub fn sign_dsse_in_toto(
    bundle: &VerificationBundle,
    signing_key_hex: Option<&str>,
) -> Result<DsseEnvelope> {
    let ephemeral = signing_key_hex.is_none();
    sign_dsse_in_toto_with_mode(bundle, signing_key_hex, ephemeral)
}

/// Wraps a `VerificationBundle` in a standard `in-toto` Statement v1 with explicit
/// `"ephemeral_key"` provenance embedded in the signed predicate.
pub fn sign_dsse_in_toto_with_mode(
    bundle: &VerificationBundle,
    signing_key_hex: Option<&str>,
    force_ephemeral: bool,
) -> Result<DsseEnvelope> {
    let ephemeral = signing_key_hex.is_none() || force_ephemeral;
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_string(), bundle.target_sha256.clone());
    let statement = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE.to_string(),
        subject: vec![InTotoSubject {
            name: bundle.target_name.clone(),
            digest,
        }],
        predicate_type: CUSTODIAN_IN_TOTO_PREDICATE_TYPE.to_string(),
        predicate: bundle.clone(),
    };
    let mut stmt_val = serde_json::to_value(&statement)?;
    if let Some(pred_obj) = stmt_val.get_mut("predicate").and_then(|v| v.as_object_mut()) {
        pred_obj.insert("ephemeral_key".to_string(), serde_json::Value::Bool(ephemeral));
    }
    let payload_bytes = serde_json::to_vec(&stmt_val)?;

    let signing_key = match signing_key_hex {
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
            SigningKey::from_bytes(&key_bytes)
        }
        None => {
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *key_bytes);
            SigningKey::from_bytes(&key_bytes)
        }
    };

    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, &payload_bytes);
    let sig: Signature = signing_key.sign(&pae);

    Ok(DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: BASE64_STD.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: format!("ed25519:{pub_hex}"),
            sig: BASE64_STD.encode(sig.to_bytes()),
        }],
    })
}

/// Computes a deterministic domain-separated SHA-256 digest for a `HumanApprovalAttestation`.
pub fn compute_approval_sha256(approval: &HumanApprovalAttestation) -> Result<String> {
    let canonical = serde_json::to_vec(approval)?;
    let mut hasher = Sha256::new();
    hasher.update(APPROVAL_SIGN_DOMAIN);
    hasher.update((canonical.len() as u64).to_le_bytes());
    hasher.update(&canonical);
    Ok(hex::encode(hasher.finalize()))
}

fn verify_cert_before_human_signoff(cert: &SignedVerificationCertificate) -> Result<()> {
    let computed = compute_bundle_sha256(&cert.bundle)?;
    if computed != cert.bundle_sha256 {
        return Err(anyhow!(
            "TAMPERED_CERTIFICATE: Recomputed bundle SHA-256 ({computed}) does not match recorded bundle_sha256 ({})",
            sanitize_terminal(&cert.bundle_sha256)
        ));
    }
    let check = verify_certificate(
        cert,
        &VerifyPolicy {
            trusted_public_keys: vec![cert.public_key_hex.clone()],
            allow_ephemeral_unsafe: cert.ephemeral_key,
            allow_unpinned_self_signed: false,
            expected_target_sha256: None,
            enforce_expiry: true,
        },
    );
    if !check.valid {
        return Err(anyhow!(
            "INVALID_CERTIFICATE_SEAL: Refusing human sign-off on unverified or expired certificate ({})",
            check.reason
        ));
    }
    Ok(())
}

/// Constructs a human review attestation bound to an existing verification certificate.
///
/// Security invariants:
/// - Recomputes `bundle_sha256` and verifies the Ed25519 envelope signature & freshness BEFORE
///   allowing sign-off (defeats `CRITICAL-CS-01` tampered `BLOCK -> human_evidence_review` bypass).
/// - `GateDecision::Block` runs can NEVER be stamped `Approved`.
pub fn build_human_approval(
    cert: &SignedVerificationCertificate,
    reviewer: &str,
    decision: HumanReviewDecision,
    rationale: &str,
) -> Result<HumanApprovalAttestation> {
    verify_cert_before_human_signoff(cert)?;

    if cert.bundle.decision == GateDecision::Block && decision == HumanReviewDecision::Approved {
        return Err(anyhow!(
            "BLOCK_CANNOT_BE_APPROVED: Blocked verification runs cannot be human-approved; fix critical findings or surviving poisons and re-verify"
        ));
    }

    let clean_reviewer = sanitize_terminal(reviewer).trim().to_string();
    if clean_reviewer.is_empty() {
        return Err(anyhow!("reviewer name is required for human sign-off"));
    }
    if clean_reviewer.chars().count() > 128 {
        return Err(anyhow!("reviewer name exceeds 128 character limit"));
    }

    let clean_rationale = sanitize_terminal(rationale).trim().to_string();
    if clean_rationale.len() < 4 || clean_rationale.chars().count() < 4 {
        return Err(anyhow!(
            "review rationale must be at least 4 characters explaining the sign-off basis"
        ));
    }
    if clean_rationale.chars().count() > 2000 {
        return Err(anyhow!("review rationale exceeds 2000 character limit"));
    }
    if !is_sha256_hex_64(&cert.bundle_sha256) || !is_sha256_hex_64(&cert.bundle.target_sha256) {
        return Err(anyhow!(
            "certificate_sha256 and target_sha256 must be valid 64-character hex SHA-256 digests"
        ));
    }

    let now = chrono::Utc::now();
    let short_id = uuid::Uuid::new_v4().simple().to_string();
    Ok(HumanApprovalAttestation {
        schema_version: SCHEMA_VERSION.to_string(),
        approval_id: format!("CSA-{}", &short_id[..12].to_ascii_uppercase()),
        certificate_bundle_id: cert.bundle.bundle_id.clone(),
        certificate_sha256: cert.bundle_sha256.clone(),
        target_name: cert.bundle.target_name.clone(),
        target_sha256: cert.bundle.target_sha256.clone(),
        git_commit_sha: cert.bundle.git_commit_sha.clone(),
        risk_tier: cert.bundle.risk_tier,
        original_decision: cert.bundle.decision,
        reviewer: clean_reviewer,
        decision,
        rationale: clean_rationale,
        reviewed_at_utc: now.to_rfc3339(),
        expires_at_utc: (now + chrono::Duration::hours(24)).to_rfc3339(),
    })
}

/// Wraps a `HumanApprovalAttestation` in a standard `in-toto` Statement v1 binding BOTH the
/// repository `target_sha256` AND the cryptographically verified `certificate_sha256`, signed
/// with DSSEv1 PAE Ed25519.
pub fn sign_human_approval_dsse(
    cert: &SignedVerificationCertificate,
    approval: &HumanApprovalAttestation,
    signing_key_hex: Option<&str>,
) -> Result<DsseEnvelope> {
    let ephemeral = signing_key_hex.is_none();
    sign_human_approval_dsse_with_mode(cert, approval, signing_key_hex, ephemeral)
}

/// Signs a `HumanApprovalAttestation` DSSE envelope with explicit `"ephemeral_key"` provenance
/// after re-verifying the bound `SignedVerificationCertificate` (`CRITICAL-CS-01`).
pub fn sign_human_approval_dsse_with_mode(
    cert: &SignedVerificationCertificate,
    approval: &HumanApprovalAttestation,
    signing_key_hex: Option<&str>,
    force_ephemeral: bool,
) -> Result<DsseEnvelope> {
    verify_cert_before_human_signoff(cert)?;

    if approval.certificate_sha256 != cert.bundle_sha256
        || approval.certificate_bundle_id != cert.bundle.bundle_id
        || approval.target_sha256 != cert.bundle.target_sha256
        || approval.original_decision != cert.bundle.decision
    {
        return Err(anyhow!(
            "APPROVAL_BINDING_MISMATCH: HumanApprovalAttestation fields do not match the verified certificate"
        ));
    }
    if approval.original_decision == GateDecision::Block
        && approval.decision == HumanReviewDecision::Approved
    {
        return Err(anyhow!(
            "BLOCK_CANNOT_BE_APPROVED: Blocked verification runs cannot be human-approved"
        ));
    }
    if approval.reviewer.trim().is_empty() || approval.reviewer.trim().chars().count() > 128 {
        return Err(anyhow!("invalid reviewer field in HumanApprovalAttestation"));
    }
    if approval.rationale.trim().len() < 4
        || approval.rationale.trim().chars().count() < 4
        || approval.rationale.trim().chars().count() > 2000
    {
        return Err(anyhow!("invalid rationale length in HumanApprovalAttestation"));
    }
    if !is_sha256_hex_64(&approval.certificate_sha256) || !is_sha256_hex_64(&approval.target_sha256)
    {
        return Err(anyhow!(
            "certificate_sha256 and target_sha256 must be 64-character hex SHA-256 digests"
        ));
    }

    let ephemeral = signing_key_hex.is_none() || force_ephemeral;
    let mut repo_digest = BTreeMap::new();
    repo_digest.insert("sha256".to_string(), approval.target_sha256.clone());
    if let Some(ref commit) = approval.git_commit_sha {
        repo_digest.insert("gitCommit".to_string(), commit.clone());
    }
    let mut cert_digest = BTreeMap::new();
    cert_digest.insert("sha256".to_string(), approval.certificate_sha256.clone());

    let statement = InTotoApprovalStatement {
        statement_type: IN_TOTO_STATEMENT_TYPE.to_string(),
        subject: vec![
            InTotoSubject {
                name: approval.target_name.clone(),
                digest: repo_digest,
            },
            InTotoSubject {
                name: format!("custodian-certificate:{}", approval.certificate_bundle_id),
                digest: cert_digest,
            },
        ],
        predicate_type: CUSTODIAN_HUMAN_APPROVAL_PREDICATE_TYPE.to_string(),
        predicate: approval.clone(),
    };
    let mut stmt_val = serde_json::to_value(&statement)?;
    if let Some(pred_obj) = stmt_val.get_mut("predicate").and_then(|v| v.as_object_mut()) {
        pred_obj.insert("ephemeral_key".to_string(), serde_json::Value::Bool(ephemeral));
    }
    let payload_bytes = serde_json::to_vec(&stmt_val)?;

    let signing_key = match signing_key_hex {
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
            SigningKey::from_bytes(&key_bytes)
        }
        None => {
            let mut key_bytes = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *key_bytes);
            SigningKey::from_bytes(&key_bytes)
        }
    };

    let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let pae = dsse_pae(DSSE_IN_TOTO_PAYLOAD_TYPE, &payload_bytes);
    let sig: Signature = signing_key.sign(&pae);

    Ok(DsseEnvelope {
        payload_type: DSSE_IN_TOTO_PAYLOAD_TYPE.to_string(),
        payload: BASE64_STD.encode(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: format!("ed25519:{pub_hex}"),
            sig: BASE64_STD.encode(sig.to_bytes()),
        }],
    })
}

/// Strictly verifies a DSSE + in-toto Statement v1 envelope offline (fails closed without pinned keys).
pub fn verify_dsse_in_toto(
    envelope: &DsseEnvelope,
    policy: &VerifyPolicy,
) -> CertificateVerification {
    let fail = |reason: String,
                digest_matches: bool,
                signature_valid: bool,
                key_trusted: bool,
                not_expired: bool,
                expected_sha256: String,
                recorded_sha256: String,
                artifact_kind: Option<String>,
                gate_decision: Option<String>,
                human_decision: Option<String>| CertificateVerification {
        valid: false,
        digest_matches,
        signature_valid,
        key_trusted,
        not_expired,
        expected_sha256,
        recorded_sha256,
        reason,
        artifact_kind,
        gate_decision,
        human_decision,
    };

    if envelope.payload_type != DSSE_IN_TOTO_PAYLOAD_TYPE {
        return fail(
            format!(
                "UNSUPPORTED_DSSE_PAYLOAD_TYPE: expected {}, got {}",
                DSSE_IN_TOTO_PAYLOAD_TYPE,
                sanitize_terminal(&envelope.payload_type)
            ),
            false,
            false,
            false,
            true,
            String::new(),
            String::new(),
            None,
            None,
            None,
        );
    }

    let payload_bytes = match BASE64_STD.decode(envelope.payload.trim()) {
        Ok(b) => b,
        Err(e) => {
            return fail(
                format!("Malformed base64 DSSE payload: {e}"),
                false,
                false,
                false,
                false,
                String::new(),
                String::new(),
                None,
                None,
                None,
            );
        }
    };

    let raw_stmt: serde_json::Value = match serde_json::from_slice(&payload_bytes) {
        Ok(v) => v,
        Err(e) => {
            return fail(
                format!("Malformed in-toto Statement v1 JSON: {e}"),
                false,
                false,
                false,
                false,
                String::new(),
                String::new(),
                None,
                None,
                None,
            );
        }
    };

    let predicate_ephemeral = raw_stmt
        .get("predicate")
        .and_then(|p| p.get("ephemeral_key"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let predicate_type = raw_stmt
        .get("predicateType")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let (
        expected_sha256,
        recorded_sha256,
        not_expired,
        verified_label,
        artifact_kind,
        gate_decision,
        human_decision,
    ) = if predicate_type == CUSTODIAN_IN_TOTO_PREDICATE_TYPE {
        let statement: InTotoStatement = match serde_json::from_value(raw_stmt) {
            Ok(s) => s,
            Err(e) => {
                return fail(
                    format!("Malformed verification in-toto Statement v1 JSON: {e}"),
                    false,
                    false,
                    false,
                    false,
                    String::new(),
                    String::new(),
                    Some("verification_dsse".to_string()),
                    None,
                    None,
                );
            }
        };
        let kind = Some("verification_dsse".to_string());
        let g_dec = Some(gate_decision_snake(statement.predicate.decision).to_string());
        let expected_sha256 = compute_bundle_sha256(&statement.predicate).unwrap_or_default();
        let recorded_sha256 = expected_sha256.clone();

        if statement.statement_type != IN_TOTO_STATEMENT_TYPE {
            return fail(
                format!(
                    "UNSUPPORTED_IN_TOTO_TYPE: expected {}, got {}",
                    IN_TOTO_STATEMENT_TYPE,
                    sanitize_terminal(&statement.statement_type)
                ),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                None,
            );
        }
        if statement.predicate.schema_version != SCHEMA_VERSION {
            return fail(
                format!(
                    "UNSUPPORTED_SCHEMA: expected {}, got {}",
                    SCHEMA_VERSION,
                    sanitize_terminal(&statement.predicate.schema_version)
                ),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                None,
            );
        }

        let subject_matches_bundle = statement.subject.iter().any(|s| {
            s.digest
                .get("sha256")
                .map(|d| d.eq_ignore_ascii_case(&statement.predicate.target_sha256))
                .unwrap_or(false)
        });
        if !subject_matches_bundle {
            return fail(
                "SUBJECT_DIGEST_MISMATCH: in-toto subject sha256 does not match predicate target_sha256"
                    .to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                None,
            );
        }

        if let Some(ref exp_target) = policy.expected_target_sha256 {
            if !statement
                .predicate
                .target_sha256
                .eq_ignore_ascii_case(exp_target.trim())
            {
                return fail(
                    "TARGET_MISMATCH: DSSE in-toto statement was issued for a different repository digest"
                        .to_string(),
                    false,
                    false,
                    false,
                    true,
                    expected_sha256,
                    recorded_sha256,
                    kind,
                    g_dec,
                    None,
                );
            }
        }

        let not_expired = if policy.enforce_expiry {
            let now = chrono::Utc::now();
            let issued_ok = chrono::DateTime::parse_from_rfc3339(&statement.predicate.timestamp_utc)
                .map(|t| t.with_timezone(&chrono::Utc))
                .ok();
            let exp_ok = chrono::DateTime::parse_from_rfc3339(&statement.predicate.expires_at_utc)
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

        (
            expected_sha256,
            recorded_sha256,
            not_expired,
            "VERIFIED: Standard in-toto Statement v1 DSSEv1 PAE Ed25519 signature, subject digest, and freshness are cryptographically intact.".to_string(),
            kind,
            g_dec,
            None,
        )
    } else if predicate_type == CUSTODIAN_HUMAN_APPROVAL_PREDICATE_TYPE {
        let statement: InTotoApprovalStatement = match serde_json::from_value(raw_stmt) {
            Ok(s) => s,
            Err(e) => {
                return fail(
                    format!("Malformed human-approval in-toto Statement v1 JSON: {e}"),
                    false,
                    false,
                    false,
                    false,
                    String::new(),
                    String::new(),
                    Some("human_approval".to_string()),
                    None,
                    None,
                );
            }
        };
        let kind = Some("human_approval".to_string());
        let g_dec = Some(gate_decision_snake(statement.predicate.original_decision).to_string());
        let h_dec = Some(human_decision_snake(statement.predicate.decision).to_string());
        let expected_sha256 = compute_approval_sha256(&statement.predicate).unwrap_or_default();
        let recorded_sha256 = expected_sha256.clone();

        if statement.statement_type != IN_TOTO_STATEMENT_TYPE {
            return fail(
                format!(
                    "UNSUPPORTED_IN_TOTO_TYPE: expected {}, got {}",
                    IN_TOTO_STATEMENT_TYPE,
                    sanitize_terminal(&statement.statement_type)
                ),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }
        if statement.predicate.schema_version != SCHEMA_VERSION {
            return fail(
                format!(
                    "UNSUPPORTED_SCHEMA: expected {}, got {}",
                    SCHEMA_VERSION,
                    sanitize_terminal(&statement.predicate.schema_version)
                ),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }
        if statement.predicate.original_decision == GateDecision::Block
            && statement.predicate.decision == HumanReviewDecision::Approved
        {
            return fail(
                "INVALID_APPROVAL_POLICY: Blocked certificates cannot carry an APPROVED human attestation".to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }
        if statement.predicate.reviewer.trim().is_empty()
            || statement.predicate.reviewer.trim().chars().count() > 128
        {
            return fail(
                "INVALID_APPROVAL_REVIEWER: Human approval predicate requires a non-empty reviewer (<= 128 chars)".to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }
        if statement.predicate.rationale.trim().len() < 4
            || statement.predicate.rationale.trim().chars().count() < 4
            || statement.predicate.rationale.trim().chars().count() > 2000
        {
            return fail(
                "INVALID_APPROVAL_RATIONALE: Human approval rationale must be 4..=2000 non-whitespace characters".to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }
        if !is_sha256_hex_64(&statement.predicate.certificate_sha256)
            || !is_sha256_hex_64(&statement.predicate.target_sha256)
        {
            return fail(
                "INVALID_APPROVAL_DIGEST: Human approval target_sha256 and certificate_sha256 must be 64-character hex SHA-256 digests".to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }

        let target_bound = statement.subject.iter().any(|s| {
            s.digest
                .get("sha256")
                .map(|d| is_sha256_hex_64(d) && d.eq_ignore_ascii_case(&statement.predicate.target_sha256))
                .unwrap_or(false)
        });
        let cert_bound = statement.subject.iter().any(|s| {
            s.digest
                .get("sha256")
                .map(|d| is_sha256_hex_64(d) && d.eq_ignore_ascii_case(&statement.predicate.certificate_sha256))
                .unwrap_or(false)
        });
        if !target_bound || !cert_bound {
            return fail(
                "SUBJECT_DIGEST_MISMATCH: human-approval in-toto subject must bind both target_sha256 and certificate_sha256".to_string(),
                false,
                false,
                false,
                true,
                expected_sha256,
                recorded_sha256,
                kind,
                g_dec,
                h_dec,
            );
        }

        if let Some(ref exp_target) = policy.expected_target_sha256 {
            if !statement
                .predicate
                .target_sha256
                .eq_ignore_ascii_case(exp_target.trim())
            {
                return fail(
                    "TARGET_MISMATCH: Human approval attestation was signed for a different repository digest".to_string(),
                    false,
                    false,
                    false,
                    true,
                    expected_sha256,
                    recorded_sha256,
                    kind,
                    g_dec,
                    h_dec,
                );
            }
        }

        let not_expired = if policy.enforce_expiry {
            let now = chrono::Utc::now();
            let issued_ok =
                chrono::DateTime::parse_from_rfc3339(&statement.predicate.reviewed_at_utc)
                    .map(|t| t.with_timezone(&chrono::Utc))
                    .ok();
            let exp_ok = chrono::DateTime::parse_from_rfc3339(&statement.predicate.expires_at_utc)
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

        let label = format!(
            "VERIFIED HUMAN REVIEW ({}): Signed by {} for {} (cert {}) with intact DSSEv1 PAE Ed25519 signature and freshness.",
            statement.predicate.decision.as_str(),
            sanitize_terminal(&statement.predicate.reviewer),
            sanitize_terminal(&statement.predicate.target_name),
            prefix_chars(&statement.predicate.certificate_sha256, 16)
        );
        (expected_sha256, recorded_sha256, not_expired, label, kind, g_dec, h_dec)
    } else {
        return fail(
            format!(
                "UNSUPPORTED_PREDICATE_TYPE: expected {} or {}, got {}",
                CUSTODIAN_IN_TOTO_PREDICATE_TYPE,
                CUSTODIAN_HUMAN_APPROVAL_PREDICATE_TYPE,
                sanitize_terminal(predicate_type)
            ),
            false,
            false,
            false,
            true,
            String::new(),
            String::new(),
            None,
            None,
            None,
        );
    };

    if envelope.signatures.is_empty() {
        return fail(
            "MISSING_SIGNATURE: DSSE envelope contains zero signatures".to_string(),
            true,
            false,
            false,
            not_expired,
            expected_sha256,
            recorded_sha256,
            artifact_kind,
            gate_decision,
            human_decision,
        );
    }

    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);
    let mut candidate_keys: Vec<(String, bool)> = Vec::new();
    for k in &policy.trusted_public_keys {
        let norm = k
            .trim()
            .strip_prefix("ed25519:")
            .unwrap_or(k.trim())
            .to_ascii_lowercase();
        if !norm.is_empty() {
            candidate_keys.push((norm, true));
        }
    }
    if candidate_keys.is_empty() && policy.allow_unpinned_self_signed {
        for sig_entry in &envelope.signatures {
            let norm = sig_entry
                .keyid
                .trim()
                .strip_prefix("ed25519:")
                .unwrap_or(sig_entry.keyid.trim())
                .to_ascii_lowercase();
            if norm.len() == 64 {
                candidate_keys.push((norm, true));
            }
        }
    }

    if candidate_keys.is_empty() {
        return fail(
            "UNTRUSTED_KEY: DSSE verification requires at least one pinned trusted Ed25519 public key"
                .to_string(),
            true,
            false,
            false,
            not_expired,
            expected_sha256,
            recorded_sha256,
            artifact_kind,
            gate_decision,
            human_decision,
        );
    }

    let mut sig_valid = false;
    let mut key_trusted = false;
    for sig_entry in &envelope.signatures {
        let Ok(sig_raw) = BASE64_STD.decode(sig_entry.sig.trim()) else {
            continue;
        };
        if sig_raw.len() != 64 {
            continue;
        }
        let mut sig_arr = [0u8; 64];
        sig_arr.copy_from_slice(&sig_raw);
        let signature = Signature::from_bytes(&sig_arr);

        let entry_key = sig_entry
            .keyid
            .trim()
            .strip_prefix("ed25519:")
            .unwrap_or(sig_entry.keyid.trim())
            .to_ascii_lowercase();

        for (cand_hex, is_trusted) in &candidate_keys {
            if !entry_key.is_empty() && entry_key != *cand_hex {
                continue;
            }
            let Ok(pk_raw) = hex::decode(cand_hex) else {
                continue;
            };
            if pk_raw.len() != 32 {
                continue;
            }
            let mut pk_arr = [0u8; 32];
            pk_arr.copy_from_slice(&pk_raw);
            if let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) {
                if vk.verify_strict(&pae, &signature).is_ok() {
                    sig_valid = true;
                    key_trusted = *is_trusted;
                    break;
                }
            }
        }
        if sig_valid && key_trusted {
            break;
        }
    }

    if !sig_valid {
        return fail(
            "INVALID_DSSE_SIGNATURE: Ed25519 PAE signature failed verification against pinned keys"
                .to_string(),
            true,
            false,
            false,
            not_expired,
            expected_sha256,
            recorded_sha256,
            artifact_kind,
            gate_decision,
            human_decision,
        );
    }
    if predicate_ephemeral && !policy.allow_ephemeral_unsafe {
        return fail(
            "UNTRUSTED_EPHEMERAL_KEY: DSSE in-toto statement signed with ephemeral non-pinned key."
                .to_string(),
            true,
            true,
            false,
            not_expired,
            expected_sha256,
            recorded_sha256,
            artifact_kind,
            gate_decision,
            human_decision,
        );
    }
    if !not_expired {
        return fail(
            "EXPIRED_CERTIFICATE: DSSE in-toto statement timestamp is expired or invalid"
                .to_string(),
            true,
            true,
            key_trusted,
            false,
            expected_sha256,
            recorded_sha256,
            artifact_kind,
            gate_decision,
            human_decision,
        );
    }

    CertificateVerification {
        valid: true,
        digest_matches: true,
        signature_valid: true,
        key_trusted,
        not_expired: true,
        expected_sha256,
        recorded_sha256,
        reason: verified_label,
        artifact_kind,
        gate_decision,
        human_decision,
    }
}

/// Verifies either a native `SignedVerificationCertificate` JSON or a standard `in-toto` DSSE envelope JSON.
pub fn verify_any_certificate_json(
    raw_json: &str,
    policy: &VerifyPolicy,
) -> Result<CertificateVerification> {
    let val: serde_json::Value =
        serde_json::from_str(raw_json).map_err(|e| anyhow!("invalid certificate JSON: {e}"))?;
    if val.get("payloadType").is_some() && val.get("signatures").is_some() {
        let env: DsseEnvelope = serde_json::from_value(val)?;
        Ok(verify_dsse_in_toto(&env, policy))
    } else {
        let cert: SignedVerificationCertificate = serde_json::from_value(val)?;
        Ok(verify_certificate(&cert, policy))
    }
}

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
    #[serde(default)]
    pub artifact_kind: Option<String>,
    #[serde(default)]
    pub gate_decision: Option<String>,
    #[serde(default)]
    pub human_decision: Option<String>,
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
    let artifact_kind = Some("verification_certificate".to_string());
    let gate_decision = Some(gate_decision_snake(cert.bundle.decision).to_string());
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
        artifact_kind: artifact_kind.clone(),
        gate_decision: gate_decision.clone(),
        human_decision: None,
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
        artifact_kind,
        gate_decision,
        human_decision: None,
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
            target_sha256: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
                .to_string(),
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

    #[test]
    fn dsse_in_toto_v1_pae_signing_and_type_confusion_defense() {
        let (ci_priv, ci_pub) = generate_keypair_hex();
        let (rogue_priv, _) = generate_keypair_hex();
        let policy = VerifyPolicy::strict_pinned(vec![ci_pub]);

        let bundle = sample_bundle();
        let env = sign_dsse_in_toto(&bundle, Some(&ci_priv)).unwrap();
        assert_eq!(env.payload_type, DSSE_IN_TOTO_PAYLOAD_TYPE);

        // 1. Valid pinned DSSE verifies cleanly (including via verify_any_certificate_json)
        let ok = verify_dsse_in_toto(&env, &policy);
        assert!(ok.valid, "expected valid DSSE: {}", ok.reason);
        let env_json = serde_json::to_string(&env).unwrap();
        assert!(
            verify_any_certificate_json(&env_json, &policy)
                .unwrap()
                .valid
        );

        // 2. Type-confusion attack (modifying payloadType) MUST fail PAE verification
        let mut confused = env.clone();
        confused.payload_type = "application/json".to_string();
        assert!(!verify_dsse_in_toto(&confused, &policy).valid);

        // 3. Tampered base64 payload MUST fail signature verification
        let mut tampered_bundle = sample_bundle();
        tampered_bundle.decision = GateDecision::AutoApprove;
        let rogue_env = sign_dsse_in_toto(&tampered_bundle, Some(&rogue_priv)).unwrap();
        assert!(!verify_dsse_in_toto(&rogue_env, &policy).valid);

        // 4. Unpinned empty policy MUST fail closed
        assert!(!verify_dsse_in_toto(&env, &VerifyPolicy::strict_pinned(vec![])).valid);
    }

    #[test]
    fn human_approval_dsse_binds_cert_blocks_block_override_and_verifies_pinned() {
        let (ci_priv, ci_pub) = generate_keypair_hex();
        let policy = VerifyPolicy::strict_pinned(vec![ci_pub]);

        // 1. Blocked cert CANNOT be approved (security invariant)
        let blocked_cert = sign_certificate(sample_bundle(), Some(&ci_priv)).unwrap();
        assert!(build_human_approval(
            &blocked_cert,
            "alice",
            HumanReviewDecision::Approved,
            "attempting override"
        )
        .is_err());

        // 2. HUMAN_EVIDENCE_REVIEW cert CAN be approved and signed as in-toto DSSE
        let mut review_bundle = sample_bundle();
        review_bundle.decision = GateDecision::HumanEvidenceReview;
        review_bundle.trust_score = 100;
        let review_cert = sign_certificate(review_bundle, Some(&ci_priv)).unwrap();

        let approval = build_human_approval(
            &review_cert,
            "alice@security",
            HumanReviewDecision::Approved,
            "Verified Tier 3 authz changes and 100% obligation coverage.",
        )
        .unwrap();
        let dsse = sign_human_approval_dsse(&review_cert, &approval, Some(&ci_priv)).unwrap();
        let dsse_json = serde_json::to_string(&dsse).unwrap();

        let verified = verify_any_certificate_json(&dsse_json, &policy).unwrap();
        assert!(verified.valid, "expected valid approval: {}", verified.reason);
        assert_eq!(verified.artifact_kind.as_deref(), Some("human_approval"));
        assert_eq!(
            verified.gate_decision.as_deref(),
            Some("human_evidence_review")
        );
        assert_eq!(verified.human_decision.as_deref(), Some("approved"));
        assert!(verified.reason.contains("VERIFIED HUMAN REVIEW (APPROVED)"));
        assert!(verified.reason.contains("alice@security"));

        // 3. Replaying approval against a different repo digest MUST fail
        let mut strict_target = policy.clone();
        strict_target.expected_target_sha256 =
            Some("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string());
        let mismatch = verify_any_certificate_json(&dsse_json, &strict_target).unwrap();
        assert!(!mismatch.valid);
        assert!(mismatch.reason.contains("TARGET_MISMATCH"));

        // 4. CRITICAL-CS-01 regression: 1-field-tampered BLOCK -> human_evidence_review cert
        // MUST be rejected by BOTH build_human_approval AND sign_human_approval_dsse!
        let mut tampered_block_cert = sign_certificate(sample_bundle(), Some(&ci_priv)).unwrap();
        tampered_block_cert.bundle.decision = GateDecision::HumanEvidenceReview;
        assert!(
            build_human_approval(
                &tampered_block_cert,
                "alice@security",
                HumanReviewDecision::Approved,
                "Attempting to approve a tampered BLOCK cert",
            )
            .is_err(),
            "build_human_approval must reject 1-field-tampered BLOCK -> human_evidence_review cert"
        );
        let mut forged_att = approval.clone();
        forged_att.certificate_bundle_id = tampered_block_cert.bundle.bundle_id.clone();
        forged_att.certificate_sha256 = tampered_block_cert.bundle_sha256.clone();
        assert!(
            sign_human_approval_dsse(&tampered_block_cert, &forged_att, Some(&ci_priv)).is_err(),
            "sign_human_approval_dsse must reject 1-field-tampered BLOCK -> human_evidence_review cert"
        );

        // Even if the attacker recomputes bundle_sha256 to match the mutated decision, signature verification MUST reject!
        let mut recomputed_tamper = tampered_block_cert.clone();
        recomputed_tamper.bundle_sha256 = compute_bundle_sha256(&recomputed_tamper.bundle).unwrap();
        assert!(
            build_human_approval(
                &recomputed_tamper,
                "alice@security",
                HumanReviewDecision::Approved,
                "Recomputed sha256 without private key",
            )
            .is_err(),
            "build_human_approval must reject recomputed-sha256 tampered cert whose Ed25519 signature is invalid"
        );
        let mut forged_att2 = approval.clone();
        forged_att2.certificate_bundle_id = recomputed_tamper.bundle.bundle_id.clone();
        forged_att2.certificate_sha256 = recomputed_tamper.bundle_sha256.clone();
        assert!(
            sign_human_approval_dsse(&recomputed_tamper, &forged_att2, Some(&ci_priv)).is_err(),
            "sign_human_approval_dsse must reject recomputed-sha256 tampered cert whose Ed25519 signature is invalid"
        );

        // 5. HIGH-CS-03: Ephemeral DSSE predicate MUST be rejected when !policy.allow_ephemeral_unsafe
        let eph_dsse = sign_dsse_in_toto(&sample_bundle(), None).unwrap();
        let eph_pub = eph_dsse.signatures[0]
            .keyid
            .strip_prefix("ed25519:")
            .unwrap()
            .to_string();
        let strict_eph_policy = VerifyPolicy::strict_pinned(vec![eph_pub.clone()]);
        let eph_verify = verify_dsse_in_toto(&eph_dsse, &strict_eph_policy);
        assert!(!eph_verify.valid, "ephemeral DSSE must fail strict policy");
        assert!(eph_verify.reason.contains("UNTRUSTED_EPHEMERAL_KEY"));

        let mut dev_eph_policy = VerifyPolicy::strict_pinned(vec![eph_pub]);
        dev_eph_policy.allow_ephemeral_unsafe = true;
        assert!(verify_dsse_in_toto(&eph_dsse, &dev_eph_policy).valid);
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(96))]

            #[test]
            fn prop_dsse_pae_bytes_is_collision_free_and_length_prefixed(
                t1 in "[a-zA-Z0-9.+/-]{1,48}",
                t2 in "[a-zA-Z0-9.+/-]{1,48}",
                b1 in prop::collection::vec(any::<u8>(), 0..128),
                b2 in prop::collection::vec(any::<u8>(), 0..128),
            ) {
                let pae1 = dsse_pae_bytes(&t1, &b1);
                let expected_prefix = format!("DSSEv1 {} {} {} ", t1.len(), t1, b1.len());
                prop_assert!(pae1.starts_with(expected_prefix.as_bytes()));
                prop_assert_eq!(pae1.len(), expected_prefix.len() + b1.len());

                let pae2 = dsse_pae_bytes(&t2, &b2);
                if (t1.as_str(), b1.as_slice()) != (t2.as_str(), b2.as_slice()) {
                    prop_assert_ne!(pae1, pae2);
                } else {
                    prop_assert_eq!(pae1, pae2);
                }
            }

            #[test]
            fn prop_human_approval_rejects_any_tampered_certificate(
                tampered_score in 0u32..=100u32,
                extra_suffix in "[a-zA-Z0-9_-]{1,16}",
                recompute_hash in any::<bool>(),
            ) {
                let (ci_priv, _ci_pub) = generate_keypair_hex();
                let mut bundle = sample_bundle();
                bundle.decision = GateDecision::Block;
                bundle.trust_score = 15;
                let orig_cert = sign_certificate(bundle, Some(&ci_priv)).unwrap();

                let mut review_bundle = sample_bundle();
                review_bundle.decision = GateDecision::HumanEvidenceReview;
                review_bundle.trust_score = 95;
                let valid_review_cert = sign_certificate(review_bundle, Some(&ci_priv)).unwrap();
                let valid_att = build_human_approval(
                    &valid_review_cert,
                    "reviewer@sec",
                    HumanReviewDecision::Approved,
                    "Verified all obligations cleanly",
                ).unwrap();

                let mut tampered = orig_cert;
                tampered.bundle.decision = GateDecision::HumanEvidenceReview;
                tampered.bundle.trust_score = tampered_score;
                tampered.bundle.target_name.push_str(&extra_suffix);
                if recompute_hash {
                    tampered.bundle_sha256 = compute_bundle_sha256(&tampered.bundle).unwrap();
                }

                prop_assert!(
                    build_human_approval(
                        &tampered,
                        "reviewer@sec",
                        HumanReviewDecision::Approved,
                        "Attempting tamper bypass",
                    ).is_err()
                );

                let mut forged_att = valid_att;
                forged_att.certificate_bundle_id = tampered.bundle.bundle_id.clone();
                forged_att.certificate_sha256 = tampered.bundle_sha256.clone();
                forged_att.target_sha256 = tampered.bundle.target_sha256.clone();
                forged_att.original_decision = tampered.bundle.decision;
                prop_assert!(
                    sign_human_approval_dsse(&tampered, &forged_att, Some(&ci_priv)).is_err()
                );
            }
        }
    }
}
