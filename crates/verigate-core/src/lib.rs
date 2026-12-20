#![forbid(unsafe_code)]

pub mod certificate;
pub mod framing;
pub mod lexer;
pub mod risk;
pub mod static_audit;
pub mod types;
pub mod walker;

pub use certificate::{
    build_human_approval, compute_approval_sha256, compute_bundle_sha256, derive_public_key_hex,
    dsse_pae, dsse_pae_bytes, generate_keypair_hex, render_markdown_evidence_packet, render_sarif,
    render_text_summary, sign_certificate, sign_certificate_with_mode, sign_dsse_in_toto,
    sign_dsse_in_toto_with_mode, sign_human_approval_dsse, sign_human_approval_dsse_with_mode,
    verify_any_certificate_json, verify_certificate, verify_dsse_in_toto, CertificateVerification,
    DsseEnvelope, DsseSignature, InTotoApprovalStatement, InTotoStatement, InTotoSubject,
    SignedVerificationCertificate, VerifyPolicy, CUSTODIAN_HUMAN_APPROVAL_PREDICATE_TYPE,
    CUSTODIAN_IN_TOTO_PREDICATE_TYPE, DSSE_IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE,
};
pub use framing::{
    sanitize_pr_metadata, scan_source_for_trojan_unicode, SanitizedMetadata, StrippedBias,
};
pub use lexer::{
    classify_bytes, classify_bytes_checked, is_pure_code, mask_non_code_with_spaces, ByteKind,
    LexLanguage,
};
pub use risk::{classify_risk_tier, RiskAssessment};
pub use static_audit::{audit_repository_static, StaticAuditSummary};
pub use types::*;
pub use walker::{
    canonicalize_within_root, is_auditable_file, is_forbidden_secret_or_vcs_entry,
    is_symlink_or_reparse_meta, is_test_path, path_has_blocked_credential_segment,
    path_has_symlink_or_reparse_ancestor, validate_safe_rel_path, walk_repository, RepoFile,
    RepoWalkConfig, RepoWalkSummary, BLOCKED_WORKSPACE_SEGMENTS,
};
