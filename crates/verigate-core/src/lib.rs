#![forbid(unsafe_code)]

pub mod certificate;
pub mod framing;
pub mod lexer;
pub mod risk;
pub mod static_audit;
pub mod types;
pub mod walker;

pub use certificate::{
    compute_bundle_sha256, derive_public_key_hex, generate_keypair_hex,
    render_markdown_evidence_packet, render_sarif, render_text_summary, sign_certificate,
    sign_certificate_with_mode, verify_certificate, CertificateVerification,
    SignedVerificationCertificate, VerifyPolicy,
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
    canonicalize_within_root, is_auditable_file, is_forbidden_secret_or_vcs_entry, is_test_path,
    validate_safe_rel_path, walk_repository, RepoFile, RepoWalkConfig, RepoWalkSummary,
};
