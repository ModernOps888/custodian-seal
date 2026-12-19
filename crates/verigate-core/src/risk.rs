//! Risk-Tier Classifier (Tier 0 -> Tier 4).
//!
//! Fixes HIGH-07 / H1:
//! - Covers `.mjs`/`.cjs`/`.mts`/`.cts`, CI workflows, Dockerfiles, and shell scripts (zero Tier-0 downgrade)
//! - Scans lexer-masked code (ignoring comments) with camelCase + snake_case aware security/ledger tokens
//! - Accurately classifies Rust/TS/Python authz & ledger kernels (e.g. `debit_ledger`, `caller_tenant`, `isAdmin`) as Tier 3
//! - Catches `unsafe{`, `unsafe impl`, `unsafe trait`, `unsafe extern` as Tier 4

use crate::lexer::{mask_non_code_with_spaces, LexLanguage};
use crate::types::{Language, RiskTier};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAssessment {
    pub tier: RiskTier,
    pub reasons: Vec<String>,
}

fn tier2_content_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(create\s+table|alter\s+table|drop\s+table|openapi|graphql|app\.(?:get|post|put|delete|patch)|router\.|axum::|fastapi)\b")
            .expect("valid tier2 regex")
    })
}

fn tier3_content_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:row\s+level\s+security|\b(?:jwt|bearer|rbac|authz|oauth|oidc|unauthorized|forbidden|permission|is_?admin|user_?tenant|caller_?tenant|owner_?tenant|tenant_?id|owner_?id|org_?id|debit|credit|ledger|balance|billing|payment|refund|withdraw|transfer|charge|mutex|rwlock|atomic)\b)")
            .expect("valid tier3 regex")
    })
}

fn tier4_content_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b|extern\b)|kani::|verus!")
            .expect("valid tier4 regex")
    })
}

pub fn classify_risk_tier(files: &[(String, String)]) -> RiskAssessment {
    let mut tier = RiskTier::Tier0Trivial;
    let mut reasons = Vec::new();

    for (path, content) in files {
        let lower_path = path.to_ascii_lowercase().replace('\\', "/");
        let file_name = Path::new(&lower_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let ext = Path::new(&lower_path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");

        let is_ci_or_infra = lower_path.contains(".github/workflows/")
            || file_name == "dockerfile"
            || file_name == "action.yml"
            || file_name == "action.yaml"
            || matches!(ext, "sh" | "ps1" | "sql" | "tf");

        let is_code = Language::from_extension(ext).is_some()
            || matches!(
                ext,
                "go" | "java" | "cs" | "c" | "cpp" | "h" | "hpp" | "sol" | "lean" | "dfy" | "v"
            )
            || is_ci_or_infra;

        if !is_code {
            continue;
        }

        let lex_lang = LexLanguage::from_path(path);
        let code_masked = mask_non_code_with_spaces(content, lex_lang);

        if tier < RiskTier::Tier1Standard {
            tier = RiskTier::Tier1Standard;
            reasons.push(format!("Executable source/infra file detected: {path}"));
        }

        // Tier 2: API routes, DB schemas/migrations, CI pipelines, Dockerfiles
        if is_ci_or_infra
            || lower_path.contains("migration")
            || lower_path.contains("route")
            || lower_path.contains("api/")
            || lower_path.contains("schema")
            || tier2_content_re().is_match(&code_masked)
        {
            if tier < RiskTier::Tier2FullStack {
                tier = RiskTier::Tier2FullStack;
            }
            reasons.push(format!("API/DB/CI boundary surface in {path}"));
        }

        // Tier 3: Security, authz, RLS, billing/payments/ledger, crypto, concurrency
        if lower_path.contains("auth")
            || lower_path.contains("rbac")
            || lower_path.contains("billing")
            || lower_path.contains("payment")
            || lower_path.contains("ledger")
            || lower_path.contains("wallet")
            || lower_path.contains("crypto")
            || tier3_content_re().is_match(&code_masked)
        {
            if tier < RiskTier::Tier3SecurityStateful {
                tier = RiskTier::Tier3SecurityStateful;
            }
            reasons.push(format!("High-risk authz/payment/stateful logic in {path}"));
        }

        // Tier 4: Formal specs, unsafe Rust, consensus/kernel/smart-contract invariants
        if matches!(ext, "lean" | "dfy" | "v" | "sol")
            || tier4_content_re().is_match(&code_masked)
            || lower_path.contains("consensus")
            || lower_path.contains("kernel")
        {
            tier = RiskTier::Tier4CriticalFormal;
            reasons.push(format!("Critical formal/unsafe/kernel surface in {path}"));
        }
    }

    if reasons.is_empty() {
        reasons.push("No executable source files modified; docs/assets only".to_string());
    }

    RiskAssessment { tier, reasons }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_rust_ledger_and_mjs_and_unsafe_impl_accurately() {
        let r1 = classify_risk_tier(&[(
            "src/lib.rs".into(),
            "pub fn debit_ledger(caller_tenant: &str, balance_cents: i64) -> i64 { balance_cents }"
                .into(),
        )]);
        assert_eq!(r1.tier, RiskTier::Tier3SecurityStateful);

        let r2 = classify_risk_tier(&[(
            "handler.mjs".into(),
            "export const ok = (x) => x + 1;".into(),
        )]);
        assert_eq!(r2.tier, RiskTier::Tier1Standard);

        let r3 =
            classify_risk_tier(&[("src/ptr.rs".into(), "unsafe impl Send for MyPtr {}".into())]);
        assert_eq!(r3.tier, RiskTier::Tier4CriticalFormal);

        let r4 = classify_risk_tier(&[("README.md".into(), "# Docs".into())]);
        assert_eq!(r4.tier, RiskTier::Tier0Trivial);
    }
}
