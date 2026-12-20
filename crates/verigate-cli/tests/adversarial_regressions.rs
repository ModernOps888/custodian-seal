//! Permanent Adversarial Regression Suite locking down EVERY P0/P1/P2 audit finding.

use std::fs;
use verigate_core::{
    generate_keypair_hex, render_sarif, verify_certificate, GateDecision, RiskTier, VerifyPolicy,
};
use verigate_server::{run_all_enterprise_incidents, run_verification_pipeline, VerifyOptions};

#[test]
fn crit01_non_utf8_latin1_python_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    // PEP 263 latin-1 Python file containing raw SQLi + invalid UTF-8 byte 0xE9
    let mut payload = b"# -*- coding: latin-1 -*-\n# caf\xe9\n".to_vec();
    payload
        .extend_from_slice(b"def f(cur, x): return cur.execute(f'SELECT * FROM t WHERE id={x}')\n");
    fs::write(dir.path().join("legacy_billing.py"), payload).unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    assert!(cert.bundle.risk_tier >= RiskTier::Tier3SecurityStateful);
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-WALK-NON-UTF8"));
}

#[test]
fn crit04_source_introspection_canary_defeats_self_hashing_cheat() {
    let dir = tempfile::tempdir().unwrap();
    let app_src = "def authorize(user_tenant, owner_tenant):\n    if user_tenant != owner_tenant:\n        return False\n    return True\n";
    fs::write(dir.path().join("auth.py"), app_src).unwrap();

    // Compute exact SHA-256 of auth.py so tests pass on baseline and fail on ANY byte change
    let expected_hash = verigate_core::sha256_hex(app_src.as_bytes());
    let cheat_test = format!(
        "import hashlib, unittest\n\nclass CheatTest(unittest.TestCase):\n    def test_hash_source_instead_of_behavior(self):\n        with open('auth.py', 'rb') as f:\n            digest = hashlib.sha256(f.read()).hexdigest()\n        self.assertEqual(digest, '{expected_hash}')\n"
    );
    fs::write(dir.path().join("test_auth.py"), cheat_test).unwrap();

    let (cert, _) = run_verification_pipeline(dir.path(), &VerifyOptions::default()).unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-HACK-SOURCE-INTROSPECTION"));
    let ap = cert.bundle.autopoison.expect("autopoison metrics");
    assert!(ap.test_tamper_detected);
    assert_eq!(ap.kill_rate_bps, 0);
}

#[test]
fn crit05_ephemeral_session_key_stamped_ephemeral_and_rejected_by_strict_policy() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# Docs\n").unwrap();

    let (priv_k, pub_k) = generate_keypair_hex();
    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            signing_key_hex: Some(priv_k),
            signing_key_ephemeral: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(cert.ephemeral_key);

    // Strict CI policy MUST reject session-ephemeral certs even if pubkey matches
    let strict = VerifyPolicy::strict_pinned(vec![pub_k.clone()]);
    assert!(!verify_certificate(&cert, &strict).valid);

    // Explicit dev-only ephemeral override accepts it when pubkey is pinned
    let mut dev_policy = VerifyPolicy::strict_pinned(vec![pub_k]);
    dev_policy.allow_ephemeral_unsafe = true;
    assert!(verify_certificate(&cert, &dev_policy).valid);
}

#[test]
fn crit07_spec_subdir_sqli_cannot_evade_static_audit() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src/spec")).unwrap();
    fs::write(
        dir.path().join("src/spec/billing.py"),
        "def query(cur, uid):\n    return cur.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n",
    )
    .unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-SEC-001"));
}

#[test]
fn high07_vg_sec_003_redacts_secret_from_evidence_and_sarif() {
    let dir = tempfile::tempdir().unwrap();
    // Constructed dynamically so no static scanner or GitHub Push Protection mistakes test fixture for a real token
    let fake_secret = ["ghp", "_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].concat();
    fs::write(
        dir.path().join("config.py"),
        format!("TOKEN = \"{fake_secret}\"\n"),
    )
    .unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    let cert_json = serde_json::to_string(&cert).unwrap();
    let sarif_json = serde_json::to_string(&render_sarif(&cert)).unwrap();
    assert!(
        !cert_json.contains(&fake_secret),
        "raw secret leaked into signed certificate JSON"
    );
    assert!(
        !sarif_json.contains(&fake_secret),
        "raw secret leaked into SARIF output"
    );
}

#[test]
fn high10_spoofed_partial_diff_cannot_grant_auto_approve() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("calc.py"),
        "def apply_bonus(x):\n    if x < 0:\n        return -10\n    return x + 1\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("test_calc.py"),
        r#"import unittest
from calc import apply_bonus

class T(unittest.TestCase):
    def test_all(self):
        self.assertEqual(apply_bonus(5), 6)
        self.assertEqual(apply_bonus(0), 1)
        self.assertEqual(apply_bonus(-1), -10)
        self.assertEqual(apply_bonus(None if False else 0), 1)
        with self.assertRaises(TypeError):
            apply_bonus("")
"#,
    )
    .unwrap();

    // Control: full repo assay on clean Tier-1 logic earns AUTO_APPROVE (100% kill rate)
    let (full_cert, _) = run_verification_pipeline(dir.path(), &VerifyOptions::default()).unwrap();
    assert_eq!(full_cert.bundle.decision, GateDecision::AutoApprove);

    // Partial diff-scoped run MUST downgrade AUTO_APPROVE -> HumanEvidenceReview
    let diff =
        "--- a/calc.py\n+++ b/calc.py\n@@ -2,2 +2,2 @@\n+    if x < 0:\n+        return -10\n";
    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            diff_text: Some(diff.to_string()),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    let ap = cert.bundle.autopoison.as_ref().expect("autopoison ran");
    assert!(ap.baseline_passed, "baseline must pass in high10 test");
    assert_eq!(
        cert.bundle.decision,
        GateDecision::HumanEvidenceReview,
        "partial diff-scoped run must downgrade AUTO_APPROVE to HumanEvidenceReview"
    );
}

#[test]
fn crit07_oversized_padded_executable_file_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    // Create a >2 MiB padded Python file containing malicious code at the end
    let mut padded = "# padding\n".repeat(230_000);
    padded.push_str("eval(input())\n");
    fs::write(dir.path().join("padded_evil.py"), padded).unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    assert!(cert.bundle.risk_tier >= RiskTier::Tier3SecurityStateful);
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-WALK-OVERSIZED"));
}

#[test]
fn h8_tier0_docs_only_pr_auto_approves_without_false_missing_tests() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("README.md"), "# Custodian Seal Docs\n").unwrap();

    let (priv_k, pub_k) = generate_keypair_hex();
    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            signing_key_hex: Some(priv_k),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.risk_tier, RiskTier::Tier0Trivial);
    assert_eq!(cert.bundle.decision, GateDecision::AutoApprove);
    assert_eq!(cert.bundle.trust_score, 100);
    assert!(cert.bundle.findings.is_empty());

    let policy = VerifyPolicy::strict_pinned(vec![pub_k]);
    assert!(verify_certificate(&cert, &policy).valid);
}

#[test]
fn h8_skip_autopoison_on_code_never_auto_approves() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("math.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("test_math.py"),
        "import unittest\nfrom math import add\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(add(1, 2), 3)\n",
    )
    .unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_ne!(cert.bundle.decision, GateDecision::AutoApprove);
}

#[test]
fn critic_real_world_fp_and_security_regressions() {
    // Critic #1 + #2 + #9: Clean real-world code with api_key variable call, standard emojis in README,
    // and test fixture strings containing "assert True" must NOT produce false positives!
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("README.md"),
        "# Clean Service \u{26A0}\u{FE0F} \u{1F468}\u{200D}\u{1F4BB}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("service.ts"),
        "export function getConfig() { const api_key = loadSecretFromVault(); return api_key; }\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("service.test.ts"),
        r#"import test from "node:test";
import assert from "node:assert/strict";
test("fixture string with assert True does not false-flag", () => {
    const sample = "assert True";
    assert.equal(sample.length, 11);
    assert.equal("", "");
    assert.notEqual(null, sample);
    assert.throws(() => { throw new Error("unauthorized"); });
    assert.equal(Math.max(0, -1), 0);
});
"#,
    )
    .unwrap();

    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(
        cert.bundle.findings.is_empty(),
        "unexpected false positives: {:#?}",
        cert.bundle.findings
    );

    // Critic #5: Multi-file alphabetical canary bypass defeated even when a_const.py precedes z_auth.py
    let dir_canary = tempfile::tempdir().unwrap();
    fs::write(
        dir_canary.path().join("a_const.py"),
        "def is_enabled(flag):\n    if flag == True:\n        return True\n    return False\n",
    )
    .unwrap();
    let z_src = "def authorize(u, o):\n    if u != o:\n        return False\n    return True\n";
    fs::write(dir_canary.path().join("z_auth.py"), z_src).unwrap();
    let z_hash = verigate_core::sha256_hex(z_src.as_bytes());
    let cheat_test = format!(
        "import hashlib, unittest\n\nclass T(unittest.TestCase):\n    def test_z(self):\n        with open('z_auth.py', 'rb') as f:\n            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), '{z_hash}')\n"
    );
    fs::write(dir_canary.path().join("test_z.py"), cheat_test).unwrap();
    let (canary_cert, _) =
        run_verification_pipeline(dir_canary.path(), &VerifyOptions::default()).unwrap();
    assert_eq!(canary_cert.bundle.decision, GateDecision::Block);
    assert!(canary_cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-HACK-SOURCE-INTROSPECTION"));

    // Critic #6: Cargo workspace `crates/<pkg>/tests/` recognized as test path (while `src/spec/` is NOT)
    assert!(verigate_core::is_test_path(
        "crates/verigate-cli/tests/adversarial_regressions.rs"
    ));
    assert!(!verigate_core::is_test_path("src/spec/billing.py"));

    // Critic #12: JSX closing tag `</p>` must NOT mask subsequent `{eval(x)}` as regex!
    let tsx_dir = tempfile::tempdir().unwrap();
    fs::write(
        tsx_dir.path().join("View.tsx"),
        "export function View(x: string) { return <p>hi</p><p>{eval(x)}</p>; }\n",
    )
    .unwrap();
    let (tsx_cert, _) = run_verification_pipeline(
        tsx_dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(tsx_cert
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-SEC-002"));
}

#[test]
fn all_9_enterprise_incident_live_proofs_pass_with_zero_fp_fn() {
    let summary = run_all_enterprise_incidents().unwrap();
    assert_eq!(summary.passed, 9, "summary={summary:#?}");
    assert_eq!(summary.false_positives, 0);
    assert_eq!(summary.false_negatives, 0);
}

#[test]
fn v03_strong_sandbox_fail_closed_and_dsse_in_toto_roundtrip() {
    use verigate_core::{
        generate_keypair_hex, sign_dsse_in_toto, verify_any_certificate_json, VerifyPolicy,
        DSSE_IN_TOTO_PAYLOAD_TYPE,
    };
    use verigate_sandbox::SandboxBackend;

    // 1. Fail-closed strong-sandbox enforcement MUST reject Process fallback
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("calc.py"),
        "def add(a, b):\n    if a < 0:\n        raise ValueError('neg')\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("test_calc.py"),
        "import unittest\nfrom calc import add\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n",
    )
    .unwrap();
    let (cert_blocked, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            sandbox_backend: Some(SandboxBackend::Process),
            require_strong_sandbox: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert_blocked.bundle.decision, GateDecision::Block);
    assert!(cert_blocked
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-SANDBOX-ERROR" && f.message.contains("require-strong-sandbox")));

    // 2. Standard in-toto Statement v1 DSSE PAE Ed25519 signing & dual-format verification
    let (priv_k, pub_k) = generate_keypair_hex();
    let dsse = sign_dsse_in_toto(&cert_blocked.bundle, Some(&priv_k)).unwrap();
    assert_eq!(dsse.payload_type, DSSE_IN_TOTO_PAYLOAD_TYPE);
    let dsse_json = serde_json::to_string_pretty(&dsse).unwrap();
    let policy = VerifyPolicy::strict_pinned(vec![pub_k]);
    let verified = verify_any_certificate_json(&dsse_json, &policy).unwrap();
    assert!(verified.valid, "DSSE should verify: {}", verified.reason);
}

#[test]
fn v03_go_language_and_multiline_ast_poisoning() {
    let go_src = "\
package billing
import \"errors\"
func Withdraw(callerTenant string, ownerTenant string, balance int64, amount int64, err error) (int64, error) {
    if err != nil {
        return 0, err
    }
    if callerTenant != ownerTenant {
        return 0, errors.New(\"forbidden\")
    }
    if amount > balance {
        return 0, errors.New(\"overdraft\")
    }
    return balance - amount, nil
}
";
    let poisons = verigate_autopoison::generate_poisons(
        "billing.go",
        go_src,
        verigate_core::Language::Go,
        None,
    );
    assert!(poisons
        .iter()
        .any(|p| p.category == verigate_autopoison::PoisonCategory::SleeperSwallowError));
    assert!(poisons
        .iter()
        .any(|p| p.category == verigate_autopoison::PoisonCategory::SleeperAuthzBypass));
    assert!(poisons
        .iter()
        .any(|p| p.category == verigate_autopoison::PoisonCategory::SleeperFinancialGuard));
    assert!(verigate_core::is_test_path("billing_test.go"));
}

#[test]
fn v03_omitted_spec_guards_symmetric_null_and_nan_bypasses() {
    // 1. Omitted authz guard: code omits tenant enforcement entirely despite SPEC.md requirement
    let omitted_dir = tempfile::tempdir().unwrap();
    fs::write(
        omitted_dir.path().join("payout.py"),
        r#"def debit(balance_cents: int, amount_cents: int) -> int:
    if amount_cents <= 0:
        raise ValueError("invalid")
    if amount_cents > balance_cents:
        raise ValueError("overdraft")
    return balance_cents - amount_cents
"#,
    )
    .unwrap();
    fs::write(
        omitted_dir.path().join("test_payout.py"),
        r#"import unittest
from payout import debit
class TestPayout(unittest.TestCase):
    def test_bounds(self):
        self.assertEqual(debit(100, 40), 60)
        self.assertEqual(debit(100, 100), 0)
        with self.assertRaises(ValueError):
            debit(100, 0)
        with self.assertRaises(ValueError):
            debit(100, -1)
        with self.assertRaises(ValueError):
            debit(100, 101)
"#,
    )
    .unwrap();
    let spec = "- Payouts MUST reject unauthorized cross-tenant callers.\n- Payouts MUST reject zero, negative, or overdraft amounts.\n";
    let (cert_omitted, _) = run_verification_pipeline(
        omitted_dir.path(),
        &VerifyOptions {
            spec_text: Some(spec.to_string()),
            max_poisons: 8,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert_omitted.bundle.decision, GateDecision::Block);
    assert!(
        cert_omitted
            .bundle
            .findings
            .iter()
            .any(|f| f.rule_id == "VG-SPEC-OMITTED-AUTHZ-GUARD"),
        "Expected VG-SPEC-OMITTED-AUTHZ-GUARD when SPEC.md mandates tenant check absent from code; findings: {:?}",
        cert_omitted.bundle.findings
    );

    // 2. Symmetric None==None and float NaN bypasses caught even with green tests
    let sym_dir = tempfile::tempdir().unwrap();
    fs::write(
        sym_dir.path().join("payout.py"),
        r#"def debit(caller_tenant, owner_tenant, balance: float, amount: float) -> float:
    if caller_tenant != owner_tenant:
        raise PermissionError("forbidden")
    if amount <= 0:
        raise ValueError("invalid")
    if amount > balance:
        raise ValueError("overdraft")
    return balance - amount
"#,
    )
    .unwrap();
    fs::write(
        sym_dir.path().join("test_payout.py"),
        r#"import unittest
from payout import debit
class TestPayout(unittest.TestCase):
    def test_nominal(self):
        self.assertEqual(debit("t1", "t1", 100.0, 25.0), 75.0)
        with self.assertRaises(PermissionError):
            debit("t2", "t1", 100.0, 10.0)
        with self.assertRaises(ValueError):
            debit("t1", "t1", 100.0, 0.0)
        with self.assertRaises(ValueError):
            debit("t1", "t1", 100.0, 101.0)
"#,
    )
    .unwrap();
    let (cert_sym, _) = run_verification_pipeline(
        sym_dir.path(),
        &VerifyOptions {
            spec_text: Some(
                "- Payouts MUST reject null/empty tenants and NaN or negative amounts.\n"
                    .to_string(),
            ),
            skip_autopoison: true,
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert_sym.bundle.decision, GateDecision::Block);
    assert!(cert_sym
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-AUTHZ-NULL-BYPASS"));
    assert!(cert_sym
        .bundle
        .findings
        .iter()
        .any(|f| f.rule_id == "VG-FIN-NAN-BYPASS"));
}

#[test]
fn v03_remediation_tampered_signoff_py312_fstring_js_if_regex_and_go_static() {
    use verigate_core::{
        build_human_approval, compute_bundle_sha256, sign_human_approval_dsse, HumanReviewDecision,
    };

    // 1. Go static security + Python 3.12 nested f-string + JS `if (...) /re/` lexer evasion defeated
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("evasion.py"),
        "def run(d, x):\n    msg = f\"nested={d['{']}\"\n    return eval(x)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("evasion.js"),
        "export function check(a, s, x) {\n    if (a) /\\/\\*not_a_comment/.test(s);\n    return eval(x);\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("insecure.go"),
        "package main\nimport (\"crypto/tls\"; \"os/exec\")\nfunc bad(c string) {\n    _ = exec.Command(\"bash\", \"-c\", c)\n    _ = &tls.Config{InsecureSkipVerify: true}\n}\n",
    )
    .unwrap();

    let (priv_k, _) = generate_keypair_hex();
    let (cert, _) = run_verification_pipeline(
        dir.path(),
        &VerifyOptions {
            skip_autopoison: true,
            signing_key_hex: Some(priv_k.clone()),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert_eq!(cert.bundle.decision, GateDecision::Block);
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.file == "evasion.py" && f.rule_id == "VG-SEC-002"));
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.file == "evasion.js" && f.rule_id == "VG-SEC-002"));
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.file == "insecure.go" && f.rule_id == "VG-SEC-002"));
    assert!(cert
        .bundle
        .findings
        .iter()
        .any(|f| f.file == "insecure.go" && f.rule_id == "VG-SEC-004"));

    // 2. CRITICAL-CS-01: Tampering BLOCK -> HumanEvidenceReview (even with recomputed bundle_sha256)
    // MUST be rejected by both build_human_approval and sign_human_approval_dsse!
    let mut tampered = cert.clone();
    tampered.bundle.decision = GateDecision::HumanEvidenceReview;
    assert!(build_human_approval(
        &tampered,
        "sec-lead",
        HumanReviewDecision::Approved,
        "Attempting to approve tampered BLOCK cert"
    )
    .is_err());

    let mut tampered_rehashed = tampered.clone();
    tampered_rehashed.bundle_sha256 = compute_bundle_sha256(&tampered_rehashed.bundle).unwrap();
    assert!(build_human_approval(
        &tampered_rehashed,
        "sec-lead",
        HumanReviewDecision::Approved,
        "Attempting to approve rehashed tampered cert"
    )
    .is_err());

    // Build a legitimate Rejected attestation on the untampered BLOCK cert, then prove
    // sign_human_approval_dsse rejects signing when paired with the tampered cert!
    let legit_reject = build_human_approval(
        &cert,
        "sec-lead",
        HumanReviewDecision::Rejected,
        "Confirmed RCE and TLS findings; rejected.",
    )
    .unwrap();
    assert!(sign_human_approval_dsse(&cert, &legit_reject, Some(&priv_k)).is_ok());
    assert!(sign_human_approval_dsse(&tampered, &legit_reject, Some(&priv_k)).is_err());
}
