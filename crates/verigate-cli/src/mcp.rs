//! Hardened JSON-RPC 2.0 stdio MCP Server (`custodian mcp`).
//!
//! Security-by-Design controls (fixes CRIT-05, HIGH-12, H11, LOW-03):
//! - Strict `--workspace-root` canonicalized path confinement on every repo tool
//! - Disables arbitrary `test_cmd`/`old_cmd`/`new_cmd` host RCE over MCP (safe auto-detected runners only)
//! - Bounded 4 MiB stdin frame reader (blocks OOM DoS)
//! - Caps `max_poisons <= 64`
//! - Handles JSON-RPC `ping`, isolates per-request serialization errors, reads pinned signing key,
//!   and logs every MCP verification run straight into the shared Custodian Seal Run Ledger.

use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;
use verigate_autopoison::{
    parse_unified_diff, run_autopoisoning, AutopoisonConfig, RunnerNotAutoDetectedError,
};
use verigate_core::walker::{canonicalize_within_root, walk_repository, RepoWalkConfig};
use verigate_core::{
    build_escalation_ticket, sanitize_pr_metadata, sign_dsse_in_toto, verify_any_certificate_json,
    EscalationKind, VerifyPolicy, PRODUCT_NAME, TOOL_VERSION,
};
use verigate_oracle::audit_test_oracle;
use verigate_sandbox::SandboxConfig;
use verigate_server::{run_verification_pipeline, RunLedger, VerifyOptions, WorkspaceRegistry};
use zeroize::Zeroizing;

const MAX_MCP_LINE_BYTES: usize = 4 * 1024 * 1024;

pub struct McpConfig {
    pub workspace_roots: Vec<PathBuf>,
    pub denied_roots: Vec<PathBuf>,
    pub workspace_registry_path: PathBuf,
    pub lock_workspaces: bool,
    pub ledger_path: PathBuf,
    pub signing_key_hex: Option<Zeroizing<String>>,
    pub trusted_public_keys: Vec<String>,
}

fn effective_mcp_roots(cfg: &McpConfig) -> Vec<PathBuf> {
    let reg = WorkspaceRegistry::new(cfg.workspace_registry_path.clone());
    reg.resolve_effective(&cfg.workspace_roots, &cfg.denied_roots, !cfg.lock_workspaces)
        .0
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<Option<String>> {
    let mut buf = Vec::new();
    let mut limited = reader.by_ref().take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        // HIGH-04: Drain and discard remainder of oversized frame until '\n' or EOF so
        // tail bytes can never be smuggled as a subsequent JSON-RPC request!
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
        return Err(anyhow!("MCP JSON-RPC frame exceeds {max_bytes} byte limit"));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

pub fn serve_mcp_stdio(cfg: &McpConfig) -> Result<()> {
    if effective_mcp_roots(cfg).is_empty() && cfg.workspace_roots.is_empty() {
        return Err(anyhow!(
            "MCP server requires at least one --workspace-root or registered workspace"
        ));
    }
    let ledger = RunLedger::new(cfg.ledger_path.clone());
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();

    loop {
        let line = match read_bounded_line(&mut reader, MAX_MCP_LINE_BYTES) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": format!("Frame error: {e}") }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };

        let trimmed = line.trim().trim_start_matches('\u{FEFF}');
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Parse error: {e}") }
                });
                writeln!(stdout, "{err}")?;
                stdout.flush()?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

        // Per JSON-RPC 2.0: messages without `id` are notifications and receive no response
        let Some(id_val) = id else {
            continue;
        };

        let response = match method {
            "initialize" => {
                let requested_proto = req
                    .pointer("/params/protocolVersion")
                    .and_then(|v| v.as_str())
                    .unwrap_or("2024-11-05");
                let negotiated_proto = match requested_proto {
                    "2024-11-05" | "2025-03-26" | "2025-06-18" => requested_proto,
                    _ => "2024-11-05",
                };
                json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "protocolVersion": negotiated_proto,
                        "capabilities": { "tools": {} },
                        "serverInfo": {
                            "name": "custodian-seal-mcp",
                            "title": PRODUCT_NAME,
                            "version": TOOL_VERSION
                        }
                    }
                })
            }
            "ping" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {}
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": { "tools": tool_definitions() }
            }),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(name, &args, cfg, &ledger) {
                    Ok(payload) => match serde_json::to_string_pretty(&payload) {
                        Ok(txt) => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {
                                "content": [{ "type": "text", "text": txt }],
                                "isError": false
                            }
                        }),
                        Err(e) => json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": { "code": -32603, "message": format!("Serialization error: {e}") }
                        }),
                    },
                    Err(e) => json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Custodian Seal tool error: {e}") }],
                            "isError": true
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        };

        writeln!(stdout, "{response}")?;
        stdout.flush()?;
    }

    Ok(())
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "verigate_verify",
            "description": "Custodian Seal full risk-tiered verification (fresh per-run hermetic sandboxes, SPINE framing/Trojan-Unicode scanner, static/vacuity audit, comment-immune BlindSpotEval audit, polyglot Code & Oracle Autopoisoning, and Ed25519 certificate).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string", "description": "Path inside configured --workspace-root" },
                    "pr_metadata": { "type": "string" },
                    "spec_text": { "type": "string" },
                    "diff_text": { "type": "string" },
                    "max_poisons": { "type": "integer", "default": 16, "maximum": 64 },
                    "skip_autopoison": { "type": "boolean", "default": false },
                    "timeout_ms": { "type": "integer", "default": 25000, "minimum": 1000, "maximum": 300000 },
                    "require_strong_sandbox": { "type": "boolean", "default": false },
                    "include_dsse": { "type": "boolean", "default": false, "description": "Also emit standard in-toto Statement v1 DSSE PAE envelope" }
                },
                "required": ["repo_path"]
            }
        },
        {
            "name": "verigate_autopoison",
            "description": "Runs tree-sitter AST + sleeper-bug polyglot Code & Oracle Autopoisoning (Rust, Python, JS/TS, Go) inside isolated per-mutant sandboxes using safe auto-detected runners only.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string" },
                    "diff_text": { "type": "string", "description": "Optional unified git diff to scope poisons strictly to changed lines" },
                    "max_poisons": { "type": "integer", "default": 16, "maximum": 64 },
                    "require_strong_sandbox": { "type": "boolean", "default": false }
                },
                "required": ["repo_path"]
            }
        },
        {
            "name": "verigate_sanitize_pr",
            "description": "SPINE-aligned multi-line PR framing-bias & invisible Unicode/Variation-Selector/Trojan-Bidi stripper.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "raw_text": { "type": "string" }
                },
                "required": ["raw_text"]
            }
        },
        {
            "name": "verigate_audit_oracle",
            "description": "Comment-immune BlindSpotEval obligation matrix & tautological-test auditor for a confined repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_path": { "type": "string" },
                    "has_authz_surface": { "type": "boolean", "default": true }
                },
                "required": ["repo_path"]
            }
        },
        {
            "name": "verigate_verify_cert",
            "description": "Strict fail-closed Ed25519 verifier supporting BOTH native Custodian Seal certificates AND standard in-toto Statement v1 DSSE PAE envelopes (exposing artifact_kind, gate_decision, and human_decision).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "certificate_json": { "type": "string" },
                    "trusted_public_keys": { "type": "array", "items": { "type": "string" } },
                    "expected_target_sha256": { "type": "string", "description": "Optional repository target_sha256 binding check" },
                    "require_human_approval": { "type": "boolean", "default": false, "description": "Fail closed unless artifact_kind is human_approval with decision approved" },
                    "fail_on_blocked": { "type": "boolean", "default": true, "description": "Fail closed if gate_decision is block or human_decision is rejected (default: true; pass false to inspect signed BLOCK certificates)" }
                },
                "required": ["certificate_json"]
            }
        },
        {
            "name": "verigate_escalate",
            "description": "Emits a length-prefixed SHA-256 sealed Escalation Channel ticket (arXiv:2608.29460) when an agent detects a spec conflict or broken test oracle instead of reward-hacking.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["spec_conflict", "broken_test_oracle", "missing_context", "ambiguous_contract", "unsafe_permission_request"] },
                    "summary": { "type": "string" },
                    "affected_files": { "type": "array", "items": { "type": "string" } },
                    "conflicting_evidence": { "type": "string" },
                    "recommended_resolution": { "type": "string" }
                },
                "required": ["kind", "summary", "conflicting_evidence", "recommended_resolution"]
            }
        },
        {
            "name": "verigate_metrics",
            "description": "Returns longitudinal dogfood precision metrics computed strictly from real persisted ledger runs (catches, true assertion kill rate, AST stillborn rate, pinned key & strong sandbox ratios, per-repo history).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }
    ])
}

fn require_non_empty_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    let val = args
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if val.is_empty() {
        return Err(anyhow!("missing required non-empty argument: {key}"));
    }
    Ok(val)
}

fn dispatch_tool(name: &str, args: &Value, cfg: &McpConfig, ledger: &RunLedger) -> Result<Value> {
    match name {
        "verigate_verify" => {
            let repo_raw = PathBuf::from(require_non_empty_str(args, "repo_path")?);
            let allowed = effective_mcp_roots(cfg);
            let repo = canonicalize_within_root(&repo_raw, &allowed)?;
            let opts = VerifyOptions {
                pr_metadata_text: args
                    .get("pr_metadata")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                spec_text: args
                    .get("spec_text")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                diff_text: args
                    .get("diff_text")
                    .and_then(|v| v.as_str())
                    .map(String::from),
                max_poisons: args
                    .get("max_poisons")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(16)
                    .clamp(1, 64) as usize,
                skip_autopoison: args
                    .get("skip_autopoison")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                timeout_ms: args
                    .get("timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(25_000)
                    .clamp(1_000, 300_000),
                require_strong_sandbox: args
                    .get("require_strong_sandbox")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false),
                signing_key_hex: cfg.signing_key_hex.clone(),
                ..VerifyOptions::default()
            };
            let include_dsse = args
                .get("include_dsse")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let (cert, _) = run_verification_pipeline(&repo, &opts)?;
            let _ = ledger.append("mcp", &cert);
            if include_dsse {
                let dsse = sign_dsse_in_toto(
                    &cert.bundle,
                    cfg.signing_key_hex.as_deref().map(|s| s.as_str()),
                )?;
                Ok(json!({ "certificate": cert, "dsse": dsse }))
            } else {
                Ok(serde_json::to_value(&cert)?)
            }
        }
        "verigate_autopoison" => {
            let repo_raw = PathBuf::from(require_non_empty_str(args, "repo_path")?);
            let allowed = effective_mcp_roots(cfg);
            let repo = canonicalize_within_root(&repo_raw, &allowed)?;
            let diff_lines = args
                .get("diff_text")
                .and_then(|v| v.as_str())
                .map(parse_unified_diff)
                .filter(|m| !m.is_empty());
            let mut sb = SandboxConfig::default();
            if args
                .get("require_strong_sandbox")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                sb.require_strong_sandbox = true;
            }
            // Security-by-Design (CRIT-05): arbitrary `test_cmd` is intentionally disallowed over MCP
            let ap_cfg = AutopoisonConfig {
                max_poisons: args
                    .get("max_poisons")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(16)
                    .clamp(1, 64) as usize,
                test_command: None,
                diff_lines,
                sandbox: sb,
                ..AutopoisonConfig::default()
            };
            match run_autopoisoning(&repo, &ap_cfg) {
                Ok(rep) => Ok(serde_json::to_value(&rep)?),
                Err(e) => {
                    if let Some(unsupported) = e.downcast_ref::<RunnerNotAutoDetectedError>() {
                        Ok(json!({
                            "status": "unverified",
                            "decision": "human_evidence_review",
                            "obligation": "OBL-POISON-01",
                            "detected_harness": unsupported.detected_harness,
                            "test_files_found": unsupported.test_files_found,
                            "reason": unsupported.message,
                            "guidance": "Use verigate_verify (degrades cleanly to HUMAN_EVIDENCE_REVIEW) or run custodian CLI with --test-cmd."
                        }))
                    } else {
                        Err(e)
                    }
                }
            }
        }
        "verigate_sanitize_pr" => {
            let raw = require_non_empty_str(args, "raw_text")?;
            Ok(serde_json::to_value(sanitize_pr_metadata(raw))?)
        }
        "verigate_audit_oracle" => {
            let repo_raw = PathBuf::from(require_non_empty_str(args, "repo_path")?);
            let allowed = effective_mcp_roots(cfg);
            let repo = canonicalize_within_root(&repo_raw, &allowed)?;
            let has_authz = args
                .get("has_authz_surface")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let (files, _) = walk_repository(&repo, &RepoWalkConfig::default())?;
            let pairs: Vec<(String, String)> = files
                .into_iter()
                .filter_map(|f| f.content.map(|c| (f.rel_path, c)))
                .collect();
            Ok(serde_json::to_value(audit_test_oracle(&pairs, has_authz))?)
        }
        "verigate_verify_cert" => {
            let raw = require_non_empty_str(args, "certificate_json")?;
            let caller_keys: Vec<String> = args
                .get("trusted_public_keys")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            // HIGH-03: When the MCP server has configured pinned keys, NEVER allow callers
            // to widen or replace the server's trust root (strict intersection only!).
            let trusted = if !cfg.trusted_public_keys.is_empty() {
                if caller_keys.is_empty() {
                    cfg.trusted_public_keys.clone()
                } else {
                    cfg.trusted_public_keys
                        .iter()
                        .filter(|k| caller_keys.iter().any(|ck| ck.eq_ignore_ascii_case(k)))
                        .cloned()
                        .collect()
                }
            } else {
                caller_keys
            };
            let mut policy = VerifyPolicy::strict_pinned(trusted);
            policy.expected_target_sha256 = args
                .get("expected_target_sha256")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let mut check = verify_any_certificate_json(raw, &policy)?;
            let require_human = args
                .get("require_human_approval")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let fail_on_blocked = args
                .get("fail_on_blocked")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if check.valid
                && require_human
                && (check.artifact_kind.as_deref() != Some("human_approval")
                    || check.human_decision.as_deref() != Some("approved"))
            {
                check.valid = false;
                check.reason = format!(
                    "REQUIRE_HUMAN_APPROVAL_FAILED: expected approved human_approval DSSE, got artifact_kind={:?}, human_decision={:?}",
                    check.artifact_kind, check.human_decision
                );
            } else if check.valid
                && fail_on_blocked
                && (check.gate_decision.as_deref() == Some("block")
                    || check.human_decision.as_deref() == Some("rejected"))
            {
                check.valid = false;
                check.reason = format!(
                    "NON_PASSING_VERDICT: envelope carries non-passing verdict (gate_decision={:?}, human_decision={:?})",
                    check.gate_decision, check.human_decision
                );
            }
            Ok(serde_json::to_value(check)?)
        }
        "verigate_escalate" => {
            let kind: EscalationKind = serde_json::from_value(
                args.get("kind")
                    .cloned()
                    .ok_or_else(|| anyhow!("missing required argument: kind"))?,
            )?;
            let summary = require_non_empty_str(args, "summary")?.to_string();
            let evidence = require_non_empty_str(args, "conflicting_evidence")?.to_string();
            let resolution = require_non_empty_str(args, "recommended_resolution")?.to_string();
            let affected_files = args
                .get("affected_files")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            Ok(serde_json::to_value(build_escalation_ticket(
                kind,
                summary,
                affected_files,
                evidence,
                resolution,
            ))?)
        }
        "verigate_metrics" => Ok(serde_json::to_value(ledger.compute_metrics())?),
        other => Err(anyhow!("unknown Custodian Seal MCP tool: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verigate_core::generate_keypair_hex;

    fn test_mcp_config(root: PathBuf, priv_key: Zeroizing<String>, pub_key: String) -> McpConfig {
        McpConfig {
            workspace_roots: vec![root.clone()],
            denied_roots: Vec::new(),
            workspace_registry_path: root.join("workspaces.json"),
            lock_workspaces: true,
            ledger_path: root.join("ledger.jsonl"),
            signing_key_hex: Some(priv_key),
            trusted_public_keys: vec![pub_key],
        }
    }

    #[test]
    fn mcp_verify_cert_fails_closed_on_block_by_default_and_allows_explicit_override() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("vuln.py"),
            "def run(x):\n    return eval(x)\n",
        )
        .unwrap();
        let (priv_key, pub_key) = generate_keypair_hex();
        let cfg = test_mcp_config(dir.path().to_path_buf(), priv_key, pub_key);
        let ledger = RunLedger::new(cfg.ledger_path.clone());

        let verified_val = dispatch_tool(
            "verigate_verify",
            &json!({
                "repo_path": dir.path().to_string_lossy(),
                "skip_autopoison": true
            }),
            &cfg,
            &ledger,
        )
        .unwrap();
        assert_eq!(verified_val["bundle"]["decision"], "block");
        let cert_json = serde_json::to_string(&verified_val).unwrap();

        // Default call (no fail_on_blocked arg) MUST fail closed on signed BLOCK certificate
        let default_check = dispatch_tool(
            "verigate_verify_cert",
            &json!({ "certificate_json": cert_json }),
            &cfg,
            &ledger,
        )
        .unwrap();
        assert_eq!(
            default_check["valid"], false,
            "default verigate_verify_cert must fail closed on BLOCK cert: {default_check}"
        );
        assert_eq!(default_check["gate_decision"], "block");
        assert!(default_check["reason"]
            .as_str()
            .unwrap_or("")
            .contains("NON_PASSING_VERDICT"));

        // Explicit fail_on_blocked: false override MUST allow inspecting the signed BLOCK cert
        let override_check = dispatch_tool(
            "verigate_verify_cert",
            &json!({
                "certificate_json": cert_json,
                "fail_on_blocked": false
            }),
            &cfg,
            &ledger,
        )
        .unwrap();
        assert_eq!(
            override_check["valid"], true,
            "explicit fail_on_blocked: false should verify valid BLOCK cert: {override_check}"
        );
        assert_eq!(override_check["gate_decision"], "block");
    }

    #[test]
    fn mcp_verify_vitest_repo_degrades_to_human_evidence_review_without_sandbox_block() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("math.ts"),
            "export function add(a: number, b: number): number {\n    if (a < 0) { throw new Error('neg'); }\n    return a + b;\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("math.test.ts"),
            "import { describe, it, expect } from 'vitest';\nimport { add } from './math';\ndescribe('add', () => {\n  it('checks values and bounds', () => {\n    expect(add(2, 3)).toBe(5);\n    expect(add(0, 1)).toBe(1);\n    expect(() => add(-1, 1)).toThrow();\n    expect(null).toBeNull();\n    expect('').toBe('');\n  });\n});\n",
        )
        .unwrap();
        let (priv_key, pub_key) = generate_keypair_hex();
        let cfg = test_mcp_config(dir.path().to_path_buf(), priv_key, pub_key);
        let ledger = RunLedger::new(cfg.ledger_path.clone());

        let result = dispatch_tool(
            "verigate_verify",
            &json!({ "repo_path": dir.path().to_string_lossy() }),
            &cfg,
            &ledger,
        )
        .unwrap();

        assert_eq!(
            result["bundle"]["decision"], "human_evidence_review",
            "Vitest repo must degrade cleanly to human_evidence_review, got: {result}"
        );
        let findings = result["bundle"]["findings"].as_array().unwrap();
        assert!(
            !findings
                .iter()
                .any(|f| f["rule_id"] == "VG-SANDBOX-ERROR"),
            "Vitest repo must NOT emit Critical VG-SANDBOX-ERROR: {findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f["rule_id"] == "VG-POISON-UNSUPPORTED-RUNNER" && f["severity"] == "info"),
            "Vitest repo must emit info VG-POISON-UNSUPPORTED-RUNNER: {findings:?}"
        );
        let obl_unverified = result["bundle"]["claim_dag"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|c| c["obligations"].as_array().unwrap().iter())
            .any(|o| o["obligation_id"] == "OBL-POISON-01" && o["status"] == "unverified");
        assert!(
            obl_unverified,
            "OBL-POISON-01 must be explicitly marked unverified in claim_dag"
        );
    }
}
