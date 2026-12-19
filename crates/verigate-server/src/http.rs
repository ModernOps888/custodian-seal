//! Hardened Axum HTTP Server for the Custodian Seal Swiss-Watch Verification Cockpit.
//!
//! Security-by-Design controls:
//! - Loopback bind (`127.0.0.1`) enforced unless explicit `--allow-remote-unsafe` is passed
//! - Strict `Host` header validation middleware on all routes (blocks DNS rebinding — HIGH-01)
//! - Fail-closed CSRF verification (`Sec-Fetch-Site`, `Origin`, and per-session `X-Custodian-Token`) on all `POST /api/*` routes
//! - Concurrency cap (`tokio::sync::Semaphore`, max 2 concurrent assays/incident suites -> 429 on saturation — HIGH-02)
//! - Strict `canonicalize_within_root` workspace confinement on `POST /api/verify` (403 outside root)
//! - Zero arbitrary command execution over HTTP (safe auto-detected runners only)
//! - Strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`
//! - 2 MiB body cap + never exposes private signing key over API (derived public key only)

use crate::github::{clone_github_ephemeral, parse_github_target};
use crate::incidents::{
    list_incident_catalog, run_all_enterprise_incidents_with_key,
    run_single_enterprise_incident_with_key,
};
use crate::ledger::RunLedger;
use crate::orchestrator::{run_verification_pipeline, VerifyOptions};
use crate::workspaces::{
    pick_folder_native, ResolvedWorkspaceItem, WorkspaceRegistry,
};
use anyhow::{anyhow, Result};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Semaphore;
use verigate_core::walker::canonicalize_within_root;
use verigate_core::{
    build_human_approval, generate_keypair_hex, render_markdown_evidence_packet, render_sarif,
    sanitize_pr_metadata, sanitize_terminal, sign_dsse_in_toto, sign_human_approval_dsse,
    verify_any_certificate_json, HumanReviewDecision, VerifyPolicy, PRODUCT_NAME, TOOL_VERSION,
};
use verigate_sandbox::SandboxBackend;
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLES_CSS: &str = include_str!("ui/styles.css");
const APP_JS: &str = include_str!("ui/app.js");

#[derive(Clone)]
pub struct CockpitConfig {
    pub host: String,
    pub port: u16,
    pub allow_remote_unsafe: bool,
    pub workspace_roots: Vec<PathBuf>,
    pub denied_roots: Vec<PathBuf>,
    pub workspace_registry_path: PathBuf,
    pub lock_workspaces: bool,
    pub ledger_path: PathBuf,
    pub signing_key_hex: Option<Zeroizing<String>>,
}

struct AppState {
    port: u16,
    allow_remote_unsafe: bool,
    csrf_token: String,
    cli_workspace_roots: Vec<PathBuf>,
    denied_roots: Vec<PathBuf>,
    workspace_registry: WorkspaceRegistry,
    lock_workspaces: bool,
    ledger: RunLedger,
    signing_key_hex: Zeroizing<String>,
    public_key_hex: String,
    ephemeral_session_key: bool,
    sandbox_backend: SandboxBackend,
    exec_semaphore: Arc<Semaphore>,
}

impl AppState {
    fn effective_workspaces(&self) -> (Vec<PathBuf>, Vec<ResolvedWorkspaceItem>) {
        self.workspace_registry.resolve_effective(
            &self.cli_workspace_roots,
            &self.denied_roots,
            !self.lock_workspaces,
        )
    }
}

fn detect_default_reviewer() -> String {
    let raw = std::env::var("CUSTODIAN_REVIEWER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    sanitize_terminal(&raw).trim().to_string()
}

fn derive_public_key_hex(priv_hex: &str) -> Result<String> {
    let decoded = Zeroizing::new(
        hex::decode(priv_hex.trim()).map_err(|e| anyhow!("invalid signing key hex: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(anyhow!("signing key must be 32 bytes (64 hex chars)"));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    let sk = SigningKey::from_bytes(&arr);
    Ok(hex::encode(sk.verifying_key().to_bytes()))
}

async fn security_headers_middleware(req: axum::extract::Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn is_allowed_loopback_host(host: &str, port: u16) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || lower == format!("[::1]:{port}")
}

/// Blocks DNS-rebinding attacks against the localhost Cockpit (HIGH-01).
async fn host_guard_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if !state.allow_remote_unsafe {
        let valid_host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|h| is_allowed_loopback_host(h, state.port))
            .unwrap_or(false);
        if !valid_host {
            return (
                StatusCode::FORBIDDEN,
                Json(
                    serde_json::json!({ "error": "Invalid Host header (loopback host required)" }),
                ),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Fail-closed CSRF + Same-Origin guard for all mutating POST routes (HIGH-01).
fn verify_same_origin(headers: &HeaderMap, state: &AppState) -> Result<(), (StatusCode, String)> {
    // 1. Reject cross-site Fetch Metadata
    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "invalid Sec-Fetch-Site header".into(),
            ));
        };
        if sfs != "same-origin" && sfs != "none" {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-site request blocked by Sec-Fetch-Site policy".into(),
            ));
        }
    }

    // 2. Reject invalid or non-loopback Origin header (fail-closed on non-ASCII)
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let Ok(origin) = origin_val.to_str() else {
            return Err((StatusCode::FORBIDDEN, "invalid Origin header".into()));
        };
        if !state.allow_remote_unsafe {
            let ok = origin == format!("http://127.0.0.1:{}", state.port)
                || origin == format!("http://localhost:{}", state.port)
                || origin == format!("http://[::1]:{}", state.port);
            if !ok {
                return Err((
                    StatusCode::FORBIDDEN,
                    "cross-origin request rejected".into(),
                ));
            }
        }
    }

    // 3. Require matching per-session X-Custodian-Token (blocks no-Origin form/fetch CSRF)
    let token = headers
        .get("x-custodian-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct_eq(token.as_bytes(), state.csrf_token.as_bytes()) {
        return Err((
            StatusCode::FORBIDDEN,
            "missing or invalid X-Custodian-Token CSRF header".into(),
        ));
    }

    Ok(())
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

#[derive(Serialize)]
struct HealthResponse {
    product: &'static str,
    version: &'static str,
    sandbox_backend: &'static str,
    isolation_grade: &'static str,
    pinned_public_key_hex: String,
    ephemeral_session_key: bool,
    csrf_token: String,
    workspace_roots: Vec<String>,
    workspaces: Vec<ResolvedWorkspaceItem>,
    workspaces_locked: bool,
    workspaces_path: String,
    default_reviewer: String,
    ledger_path: String,
    incident_count: usize,
}

async fn api_health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let (roots, workspaces) = state.effective_workspaces();
    Json(HealthResponse {
        product: PRODUCT_NAME,
        version: TOOL_VERSION,
        sandbox_backend: state.sandbox_backend.as_str(),
        isolation_grade: state.sandbox_backend.isolation_grade(),
        pinned_public_key_hex: state.public_key_hex.clone(),
        ephemeral_session_key: state.ephemeral_session_key,
        csrf_token: state.csrf_token.clone(),
        workspace_roots: roots.iter().map(|p| p.display().to_string()).collect(),
        workspaces,
        workspaces_locked: state.lock_workspaces,
        workspaces_path: state.workspace_registry.path().display().to_string(),
        default_reviewer: detect_default_reviewer(),
        ledger_path: state.ledger.path().display().to_string(),
        incident_count: list_incident_catalog().len(),
    })
}

async fn api_runs(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let ledger = state.ledger.clone();
    let (entries, approvals) = tokio::task::spawn_blocking(move || {
        (ledger.list_recent(40), ledger.approvals_by_cert_sha())
    })
    .await
    .unwrap_or_default();
    Json(serde_json::json!({ "runs": entries, "approvals": approvals }))
}

async fn api_workspaces_list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let (_, workspaces) = state.effective_workspaces();
    Json(serde_json::json!({
        "workspaces": workspaces,
        "locked": state.lock_workspaces,
        "registry_path": state.workspace_registry.path().display().to_string()
    }))
}

#[derive(Deserialize)]
struct WorkspacePathRequest {
    path: String,
}

async fn api_workspaces_add(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WorkspacePathRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    if state.lock_workspaces {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Workspace registry is locked (--lock-workspaces); add repositories via CLI flags instead"
            })),
        )
            .into_response();
    }
    let reg = state.workspace_registry.clone();
    let denied = state.denied_roots.clone();
    let raw_path = PathBuf::from(req.path.trim());
    let res = tokio::task::spawn_blocking(move || reg.add_workspace(&raw_path, &denied)).await;
    match res {
        Ok(Ok(entry)) => {
            let (_, workspaces) = state.effective_workspaces();
            Json(serde_json::json!({ "added": entry, "workspaces": workspaces })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e}") })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Internal workspace registry worker error" })),
        )
            .into_response(),
    }
}

async fn api_workspaces_browse(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    if state.lock_workspaces || state.allow_remote_unsafe {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Native folder browser is disabled when workspaces are locked or remote mode is active"
            })),
        )
            .into_response();
    }
    match tokio::task::spawn_blocking(pick_folder_native).await {
        Ok(Ok(Some(path))) => Json(serde_json::json!({
            "path": path.display().to_string(),
            "cancelled": false
        }))
        .into_response(),
        Ok(Ok(None)) => Json(serde_json::json!({
            "path": null,
            "cancelled": true
        }))
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e}") })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Native folder picker worker failed" })),
        )
            .into_response(),
    }
}

async fn api_workspaces_remove(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WorkspacePathRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    if state.lock_workspaces {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Workspace registry is locked (--lock-workspaces)"
            })),
        )
            .into_response();
    }
    let reg = state.workspace_registry.clone();
    let raw_path = PathBuf::from(req.path.trim());
    match tokio::task::spawn_blocking(move || reg.remove_workspace(&raw_path)).await {
        Ok(Ok(removed)) => {
            let (_, workspaces) = state.effective_workspaces();
            Json(serde_json::json!({ "removed": removed, "workspaces": workspaces })).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e}") })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Internal workspace registry worker error" })),
        )
            .into_response(),
    }
}

async fn api_metrics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let ledger = state.ledger.clone();
    let metrics = tokio::task::spawn_blocking(move || ledger.compute_metrics())
        .await
        .unwrap_or_default();
    Json(metrics)
}

async fn api_incidents_catalog() -> impl IntoResponse {
    Json(serde_json::json!({ "incidents": list_incident_catalog() }))
}

#[derive(Deserialize)]
struct VerifyApiRequest {
    repo_path: String,
    pr_metadata: Option<String>,
    spec_text: Option<String>,
    diff_text: Option<String>,
    max_poisons: Option<usize>,
    skip_autopoison: Option<bool>,
}

async fn api_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VerifyApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    let Ok(_permit) = state.exec_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Verification engine busy (max 2 concurrent jobs); retry shortly" })),
        )
            .into_response();
    };

    let requested = PathBuf::from(req.repo_path.trim());
    let (allowed_roots, _) = state.effective_workspaces();
    let canon = match canonicalize_within_root(&requested, &allowed_roots) {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": "Target path is outside allowed workspace roots or inaccessible" })),
            )
                .into_response();
        }
    };

    let opts = VerifyOptions {
        pr_metadata_text: req.pr_metadata.filter(|s| !s.trim().is_empty()),
        spec_text: req.spec_text.filter(|s| !s.trim().is_empty()),
        diff_text: req.diff_text.filter(|s| !s.trim().is_empty()),
        max_poisons: req.max_poisons.unwrap_or(20).clamp(1, 64),
        skip_autopoison: req.skip_autopoison.unwrap_or(false),
        signing_key_hex: Some(state.signing_key_hex.clone()),
        signing_key_ephemeral: state.ephemeral_session_key,
        ..VerifyOptions::default()
    };

    let ledger = state.ledger.clone();
    let res = tokio::task::spawn_blocking(move || run_verification_pipeline(&canon, &opts)).await;

    match res {
        Ok(Ok((cert, _))) => {
            let _ = ledger.append("gui", &cert);
            let markdown = render_markdown_evidence_packet(&cert);
            let sarif = render_sarif(&cert);
            let dsse = sign_dsse_in_toto(&cert.bundle, Some(&state.signing_key_hex)).ok();
            Json(serde_json::json!({
                "certificate": cert,
                "dsse": dsse,
                "markdown": markdown,
                "sarif": sarif
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Verification failed: {e}") })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Internal verification worker error" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct VerifyGitHubApiRequest {
    github_url: String,
    pr_metadata: Option<String>,
    spec_text: Option<String>,
    max_poisons: Option<usize>,
    skip_autopoison: Option<bool>,
}

async fn api_verify_github(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VerifyGitHubApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    let target = match parse_github_target(&req.github_url) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Invalid GitHub target: {e}") })),
            )
                .into_response();
        }
    };

    let Ok(_permit) = state.exec_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Verification engine busy (max 2 concurrent jobs); retry shortly" })),
        )
            .into_response();
    };

    let opts = VerifyOptions {
        pr_metadata_text: req.pr_metadata.filter(|s| !s.trim().is_empty()),
        spec_text: req.spec_text.filter(|s| !s.trim().is_empty()),
        max_poisons: req.max_poisons.unwrap_or(16).clamp(1, 64),
        skip_autopoison: req.skip_autopoison.unwrap_or(false),
        signing_key_hex: Some(state.signing_key_hex.clone()),
        signing_key_ephemeral: state.ephemeral_session_key,
        ..VerifyOptions::default()
    };

    let ledger = state.ledger.clone();
    let sk = state.signing_key_hex.clone();
    let display = target.display_name();
    let res = tokio::task::spawn_blocking(move || {
        let cloned = clone_github_ephemeral(&target)?;
        let mut run_opts = opts;
        run_opts.target_name_override = Some(cloned.display_name.clone());
        run_opts.git_commit_sha_override = cloned.commit_sha.clone();
        let (cert, _) = run_verification_pipeline(&cloned.repo_path, &run_opts)?;
        // `cloned` drops here and deletes the temporary checkout directory immediately
        Ok::<_, anyhow::Error>(cert)
    })
    .await;

    match res {
        Ok(Ok(cert)) => {
            let _ = ledger.append("gui_github", &cert);
            let markdown = render_markdown_evidence_packet(&cert);
            let sarif = render_sarif(&cert);
            let dsse = sign_dsse_in_toto(&cert.bundle, Some(&sk)).ok();
            Json(serde_json::json!({
                "certificate": cert,
                "dsse": dsse,
                "markdown": markdown,
                "sarif": sarif,
                "github_target": display
            }))
            .into_response()
        }
        Ok(Err(e)) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("{e}") })),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Internal GitHub verification worker error" })),
        )
            .into_response(),
    }
}

async fn api_approvals_list(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let ledger = state.ledger.clone();
    let approvals = tokio::task::spawn_blocking(move || ledger.list_approvals(50))
        .await
        .unwrap_or_default();
    Json(serde_json::json!({ "approvals": approvals }))
}

#[derive(Deserialize)]
struct HumanApproveApiRequest {
    certificate_sha256: String,
    reviewer: String,
    decision: String, // "approved" | "rejected"
    rationale: String,
}

async fn api_approve(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<HumanApproveApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    let decision = match req.decision.trim().to_ascii_lowercase().as_str() {
        "approved" | "approve" => HumanReviewDecision::Approved,
        "rejected" | "reject" => HumanReviewDecision::Rejected,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": format!("Invalid decision `{other}`; expected `approved` or `rejected`")
                })),
            )
                .into_response();
        }
    };

    let ledger = state.ledger.clone();
    let cert_sha = req.certificate_sha256.trim().to_string();
    let sk = state.signing_key_hex.clone();
    let reviewer = req.reviewer;
    let rationale = req.rationale;

    let res = tokio::task::spawn_blocking(move || {
        let Some(cert) = ledger.find_certificate_by_sha256(&cert_sha) else {
            return Err((
                StatusCode::NOT_FOUND,
                "Certificate SHA-256 not found in local run ledger; run verification first"
                    .to_string(),
            ));
        };
        let approval =
            build_human_approval(&cert, &reviewer, decision, &rationale).map_err(|e| {
                let msg = format!("{e}");
                let code = if msg.contains("BLOCK_CANNOT_BE_APPROVED") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                (code, msg)
            })?;
        let dsse = sign_human_approval_dsse(&approval, Some(&sk))
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("signing failed: {e}")))?;
        let record = ledger
            .append_approval(&approval, &dsse)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("ledger write failed: {e}")))?;
        Ok(record)
    })
    .await;

    match res {
        Ok(Ok(record)) => Json(serde_json::json!({
            "record": record,
            "approval": record.approval,
            "dsse": record.dsse
        }))
        .into_response(),
        Ok(Err((code, msg))) => (code, Json(serde_json::json!({ "error": msg }))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Internal human-approval worker error" })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct IncidentRunRequest {
    incident_id: Option<String>,
}

async fn api_incidents_run(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IncidentRunRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    let Ok(_permit) = state.exec_semaphore.clone().try_acquire_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "Verification engine busy (max 2 concurrent jobs); retry shortly" })),
        )
            .into_response();
    };

    let ledger = state.ledger.clone();
    let sk = Some(state.signing_key_hex.clone());
    let eph = state.ephemeral_session_key;
    match req.incident_id {
        Some(id) if !id.trim().is_empty() => {
            let res = tokio::task::spawn_blocking(move || {
                run_single_enterprise_incident_with_key(&id, sk, eph)
            })
            .await;
            match res {
                Ok(Ok(item)) => {
                    if let Some(ref c) = item.certificate {
                        let _ = ledger.append("incident_lab", c);
                    }
                    Json(serde_json::json!({ "result": item })).into_response()
                }
                Ok(Err(e)) => (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": format!("{e}") })),
                )
                    .into_response(),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "Internal incident worker error" })),
                )
                    .into_response(),
            }
        }
        _ => {
            let res =
                tokio::task::spawn_blocking(move || run_all_enterprise_incidents_with_key(sk, eph))
                    .await;
            match res {
                Ok(Ok(summary)) => {
                    for r in &summary.results {
                        if let Some(ref c) = r.certificate {
                            let _ = ledger.append("incident_lab", c);
                        }
                    }
                    Json(serde_json::json!({ "summary": summary })).into_response()
                }
                Ok(Err(e)) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": format!("{e}") })),
                )
                    .into_response(),
                Err(_) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "Internal incident suite error" })),
                )
                    .into_response(),
            }
        }
    }
}

#[derive(Deserialize)]
struct CertVerifyApiRequest {
    certificate_json: String,
    trusted_public_key_hex: Option<String>,
    allow_ephemeral_unsafe: Option<bool>,
}

async fn api_cert_verify(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CertVerifyApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }

    // HIGH-03: When the server is configured with a real pinned signing key, NEVER allow
    // untrusted HTTP requests to widen the trust root or enable ephemeral bypass!
    let policy = if !state.ephemeral_session_key {
        VerifyPolicy::strict_pinned(vec![state.public_key_hex.clone()])
    } else {
        let requested_key = req
            .trusted_public_key_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&state.public_key_hex);
        let mut p = VerifyPolicy::strict_pinned(vec![requested_key.to_string()]);
        // In local dev mode, allow_ephemeral_unsafe is permitted ONLY when checking against
        // the cockpit's own session public key.
        p.allow_ephemeral_unsafe =
            req.allow_ephemeral_unsafe.unwrap_or(false) && requested_key == state.public_key_hex;
        p
    };

    match verify_any_certificate_json(&req.certificate_json, &policy) {
        Ok(check) => Json(check).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("Invalid Certificate or DSSE JSON: {e}") })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SanitizeApiRequest {
    raw_text: String,
}

async fn api_sanitize(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SanitizeApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    Json(sanitize_pr_metadata(&req.raw_text)).into_response()
}

pub async fn serve_cockpit(cfg: CockpitConfig) -> Result<()> {
    let reg_check = WorkspaceRegistry::new(cfg.workspace_registry_path.clone());
    let (initial_roots, _) =
        reg_check.resolve_effective(&cfg.workspace_roots, &cfg.denied_roots, !cfg.lock_workspaces);
    if initial_roots.is_empty() && cfg.workspace_roots.is_empty() {
        return Err(anyhow!(
            "at least one --workspace-root or registered workspace is required for Custodian Seal server"
        ));
    }

    let ip: IpAddr = cfg
        .host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .map_err(|e| anyhow!("invalid bind host `{}`: {e}", cfg.host))?;
    let requested_addr = SocketAddr::new(ip, cfg.port);
    if !requested_addr.ip().is_loopback() && !cfg.allow_remote_unsafe {
        return Err(anyhow!(
            "refusing to bind Custodian Seal Cockpit to non-loopback address {requested_addr} without --allow-remote-unsafe"
        ));
    }

    // Bind first so `--port 0` resolves the real ephemeral port BEFORE Host/Origin checks (Critic #19)
    let listener = tokio::net::TcpListener::bind(requested_addr).await?;
    let bound_addr = listener.local_addr()?;

    let (signing_key_hex, public_key_hex, ephemeral_session_key) = match cfg.signing_key_hex {
        Some(k) => {
            let pk = derive_public_key_hex(&k)?;
            (k, pk, false)
        }
        None => {
            let (priv_k, pub_k) = generate_keypair_hex();
            (priv_k, pub_k, true)
        }
    };

    let state = Arc::new(AppState {
        port: bound_addr.port(),
        allow_remote_unsafe: cfg.allow_remote_unsafe,
        csrf_token: uuid::Uuid::new_v4().simple().to_string(),
        cli_workspace_roots: cfg.workspace_roots,
        denied_roots: cfg.denied_roots,
        workspace_registry: WorkspaceRegistry::new(cfg.workspace_registry_path),
        lock_workspaces: cfg.lock_workspaces,
        ledger: RunLedger::new(cfg.ledger_path),
        signing_key_hex,
        public_key_hex,
        ephemeral_session_key,
        sandbox_backend: SandboxBackend::auto_detect(),
        exec_semaphore: Arc::new(Semaphore::new(2)),
    });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/api/health", get(api_health))
        .route("/api/runs", get(api_runs))
        .route("/api/metrics", get(api_metrics))
        .route("/api/workspaces", get(api_workspaces_list).post(api_workspaces_add))
        .route("/api/workspaces/browse", post(api_workspaces_browse))
        .route("/api/workspaces/remove", post(api_workspaces_remove))
        .route("/api/approvals", get(api_approvals_list))
        .route("/api/approve", post(api_approve))
        .route("/api/incidents", get(api_incidents_catalog))
        .route("/api/incidents/run", post(api_incidents_run))
        .route("/api/verify", post(api_verify))
        .route("/api/verify/github", post(api_verify_github))
        .route("/api/cert/verify", post(api_cert_verify))
        .route("/api/sanitize", post(api_sanitize))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_guard_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state.clone());

    eprintln!(
        "Custodian Seal Cockpit listening on http://{} (sandbox={}, grade={}, pubkey={}..., ephemeral={})",
        bound_addr,
        state.sandbox_backend.as_str(),
        state.sandbox_backend.isolation_grade(),
        &state.public_key_hex[..16],
        state.ephemeral_session_key
    );
    axum::serve(listener, app).await?;
    Ok(())
}
