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
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use verigate_core::walker::canonicalize_within_root;
use verigate_core::{
    build_human_approval, generate_keypair_hex, render_markdown_evidence_packet, render_sarif,
    sanitize_pr_metadata, sanitize_terminal, sign_dsse_in_toto_with_mode,
    sign_human_approval_dsse_with_mode, verify_any_certificate_json, HumanReviewDecision,
    VerifyPolicy, PRODUCT_NAME, TOOL_VERSION,
};
use verigate_sandbox::SandboxBackend;
use zeroize::Zeroizing;

const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLES_CSS: &str = include_str!("ui/styles.css");
const APP_JS: &str = include_str!("ui/app.js");
const GIT_COMMIT: &str = match option_env!("CUSTODIAN_GIT_COMMIT") {
    Some(v) => v,
    None => "unknown",
};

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
    configured_host: String,
    port: u16,
    allow_remote_unsafe: bool,
    csrf_token: String,
    binary_sha256: String,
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
    browse_mutex: Arc<AsyncMutex<()>>,
}

fn compute_current_exe_sha256() -> String {
    let Ok(exe_path) = std::env::current_exe() else {
        return "unavailable".to_string();
    };
    let Ok(mut file) = std::fs::File::open(exe_path) else {
        return "unavailable".to_string();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return "unavailable".to_string(),
        }
    }
    hex::encode(hasher.finalize())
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
    if lower == format!("127.0.0.1:{port}")
        || lower == format!("localhost:{port}")
        || lower == format!("[::1]:{port}")
    {
        return true;
    }
    if port == 80 && matches!(lower.as_str(), "127.0.0.1" | "localhost" | "[::1]") {
        return true;
    }
    false
}

fn normalize_bind_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn is_wildcard_bind_host(host: &str) -> bool {
    matches!(
        normalize_bind_host(host).as_str(),
        "" | "0.0.0.0" | "::" | "0:0:0:0:0:0:0:0"
    )
}

fn is_allowed_configured_host(host_header: &str, configured_host: &str, port: u16) -> bool {
    let lower = host_header.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    let cfg_norm = normalize_bind_host(configured_host);
    if matches!(cfg_norm.as_str(), "127.0.0.1" | "localhost" | "::1")
        && is_allowed_loopback_host(&lower, port)
    {
        return true;
    }
    let bracketed = if cfg_norm.contains(':') {
        format!("[{cfg_norm}]")
    } else {
        cfg_norm.clone()
    };
    if lower == format!("{bracketed}:{port}") {
        return true;
    }
    if port == 80 && lower == bracketed {
        return true;
    }
    false
}

/// Blocks DNS-rebinding attacks against the Cockpit (HIGH-01 & HIGH-CS-04).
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
    } else if !is_wildcard_bind_host(&state.configured_host) {
        let valid_host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(|h| is_allowed_configured_host(h, &state.configured_host, state.port))
            .unwrap_or(false);
        if !valid_host {
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Invalid Host header (must match configured bind host)"
                })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

/// Enforces CSRF + Same-Origin checks on all mutating `/api/*` routes BEFORE JSON body extraction.
async fn csrf_guard_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    if req.method() != Method::GET
        && req.method() != Method::HEAD
        && req.uri().path().starts_with("/api/")
    {
        if let Err((code, msg)) = verify_same_origin(req.headers(), &state) {
            return (code, Json(serde_json::json!({ "error": msg }))).into_response();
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

fn is_allowed_origin(origin_raw: &str, state: &AppState) -> bool {
    let lower = origin_raw.trim().to_ascii_lowercase();
    if !state.allow_remote_unsafe {
        if lower == format!("http://127.0.0.1:{}", state.port)
            || lower == format!("http://localhost:{}", state.port)
            || lower == format!("http://[::1]:{}", state.port)
        {
            return true;
        }
        if state.port == 80
            && matches!(
                lower.as_str(),
                "http://127.0.0.1" | "http://localhost" | "http://[::1]"
            )
        {
            return true;
        }
        return false;
    }
    if is_wildcard_bind_host(&state.configured_host) {
        return lower.starts_with("http://") || lower.starts_with("https://");
    }
    let Some(host_part) = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
    else {
        return false;
    };
    is_allowed_configured_host(host_part, &state.configured_host, state.port)
}

/// Fail-closed CSRF + Same-Origin guard for all mutating POST routes (HIGH-01 & HIGH-CS-04).
fn verify_same_origin(headers: &HeaderMap, state: &AppState) -> Result<(), (StatusCode, String)> {
    // 1. Reject cross-site Fetch Metadata
    if let Some(sfs_val) = headers.get("sec-fetch-site") {
        let Ok(sfs) = sfs_val.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "invalid Sec-Fetch-Site header".into(),
            ));
        };
        let sfs_lower = sfs.trim().to_ascii_lowercase();
        if sfs_lower != "same-origin" && sfs_lower != "none" {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-site request blocked by Sec-Fetch-Site policy".into(),
            ));
        }
    }

    // 2. Reject invalid or mismatched Origin header (lowercased scheme/host, fail-closed on non-ASCII)
    if let Some(origin_val) = headers.get(header::ORIGIN) {
        let Ok(origin) = origin_val.to_str() else {
            return Err((StatusCode::FORBIDDEN, "invalid Origin header".into()));
        };
        if !is_allowed_origin(origin, state) {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-origin request rejected".into(),
            ));
        }
    }

    // 3. Always require matching per-session X-Custodian-Token (even under --allow-remote-unsafe)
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
    git_commit: &'static str,
    binary_sha256: String,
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
    let st_clone = state.clone();
    let (roots, workspaces) =
        tokio::task::spawn_blocking(move || st_clone.effective_workspaces())
            .await
            .unwrap_or_default();
    Json(HealthResponse {
        product: PRODUCT_NAME,
        version: TOOL_VERSION,
        git_commit: GIT_COMMIT,
        binary_sha256: state.binary_sha256.clone(),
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
    let st_clone = state.clone();
    let (_, workspaces) = tokio::task::spawn_blocking(move || st_clone.effective_workspaces())
        .await
        .unwrap_or_default();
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
    let st_clone = state.clone();
    let raw_path = PathBuf::from(req.path.trim());
    let res = tokio::task::spawn_blocking(move || {
        let entry = st_clone
            .workspace_registry
            .add_workspace(&raw_path, &st_clone.denied_roots)?;
        let (_, workspaces) = st_clone.effective_workspaces();
        Ok::<_, anyhow::Error>((entry, workspaces))
    })
    .await;
    match res {
        Ok(Ok((entry, workspaces))) => {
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
    let Ok(_picker_guard) = state.browse_mutex.clone().try_lock_owned() else {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "A native folder picker dialog is already open; complete or cancel it first"
            })),
        )
            .into_response();
    };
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
    let st_clone = state.clone();
    let raw_path = PathBuf::from(req.path.trim());
    let res = tokio::task::spawn_blocking(move || {
        let removed = st_clone.workspace_registry.remove_workspace(&raw_path)?;
        let (_, workspaces) = st_clone.effective_workspaces();
        Ok::<_, anyhow::Error>((removed, workspaces))
    })
    .await;
    match res {
        Ok(Ok((removed, workspaces))) => {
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

    let st_clone = state.clone();
    let res = tokio::task::spawn_blocking(move || {
        let (allowed_roots, _) = st_clone.effective_workspaces();
        let canon = canonicalize_within_root(&requested, &allowed_roots).map_err(|_| {
            (
                StatusCode::FORBIDDEN,
                "Target path is outside allowed workspace roots or inaccessible".to_string(),
            )
        })?;
        let (cert, _) = run_verification_pipeline(&canon, &opts)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("Verification failed: {e}")))?;
        let _ = st_clone.ledger.append("gui", &cert);
        Ok::<_, (StatusCode, String)>(cert)
    })
    .await;

    match res {
        Ok(Ok(cert)) => {
            let markdown = render_markdown_evidence_packet(&cert);
            let sarif = render_sarif(&cert);
            let dsse = sign_dsse_in_toto_with_mode(
                &cert.bundle,
                Some(&state.signing_key_hex),
                state.ephemeral_session_key,
            )
            .ok();
            Json(serde_json::json!({
                "certificate": cert,
                "dsse": dsse,
                "markdown": markdown,
                "sarif": sarif
            }))
            .into_response()
        }
        Ok(Err((code, msg))) => (code, Json(serde_json::json!({ "error": msg }))).into_response(),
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
    #[serde(default)]
    pub allow_process_execution: bool,
}

async fn api_verify_github(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<VerifyGitHubApiRequest>,
) -> impl IntoResponse {
    if let Err((code, msg)) = verify_same_origin(&headers, &state) {
        return (code, Json(serde_json::json!({ "error": msg }))).into_response();
    }
    if state.lock_workspaces {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Remote GitHub verification is disabled when workspaces are locked (--lock-workspaces)"
            })),
        )
            .into_response();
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

    // CRITICAL-CS-02: Never execute untrusted remote code inside plain Process fallback
    // unless the operator explicitly opted in (`allow_process_execution: true`) or a strong
    // sandbox (`Docker` / `VoidWin32`) is active.
    let force_safe_static =
        state.sandbox_backend == SandboxBackend::Process && !req.allow_process_execution;
    let skip_autopoison = req.skip_autopoison.unwrap_or(false) || force_safe_static;

    let opts = VerifyOptions {
        pr_metadata_text: req.pr_metadata.filter(|s| !s.trim().is_empty()),
        spec_text: req.spec_text.filter(|s| !s.trim().is_empty()),
        max_poisons: req.max_poisons.unwrap_or(16).clamp(1, 64),
        skip_autopoison,
        signing_key_hex: Some(state.signing_key_hex.clone()),
        signing_key_ephemeral: state.ephemeral_session_key,
        ..VerifyOptions::default()
    };

    let ledger = state.ledger.clone();
    let sk = state.signing_key_hex.clone();
    let eph = state.ephemeral_session_key;
    let display = target.display_name();
    let res = tokio::task::spawn_blocking(move || {
        let cloned = clone_github_ephemeral(&target)?;
        let mut run_opts = opts;
        run_opts.target_name_override = Some(cloned.display_name.clone());
        run_opts.git_commit_sha_override = cloned.commit_sha.clone();
        let (cert, _) = run_verification_pipeline(&cloned.repo_path, &run_opts)?;
        // `cloned` drops here and deletes the temporary checkout directory immediately
        drop(cloned);
        let _ = ledger.append("gui_github", &cert);
        Ok::<_, anyhow::Error>(cert)
    })
    .await;

    match res {
        Ok(Ok(cert)) => {
            let markdown = render_markdown_evidence_packet(&cert);
            let sarif = render_sarif(&cert);
            let dsse = sign_dsse_in_toto_with_mode(&cert.bundle, Some(&sk), eph).ok();
            Json(serde_json::json!({
                "certificate": cert,
                "dsse": dsse,
                "markdown": markdown,
                "sarif": sarif,
                "github_target": display,
                "process_execution_skipped_for_safety": force_safe_static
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
    let expected_pub_hex = state.public_key_hex.clone();
    let eph = state.ephemeral_session_key;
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
        if !cert
            .public_key_hex
            .trim()
            .eq_ignore_ascii_case(expected_pub_hex.trim())
        {
            return Err((
                StatusCode::FORBIDDEN,
                "CERTIFICATE_KEY_MISMATCH: Certificate public_key_hex does not match this server's signing key (foreign or tampered certificate rejected)".to_string(),
            ));
        }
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
        let dsse = sign_human_approval_dsse_with_mode(&cert, &approval, Some(&sk), eph)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("signing failed: {e}")))?;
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
                let item = run_single_enterprise_incident_with_key(&id, sk, eph)?;
                if let Some(ref c) = item.certificate {
                    let _ = ledger.append("incident_lab", c);
                }
                Ok::<_, anyhow::Error>(item)
            })
            .await;
            match res {
                Ok(Ok(item)) => Json(serde_json::json!({ "result": item })).into_response(),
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
            let res = tokio::task::spawn_blocking(move || {
                let summary = run_all_enterprise_incidents_with_key(sk, eph)?;
                for r in &summary.results {
                    if let Some(ref c) = r.certificate {
                        let _ = ledger.append("incident_lab", c);
                    }
                }
                Ok::<_, anyhow::Error>(summary)
            })
            .await;
            match res {
                Ok(Ok(summary)) => {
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
        configured_host: cfg.host.clone(),
        port: bound_addr.port(),
        allow_remote_unsafe: cfg.allow_remote_unsafe,
        csrf_token: uuid::Uuid::new_v4().simple().to_string(),
        binary_sha256: compute_current_exe_sha256(),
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
        browse_mutex: Arc::new(AsyncMutex::new(())),
    });

    let app = build_cockpit_router(state.clone());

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

fn build_cockpit_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/api/health", get(api_health))
        .route("/api/runs", get(api_runs))
        .route("/api/metrics", get(api_metrics))
        .route(
            "/api/workspaces",
            get(api_workspaces_list).post(api_workspaces_add),
        )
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
            csrf_guard_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            host_guard_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use verigate_core::{
        sign_certificate, GateDecision, RiskTier, VerificationBundle, SCHEMA_VERSION,
    };

    fn make_test_state(
        tmp: &std::path::Path,
        port: u16,
        lock_workspaces: bool,
        allow_remote_unsafe: bool,
        configured_host: &str,
    ) -> Arc<AppState> {
        let (priv_k, pub_k) = generate_keypair_hex();
        Arc::new(AppState {
            configured_host: configured_host.to_string(),
            port,
            allow_remote_unsafe,
            csrf_token: "test-csrf-token-123".to_string(),
            binary_sha256: compute_current_exe_sha256(),
            cli_workspace_roots: vec![tmp.to_path_buf()],
            denied_roots: vec![],
            workspace_registry: WorkspaceRegistry::new(tmp.join("workspaces.json")),
            lock_workspaces,
            ledger: RunLedger::new(tmp.join("ledger.jsonl")),
            signing_key_hex: priv_k,
            public_key_hex: pub_k,
            ephemeral_session_key: false,
            sandbox_backend: SandboxBackend::Process,
            exec_semaphore: Arc::new(Semaphore::new(2)),
            browse_mutex: Arc::new(AsyncMutex::new(())),
        })
    }

    #[test]
    fn host_and_origin_guards_handle_port_80_uppercase_origin_and_remote_token() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        std::fs::create_dir_all(&ws).unwrap();

        // 1. Port 80 allows port-less loopback Host and case-insensitive Origin
        assert!(is_allowed_loopback_host("localhost", 80));
        assert!(is_allowed_loopback_host("127.0.0.1", 80));
        assert!(is_allowed_loopback_host("[::1]", 80));
        assert!(!is_allowed_loopback_host("localhost", 7777));

        let st80 = make_test_state(&ws, 80, false, false, "127.0.0.1");
        let mut h = HeaderMap::new();
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("HTTP://LocalHost"),
        );
        h.insert(
            "x-custodian-token",
            HeaderValue::from_static("test-csrf-token-123"),
        );
        assert!(verify_same_origin(&h, &st80).is_ok());

        // 2. Remote unsafe mode with specific IP still enforces Host match AND X-Custodian-Token!
        let st_remote = make_test_state(&ws, 7777, false, true, "192.168.1.50");
        assert!(is_allowed_configured_host(
            "192.168.1.50:7777",
            "192.168.1.50",
            7777
        ));
        assert!(!is_allowed_configured_host(
            "evil.attacker.com:7777",
            "192.168.1.50",
            7777
        ));
        let mut h_missing_tok = HeaderMap::new();
        h_missing_tok.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://192.168.1.50:7777"),
        );
        assert!(verify_same_origin(&h_missing_tok, &st_remote).is_err());
    }

    async fn send_http_once(
        app: Router,
        port_override_host: &str,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let host_val = port_override_host.to_string();
        let method_s = method.to_string();
        let uri_s = uri.to_string();
        let hdrs: Vec<(String, String)> = extra_headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let body_s = body.to_string();

        let raw_resp = tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut req_txt = format!(
                "{method_s} {uri_s} HTTP/1.1\r\nHost: {host_val}\r\nConnection: close\r\nContent-Length: {}\r\n",
                body_s.len()
            );
            for (k, v) in &hdrs {
                req_txt.push_str(&format!("{k}: {v}\r\n"));
            }
            req_txt.push_str("\r\n");
            req_txt.push_str(&body_s);
            stream.write_all(req_txt.as_bytes()).unwrap();
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
            buf
        })
        .await
        .unwrap();

        server.abort();
        let first_line = raw_resp.lines().next().unwrap_or("");
        let code: u16 = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let resp_body = raw_resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (code, resp_body)
    }

    #[tokio::test]
    async fn csrf_runs_before_json_parse_github_respects_lock_and_approve_checks_signer_key() {
        let tmp = tempfile::tempdir().unwrap();
        let ws = tmp.path().join("repo");
        std::fs::create_dir_all(&ws).unwrap();
        let state = make_test_state(&ws, 7777, true, false, "127.0.0.1");
        let app = build_cockpit_router(state.clone());

        // 1. Malformed JSON without CSRF token MUST fail 403 Forbidden BEFORE JSON body extraction!
        let (code_csrf, _) = send_http_once(
            app.clone(),
            "127.0.0.1:7777",
            "POST",
            "/api/verify",
            &[("Content-Type", "application/json")],
            "{invalid-json",
        )
        .await;
        assert_eq!(code_csrf, 403);

        // 2. api_verify_github MUST return 403 Forbidden when lock_workspaces == true
        let (code_gh, _) = send_http_once(
            app.clone(),
            "127.0.0.1:7777",
            "POST",
            "/api/verify/github",
            &[
                ("Content-Type", "application/json"),
                ("X-Custodian-Token", "test-csrf-token-123"),
            ],
            r#"{"github_url":"https://github.com/ModernOps888/custodian-seal"}"#,
        )
        .await;
        assert_eq!(code_gh, 403);

        // 3. GET /api/health exposes binary_sha256 (64-hex) and git_commit
        let (code_health, health_body) = send_http_once(
            app.clone(),
            "127.0.0.1:7777",
            "GET",
            "/api/health",
            &[],
            "",
        )
        .await;
        assert_eq!(code_health, 200);
        let health_val: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        let bin_sha = health_val["binary_sha256"].as_str().unwrap_or("");
        assert_eq!(bin_sha.len(), 64);
        assert!(health_val.get("git_commit").is_some());

        // 4. Foreign-key certificate written into ledger MUST be rejected by POST /api/approve!
        let (foreign_priv, _) = generate_keypair_hex();
        let now = chrono::Utc::now();
        let foreign_cert = sign_certificate(
            VerificationBundle {
                schema_version: SCHEMA_VERSION.to_string(),
                product_name: PRODUCT_NAME.to_string(),
                tool_version: TOOL_VERSION.to_string(),
                bundle_id: "CS-FOREIGN-1".to_string(),
                nonce: "n".to_string(),
                timestamp_utc: now.to_rfc3339(),
                expires_at_utc: (now + chrono::Duration::hours(24)).to_rfc3339(),
                target_name: "repo".to_string(),
                target_sha256: "b".repeat(64),
                git_commit_sha: None,
                risk_tier: RiskTier::Tier2FullStack,
                risk_reasons: vec![],
                decision: GateDecision::HumanEvidenceReview,
                trust_score: 100,
                decision_reasons: vec![],
                framing_biases_stripped: 0,
                findings: vec![],
                autopoison: None,
                oracle: None,
                claim_dag: vec![],
                evidence_artifacts: vec![],
                upstream_attestations: vec![],
                escalations: vec![],
            },
            Some(&foreign_priv),
        )
        .unwrap();
        let foreign_sha = foreign_cert.bundle_sha256.clone();
        state.ledger.append("cli", &foreign_cert).unwrap();

        let (code_app, _) = send_http_once(
            app,
            "127.0.0.1:7777",
            "POST",
            "/api/approve",
            &[
                ("Content-Type", "application/json"),
                ("X-Custodian-Token", "test-csrf-token-123"),
            ],
            &serde_json::json!({
                "certificate_sha256": foreign_sha,
                "reviewer": "alice",
                "decision": "approved",
                "rationale": "trying to approve foreign cert"
            })
            .to_string(),
        )
        .await;
        assert_eq!(code_app, 403);

        // 5. Single-flight browse_mutex returns 429 Too Many Requests when picker is already active
        let state_unlocked = make_test_state(&ws, 7777, false, false, "127.0.0.1");
        let _held_picker = state_unlocked.browse_mutex.clone().try_lock_owned().unwrap();
        let app_unlocked = build_cockpit_router(state_unlocked);
        let (code_browse, _) = send_http_once(
            app_unlocked,
            "127.0.0.1:7777",
            "POST",
            "/api/workspaces/browse",
            &[
                ("Content-Type", "application/json"),
                ("X-Custodian-Token", "test-csrf-token-123"),
            ],
            "{}",
        )
        .await;
        assert_eq!(code_browse, 429);
    }
}
