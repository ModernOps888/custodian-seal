#![forbid(unsafe_code)]

mod mcp;

use anyhow::{anyhow, Context, Result};
use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use verigate_autopoison::{parse_unified_diff, run_autopoisoning, AutopoisonConfig};
use verigate_core::{
    build_escalation_ticket, build_human_approval, derive_public_key_hex, generate_keypair_hex,
    render_markdown_evidence_packet, render_sarif, render_text_summary, sanitize_pr_metadata,
    sign_dsse_in_toto, sign_human_approval_dsse, verify_any_certificate_json, EscalationKind,
    GateDecision, HumanReviewDecision, SignedVerificationCertificate, VerifyPolicy,
};
use verigate_oracle::run_differential_fuzz;
use verigate_sandbox::{SandboxBackend, SandboxConfig};
use verigate_server::{
    clone_github_ephemeral, looks_like_github_target, parse_github_target,
    run_all_enterprise_incidents, run_verification_pipeline, serve_cockpit, CockpitConfig,
    RunLedger, VerifyOptions, WorkspaceRegistry,
};
use zeroize::Zeroizing;

const MAX_CLI_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "custodian",
    version,
    about = "Custodian Seal — 2027 AI Code Verification, Autopoisoning & Proof-Carrying Control Plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Markdown,
    Sarif,
}

#[derive(Clone, Copy, ValueEnum)]
enum BackendArg {
    Auto,
    Docker,
    Void,
    Process,
}

impl BackendArg {
    fn to_option(self) -> Option<SandboxBackend> {
        match self {
            Self::Auto => None,
            Self::Docker => Some(SandboxBackend::Docker),
            Self::Void => Some(SandboxBackend::VoidWin32),
            Self::Process => Some(SandboxBackend::Process),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum EscalationKindArg {
    SpecConflict,
    BrokenTestOracle,
    MissingContext,
    AmbiguousContract,
    UnsafePermissionRequest,
}

impl From<EscalationKindArg> for EscalationKind {
    fn from(v: EscalationKindArg) -> Self {
        match v {
            EscalationKindArg::SpecConflict => Self::SpecConflict,
            EscalationKindArg::BrokenTestOracle => Self::BrokenTestOracle,
            EscalationKindArg::MissingContext => Self::MissingContext,
            EscalationKindArg::AmbiguousContract => Self::AmbiguousContract,
            EscalationKindArg::UnsafePermissionRequest => Self::UnsafePermissionRequest,
        }
    }
}

#[derive(Subcommand)]
enum WorkspaceAction {
    /// Register a local repository directory into ~/.custodian-seal/workspaces.json
    Add { path: PathBuf },
    /// Remove a repository directory from ~/.custodian-seal/workspaces.json
    Remove { path: PathBuf },
    /// List configured workspaces and denied roots
    List,
    /// Hard-block a directory (and its subdirectories) from GUI/CLI/MCP verification
    Deny { path: PathBuf },
}

#[derive(Subcommand)]
enum Commands {
    /// Run full risk-tiered verification pipeline on a local directory or public GitHub URL and emit a signed Ed25519 certificate
    Verify {
        /// Local repository path OR public GitHub URL (https://github.com/owner/repo, /tree/ref, /pull/N)
        repo: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        cert_out: Option<PathBuf>,
        /// Optional path to export standard in-toto Statement v1 DSSE PAE Ed25519 envelope
        #[arg(long)]
        dsse_out: Option<PathBuf>,
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        #[arg(long)]
        diff_file: Option<PathBuf>,
        /// Compute unified diff directly via git (`--git-diff` for HEAD, or `--git-diff <REV>`)
        #[arg(
            long,
            value_name = "REV",
            num_args = 0..=1,
            default_missing_value = "HEAD",
            conflicts_with = "diff_file"
        )]
        git_diff: Option<String>,
        #[arg(long)]
        pr_metadata_file: Option<PathBuf>,
        #[arg(long)]
        spec_file: Option<PathBuf>,
        #[arg(long)]
        test_cmd: Option<String>,
        #[arg(long, default_value_t = 24)]
        max_poisons: usize,
        #[arg(long)]
        skip_autopoison: bool,
        #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
        backend: BackendArg,
        /// Fail closed if only basic Process fallback is available (require Docker or Win32 Void)
        #[arg(long)]
        require_strong_sandbox: bool,
        #[arg(long, default_value_t = 25_000)]
        timeout_ms: u64,
        /// Optional path to a file containing a 64-char hex Ed25519 signing key
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
        /// Fail exit code on BLOCK decision (supports --fail-on-block=false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        fail_on_block: bool,
    },
    /// Run standalone polyglot Code & Oracle Autopoisoning
    Poison {
        repo: PathBuf,
        #[arg(long)]
        diff_file: Option<PathBuf>,
        #[arg(long)]
        test_cmd: Option<String>,
        #[arg(long, default_value_t = 24)]
        max_poisons: usize,
        #[arg(long, default_value_t = 25_000)]
        timeout_ms: u64,
        #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
        backend: BackendArg,
        /// Fail closed if only basic Process fallback is available
        #[arg(long)]
        require_strong_sandbox: bool,
    },
    /// Strip PR framing bias, authority intimidation, and invisible Unicode/bidi smuggling
    Sanitize { file: PathBuf },
    /// Run Eq@DFuzz differential equivalence verification comparing old vs refactored commands
    DiffFuzz {
        repo: PathBuf,
        #[arg(long)]
        old_cmd: String,
        #[arg(long)]
        new_cmd: String,
        #[arg(long)]
        inputs: Vec<String>,
        #[arg(long, default_value_t = 20_000)]
        timeout_ms: u64,
        #[arg(long, value_enum, default_value_t = BackendArg::Auto)]
        backend: BackendArg,
    },
    /// Verify a signed Custodian Seal certificate offline (fails closed without pinned trusted key!)
    CertVerify {
        cert_file: PathBuf,
        /// Pinned trusted Ed25519 public key(s) in hex (or env CUSTODIAN_TRUSTED_PUBKEY)
        #[arg(long)]
        trusted_pubkey: Vec<String>,
        /// Optional expected repository target_sha256 digest (blocks replay across commits)
        #[arg(long)]
        expected_target_sha256: Option<String>,
        /// Allow ephemeral keys ONLY for local development debugging (still requires pinned pubkey unless --allow-unpinned-self-signed-unsafe)
        #[arg(long)]
        allow_ephemeral_unsafe: bool,
        /// Unsafe override: allow unpinned self-signed certificates (for local debugging only; never use in CI)
        #[arg(long)]
        allow_unpinned_self_signed_unsafe: bool,
        /// Allow cryptographically valid envelopes carrying a BLOCK or REJECTED verdict to exit 0 (forensic inspection)
        #[arg(long)]
        allow_blocked_envelope: bool,
        /// Require a cryptographically valid human_approval DSSE attestation with decision == approved
        #[arg(long)]
        require_human_approval: bool,
    },
    /// Generate a fresh Ed25519 signing keypair (writes private key to file safely by default)
    Keygen {
        /// File path to write the 64-char hex Ed25519 private key (mode 0600 on Unix)
        #[arg(long)]
        out_private: Option<PathBuf>,
        /// Unsafe override: print private key directly to stdout (avoid in CI logs)
        #[arg(long)]
        print_private_unsafe: bool,
    },
    /// Emit a sealed Escalation Channel ticket instead of reward-hacking tests
    Escalate {
        #[arg(long, value_enum)]
        kind: EscalationKindArg,
        #[arg(long)]
        summary: String,
        #[arg(long)]
        evidence: String,
        #[arg(long)]
        resolution: String,
        #[arg(long)]
        files: Vec<String>,
    },
    /// Launch the Swiss-watch Custodian Seal Verification Cockpit GUI (127.0.0.1 loopback)
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7777)]
        port: u16,
        /// Unsafe override: allow binding to a non-loopback interface (disables loopback Host check)
        #[arg(long)]
        allow_remote_unsafe: bool,
        /// Allowed workspace root directory(s) (merged with ~/.custodian-seal/workspaces.json unless --lock-workspaces)
        #[arg(long)]
        workspace_root: Vec<PathBuf>,
        /// Hard-excluded directory(s) that can never be verified or added via GUI
        #[arg(long)]
        deny_root: Vec<PathBuf>,
        /// Disable dynamic workspace registry loading/additions over GUI (CLI --workspace-root only)
        #[arg(long)]
        lock_workspaces: bool,
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
    },
    /// Start hardened JSON-RPC 2.0 stdio MCP server for Antigravity / Claude Code / Codex / Cursor
    Mcp {
        /// Allowed workspace root directory(s) (merged with ~/.custodian-seal/workspaces.json unless --lock-workspaces)
        #[arg(long)]
        workspace_root: Vec<PathBuf>,
        /// Hard-excluded directory(s) that can never be verified over MCP
        #[arg(long)]
        deny_root: Vec<PathBuf>,
        /// Freeze MCP strictly to CLI --workspace-root flags (ignore ~/.custodian-seal/workspaces.json)
        #[arg(long)]
        lock_workspaces: bool,
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
        #[arg(long)]
        trusted_pubkey: Vec<String>,
    },
    /// Manage persistent local workspaces and denied roots (~/.custodian-seal/workspaces.json)
    Workspace {
        #[command(subcommand)]
        action: WorkspaceAction,
    },
    /// Sign an in-toto DSSE Human Review attestation (APPROVED or REJECTED) bound to a verified certificate
    Approve {
        /// Path to a Custodian Seal certificate JSON file (omit if using --cert-sha256 from ledger)
        #[arg(long)]
        cert_file: Option<PathBuf>,
        /// Certificate bundle_sha256 from ~/.custodian-seal/ledger.jsonl
        #[arg(long)]
        cert_sha256: Option<String>,
        /// Human reviewer identifier (name or email)
        #[arg(long)]
        reviewer: String,
        /// Required review rationale explaining the sign-off basis
        #[arg(long)]
        note: String,
        /// Issue a REJECTED attestation instead of APPROVED
        #[arg(long)]
        reject: bool,
        #[arg(long)]
        signing_key_file: Option<PathBuf>,
        /// Optional path to write the signed in-toto Statement v1 DSSE approval envelope
        #[arg(long)]
        dsse_out: Option<PathBuf>,
    },
    /// Execute all 9 live 2025-2026 Enterprise Incident Proofs (alias: bench)
    #[command(alias = "bench")]
    Incidents {
        #[arg(long)]
        json: bool,
    },
    /// Display longitudinal dogfood verification metrics computed from local ledger.jsonl
    Metrics {
        #[arg(long)]
        json: bool,
    },
}

fn read_bounded_file(path: &Path) -> Result<String> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut limited = f.take(MAX_CLI_INPUT_BYTES + 1);
    let mut buf = String::new();
    limited.read_to_string(&mut buf)?;
    if buf.len() as u64 > MAX_CLI_INPUT_BYTES {
        return Err(anyhow!(
            "input file {} exceeds {} byte safety cap",
            path.display(),
            MAX_CLI_INPUT_BYTES
        ));
    }
    Ok(buf)
}

fn write_artifact_nofollow(path: &Path, contents: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!(
                "refusing to write output through symlink {}",
                path.display()
            ));
        }
    }
    fs::write(path, contents).with_context(|| format!("writing {}", path.display()))
}

fn load_signing_key(key_file: Option<&Path>) -> Result<Option<Zeroizing<String>>> {
    if let Some(p) = key_file {
        let raw = Zeroizing::new(read_bounded_file(p)?);
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("signing key file {} is empty", p.display()));
        }
        return Ok(Some(Zeroizing::new(trimmed.to_string())));
    }
    if let Ok(v) =
        std::env::var("CUSTODIAN_SIGNING_KEY").or_else(|_| std::env::var("VERIGATE_SIGNING_KEY"))
    {
        let raw = Zeroizing::new(v);
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some(Zeroizing::new(trimmed.to_string())));
        }
    }
    Ok(None)
}

/// Quote-aware command tokenizer preserving empty quoted arguments (fixes H11 & LOW-05).
fn split_shell_args(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '\'' if !in_double => {
                in_single = !in_single;
                has_token = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                has_token = true;
            }
            '\\' if in_double => {
                has_token = true;
                if let Some(&next) = chars.peek() {
                    if matches!(next, '"' | '\\') {
                        cur.push(chars.next().unwrap_or(next));
                    } else {
                        cur.push('\\');
                    }
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            _ => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if in_single || in_double {
        return Err(anyhow!("unterminated quote in command string: {input}"));
    }
    if has_token {
        args.push(cur);
    }
    Ok(args)
}

fn resolve_workspace_roots(provided: Vec<PathBuf>) -> Result<Vec<PathBuf>> {
    if !provided.is_empty() {
        return Ok(provided);
    }
    Ok(vec![std::env::current_dir()?])
}

fn kill_cli_child_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id();
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin( std::process::Stdio::null() )
            .stdout( std::process::Stdio::null() )
            .stderr( std::process::Stdio::null() )
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn compute_git_diff_text(repo_dir: &Path, rev: &str) -> Result<String> {
    let clean_rev = rev.trim();
    if clean_rev.is_empty() || clean_rev.len() > 256 {
        return Err(anyhow!("--git-diff revision must be 1..=256 characters"));
    }
    if clean_rev.starts_with('-') {
        return Err(anyhow!(
            "invalid --git-diff revision `{clean_rev}` (leading '-' rejected to prevent git flag injection)"
        ));
    }
    if clean_rev
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(anyhow!(
            "invalid --git-diff revision `{clean_rev}` (whitespace and control characters are disallowed)"
        ));
    }

    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-color",
            "--unified=0",
            clean_rev,
            "--",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning git diff in {}", repo_dir.display()))?;

    let max_bytes = MAX_CLI_INPUT_BYTES as usize;
    let out_handle = child.stdout.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 8192];
            let mut overflow = false;
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if captured.len() + n <= max_bytes {
                            captured.extend_from_slice(&buf[..n]);
                        } else {
                            overflow = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            (captured, overflow)
        })
    });
    let err_handle = child.stderr.take().map(|mut r| {
        std::thread::spawn(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match r.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let rem = 8192usize.saturating_sub(captured.len());
                        if rem > 0 {
                            captured.extend_from_slice(&buf[..n.min(rem)]);
                        }
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&captured).into_owned()
        })
    });

    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_secs(30);
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if start.elapsed() >= timeout {
            kill_cli_child_tree(&mut child);
            return Err(anyhow!("git diff timed out after 30s"));
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    };

    let (stdout_bytes, overflow) = out_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_else(|| (Vec::new(), false));
    let stderr_txt = err_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    if !status.success() {
        return Err(anyhow!(
            "git diff `{clean_rev}` failed in {}: {}",
            repo_dir.display(),
            stderr_txt.trim()
        ));
    }
    if overflow {
        return Err(anyhow!(
            "git diff output exceeds {} byte safety cap",
            MAX_CLI_INPUT_BYTES
        ));
    }
    String::from_utf8(stdout_bytes)
        .map_err(|_| anyhow!("git diff output contained invalid non-UTF-8 bytes"))
}

fn evaluate_cert_verify_gate(
    res: &verigate_core::CertificateVerification,
    allow_blocked_envelope: bool,
    require_human_approval: bool,
) -> std::result::Result<(), String> {
    if !res.valid {
        return Err(res.reason.clone());
    }
    if require_human_approval
        && (res.artifact_kind.as_deref() != Some("human_approval")
            || res.human_decision.as_deref() != Some("approved"))
    {
        return Err(format!(
            "--require-human-approval requires artifact_kind=\"human_approval\" with human_decision=\"approved\" (got artifact_kind={:?}, human_decision={:?})",
            res.artifact_kind, res.human_decision
        ));
    }
    if !allow_blocked_envelope
        && (res.gate_decision.as_deref() == Some("block")
            || res.human_decision.as_deref() == Some("rejected"))
    {
        return Err(format!(
            "envelope is cryptographically valid but carries a non-passing verdict (gate_decision={:?}, human_decision={:?}); pass --allow-blocked-envelope to exit 0 during forensic inspection",
            res.gate_decision, res.human_decision
        ));
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("custodian error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Verify {
            repo,
            format,
            cert_out,
            dsse_out,
            sarif_out,
            diff_file,
            git_diff,
            pr_metadata_file,
            spec_file,
            test_cmd,
            max_poisons,
            skip_autopoison,
            backend,
            require_strong_sandbox,
            timeout_ms,
            signing_key_file,
            fail_on_block,
        } => {
            let signing_key_hex = load_signing_key(signing_key_file.as_deref())?;
            let mut opts = VerifyOptions {
                test_cmd: test_cmd.as_deref().map(split_shell_args).transpose()?,
                diff_text: diff_file.as_deref().map(read_bounded_file).transpose()?,
                pr_metadata_text: pr_metadata_file
                    .as_deref()
                    .map(read_bounded_file)
                    .transpose()?,
                spec_text: spec_file.as_deref().map(read_bounded_file).transpose()?,
                max_poisons,
                skip_autopoison,
                signing_key_hex: signing_key_hex.clone(),
                sandbox_backend: backend.to_option(),
                require_strong_sandbox,
                timeout_ms,
                ..VerifyOptions::default()
            };
            let apply_git_diff = |target_dir: &Path, opts: &mut VerifyOptions| -> Result<()> {
                if let Some(ref rev) = git_diff {
                    let raw_diff = compute_git_diff_text(target_dir, rev)?;
                    if raw_diff.trim().is_empty() {
                        opts.skip_autopoison = true;
                        opts.diff_text = Some("# git-diff empty\n".to_string());
                    } else {
                        opts.diff_text = Some(raw_diff);
                    }
                }
                Ok(())
            };
            let (cert, ledger_source) = if looks_like_github_target(&repo) {
                let target = parse_github_target(&repo)?;
                let cloned = clone_github_ephemeral(&target)?;
                apply_git_diff(&cloned.repo_path, &mut opts)?;
                opts.target_name_override = Some(cloned.display_name.clone());
                opts.git_commit_sha_override = cloned.commit_sha.clone();
                let (c, _) = run_verification_pipeline(&cloned.repo_path, &opts)?;
                (c, "cli_github")
            } else {
                let repo_path = Path::new(&repo);
                apply_git_diff(repo_path, &mut opts)?;
                let (c, _) = run_verification_pipeline(repo_path, &opts)?;
                (c, "cli")
            };
            let _ = RunLedger::new(RunLedger::default_path()).append(ledger_source, &cert);

            if let Some(p) = cert_out {
                let bytes = serde_json::to_string_pretty(&cert)?;
                write_artifact_nofollow(&p, bytes.as_bytes())?;
            }
            if let Some(p) = dsse_out {
                let dsse = sign_dsse_in_toto(
                    &cert.bundle,
                    signing_key_hex.as_deref().map(|s| s.as_str()),
                )?;
                let bytes = serde_json::to_string_pretty(&dsse)?;
                write_artifact_nofollow(&p, bytes.as_bytes())?;
            }
            if let Some(p) = sarif_out {
                let bytes = serde_json::to_string_pretty(&render_sarif(&cert))?;
                write_artifact_nofollow(&p, bytes.as_bytes())?;
            }

            match format {
                OutputFormat::Text => print!("{}", render_text_summary(&cert)),
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&cert)?),
                OutputFormat::Markdown => print!("{}", render_markdown_evidence_packet(&cert)),
                OutputFormat::Sarif => {
                    println!("{}", serde_json::to_string_pretty(&render_sarif(&cert))?)
                }
            }

            if fail_on_block && cert.bundle.decision == GateDecision::Block {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Poison {
            repo,
            diff_file,
            test_cmd,
            max_poisons,
            timeout_ms,
            backend,
            require_strong_sandbox,
        } => {
            let diff_lines = diff_file
                .as_deref()
                .map(read_bounded_file)
                .transpose()?
                .map(|d| parse_unified_diff(&d));
            let mut sb = SandboxConfig::default();
            if let Some(b) = backend.to_option() {
                sb.backend = b;
            }
            if require_strong_sandbox {
                sb.require_strong_sandbox = true;
            }
            sb.timeout_ms = timeout_ms;
            let cfg = AutopoisonConfig {
                max_poisons,
                test_command: test_cmd.as_deref().map(split_shell_args).transpose()?,
                diff_lines,
                sandbox: sb,
                ..AutopoisonConfig::default()
            };
            let rep = run_autopoisoning(&repo, &cfg)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if rep.metrics.tautological_oracle_suspected || !rep.metrics.baseline_passed {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Sanitize { file } => {
            let raw = read_bounded_file(&file)?;
            let res = sanitize_pr_metadata(&raw);
            println!("{}", serde_json::to_string_pretty(&res)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::DiffFuzz {
            repo,
            old_cmd,
            new_cmd,
            inputs,
            timeout_ms,
            backend,
        } => {
            let mut sb = SandboxConfig::default();
            if let Some(b) = backend.to_option() {
                sb.backend = b;
            }
            sb.timeout_ms = timeout_ms;
            let rep = run_differential_fuzz(
                &repo,
                &split_shell_args(&old_cmd)?,
                &split_shell_args(&new_cmd)?,
                &inputs,
                &sb,
            )?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
            if !rep.equivalent {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::CertVerify {
            cert_file,
            mut trusted_pubkey,
            expected_target_sha256,
            allow_ephemeral_unsafe,
            allow_unpinned_self_signed_unsafe,
            allow_blocked_envelope,
            require_human_approval,
        } => {
            let raw = read_bounded_file(&cert_file)?;
            if trusted_pubkey.is_empty() {
                if let Ok(env_pk) = std::env::var("CUSTODIAN_TRUSTED_PUBKEY")
                    .or_else(|_| std::env::var("VERIGATE_TRUSTED_PUBKEY"))
                {
                    if !env_pk.trim().is_empty() {
                        trusted_pubkey.push(env_pk.trim().to_string());
                    }
                }
            }
            let policy = VerifyPolicy {
                trusted_public_keys: trusted_pubkey,
                allow_ephemeral_unsafe,
                allow_unpinned_self_signed: allow_unpinned_self_signed_unsafe,
                expected_target_sha256,
                enforce_expiry: true,
            };
            let res = verify_any_certificate_json(&raw, &policy)?;
            println!("{}", serde_json::to_string_pretty(&res)?);
            if let Err(gate_err) =
                evaluate_cert_verify_gate(&res, allow_blocked_envelope, require_human_approval)
            {
                if res.valid {
                    eprintln!("custodian cert-verify verdict gate: {gate_err}");
                }
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Keygen {
            out_private,
            print_private_unsafe,
        } => {
            let (priv_hex, pub_hex) = generate_keypair_hex();
            if let Some(p) = out_private {
                // HIGH-06 & MED-08: create_new(true) + Unix mode 0600 BEFORE writing any key bytes
                let mut opts = OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                let mut f = opts.open(&p).with_context(|| {
                    format!(
                        "creating new private key file {} (refusing to overwrite existing file or symlink)",
                        p.display()
                    )
                })?;
                f.write_all(priv_hex.as_bytes())?;
                f.write_all(b"\n")?;
                f.sync_all()?;
                println!("PRIVATE_KEY_SAVED={}", p.display());
                println!("CUSTODIAN_PUBLIC_KEY={pub_hex}");
            } else if print_private_unsafe {
                println!("CUSTODIAN_SIGNING_KEY={}", *priv_hex);
                println!("CUSTODIAN_PUBLIC_KEY={pub_hex}");
            } else {
                return Err(anyhow!(
                    "refusing to print raw private key to stdout by default; pass --out-private <path> (recommended) or --print-private-unsafe"
                ));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Escalate {
            kind,
            summary,
            evidence,
            resolution,
            files,
        } => {
            let ticket = build_escalation_ticket(kind.into(), summary, files, evidence, resolution);
            println!("{}", serde_json::to_string_pretty(&ticket)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Serve {
            host,
            port,
            allow_remote_unsafe,
            workspace_root,
            deny_root,
            lock_workspaces,
            signing_key_file,
        } => {
            let reg_path = WorkspaceRegistry::default_path();
            let reg = WorkspaceRegistry::new(reg_path.clone());
            let (merged_check, _) =
                reg.resolve_effective(&workspace_root, &deny_root, !lock_workspaces);
            let cli_roots = if workspace_root.is_empty() && merged_check.is_empty() {
                resolve_workspace_roots(workspace_root)?
            } else {
                workspace_root
            };
            let cfg = CockpitConfig {
                host,
                port,
                allow_remote_unsafe,
                workspace_roots: cli_roots,
                denied_roots: deny_root,
                workspace_registry_path: reg_path,
                lock_workspaces,
                ledger_path: RunLedger::default_path(),
                signing_key_hex: load_signing_key(signing_key_file.as_deref())?,
            };
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            rt.block_on(serve_cockpit(cfg))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Mcp {
            workspace_root,
            deny_root,
            lock_workspaces,
            signing_key_file,
            mut trusted_pubkey,
        } => {
            let signing_key_hex = load_signing_key(signing_key_file.as_deref())?;
            if trusted_pubkey.is_empty() {
                if let Ok(pk) = std::env::var("CUSTODIAN_TRUSTED_PUBKEY")
                    .or_else(|_| std::env::var("VERIGATE_TRUSTED_PUBKEY"))
                {
                    if !pk.trim().is_empty() {
                        trusted_pubkey.push(pk.trim().to_string());
                    }
                }
            }
            // Critic #14: Auto-pin derived public key when --signing-key-file is configured
            if trusted_pubkey.is_empty() {
                if let Some(ref sk) = signing_key_hex {
                    trusted_pubkey.push(derive_public_key_hex(sk)?);
                }
            }
            let reg_path = WorkspaceRegistry::default_path();
            let reg = WorkspaceRegistry::new(reg_path.clone());
            let (merged_check, _) =
                reg.resolve_effective(&workspace_root, &deny_root, !lock_workspaces);
            let cli_roots = if workspace_root.is_empty() && merged_check.is_empty() {
                resolve_workspace_roots(workspace_root)?
            } else {
                workspace_root
            };
            let cfg = mcp::McpConfig {
                workspace_roots: cli_roots,
                denied_roots: deny_root,
                workspace_registry_path: reg_path,
                lock_workspaces,
                ledger_path: RunLedger::default_path(),
                signing_key_hex,
                trusted_public_keys: trusted_pubkey,
            };
            mcp::serve_mcp_stdio(&cfg)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Workspace { action } => {
            let reg = WorkspaceRegistry::new(WorkspaceRegistry::default_path());
            match action {
                WorkspaceAction::Add { path } => {
                    let entry = reg.add_workspace(&path, &[])?;
                    println!(
                        "WORKSPACE_ADDED={} ({}) -> {}",
                        entry.label,
                        entry.path,
                        reg.path().display()
                    );
                }
                WorkspaceAction::Remove { path } => {
                    let removed = reg.remove_workspace(&path)?;
                    if removed {
                        println!("WORKSPACE_REMOVED={}", path.display());
                    } else {
                        println!("WORKSPACE_NOT_FOUND={}", path.display());
                    }
                }
                WorkspaceAction::Deny { path } => {
                    let denied = reg.add_denied_root(&path)?;
                    println!("DENIED_ROOT_ADDED={} -> {}", denied, reg.path().display());
                }
                WorkspaceAction::List => {
                    let data = reg.load();
                    println!("Registry: {}", reg.path().display());
                    println!("Workspaces ({}):", data.workspaces.len());
                    for w in &data.workspaces {
                        println!("  - {}  ({})", w.label, w.path);
                    }
                    println!("Denied Roots ({}):", data.denied_roots.len());
                    for d in &data.denied_roots {
                        println!("  x {d}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Approve {
            cert_file,
            cert_sha256,
            reviewer,
            note,
            reject,
            signing_key_file,
            dsse_out,
        } => {
            let ledger = RunLedger::new(RunLedger::default_path());
            let cert: SignedVerificationCertificate = match (cert_file, cert_sha256) {
                (Some(p), _) => {
                    let raw = read_bounded_file(&p)?;
                    serde_json::from_str(&raw)
                        .with_context(|| format!("parsing certificate JSON {}", p.display()))?
                }
                (None, Some(sha)) => ledger.find_certificate_by_sha256(&sha).ok_or_else(|| {
                    anyhow!(
                        "certificate `{sha}` not found in local run ledger {}",
                        ledger.path().display()
                    )
                })?,
                (None, None) => {
                    return Err(anyhow!(
                        "pass either --cert-file <path> or --cert-sha256 <bundle_sha256>"
                    ));
                }
            };
            let decision = if reject {
                HumanReviewDecision::Rejected
            } else {
                HumanReviewDecision::Approved
            };
            let signing_key_hex = load_signing_key(signing_key_file.as_deref())?.ok_or_else(|| {
                anyhow!(
                    "human sign-off requires --signing-key-file (or CUSTODIAN_SIGNING_KEY) matching the certificate's Ed25519 public key"
                )
            })?;
            let signer_pub_hex = derive_public_key_hex(&signing_key_hex)?;
            if !cert
                .public_key_hex
                .trim()
                .eq_ignore_ascii_case(&signer_pub_hex)
            {
                return Err(anyhow!(
                    "CERTIFICATE_KEY_MISMATCH: certificate public_key_hex ({}) does not match signer public key ({signer_pub_hex}); refusing to approve foreign or tampered certificate",
                    cert.public_key_hex
                ));
            }
            let approval = build_human_approval(&cert, &reviewer, decision, &note)?;
            let dsse = sign_human_approval_dsse(&cert, &approval, Some(signing_key_hex.as_str()))?;
            let _ = ledger.append_approval(&approval, &dsse);
            let dsse_json = serde_json::to_string_pretty(&dsse)?;
            if let Some(out_path) = dsse_out {
                write_artifact_nofollow(&out_path, dsse_json.as_bytes())?;
            }
            println!("{dsse_json}");
            Ok(ExitCode::SUCCESS)
        }
        Commands::Incidents { json } => {
            let summary = run_all_enterprise_incidents()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "========================================================================"
                );
                println!("  CUSTODIAN SEAL — 9 REAL-WORLD ENTERPRISE INCIDENT LIVE PROOFS");
                println!(
                    "========================================================================"
                );
                for r in &summary.results {
                    let badge = if r.passed { "[PROVEN]" } else { "[FAILED]" };
                    let kr = r
                        .kill_rate_percent
                        .map(|k| format!("{k:.1}%"))
                        .unwrap_or_else(|| "N/A".into());
                    println!(
                        "  {} {:<31} | {:<22} | Kill: {:<6} | {:>5}ms | {}",
                        badge, r.id, r.language, kr, r.duration_ms, r.hard_evidence
                    );
                }
                println!(
                    "\n  TOTAL: {}/{} proven | False Positives: {} | False Negatives: {} | Elapsed: {} ms",
                    summary.passed,
                    summary.total,
                    summary.false_positives,
                    summary.false_negatives,
                    summary.total_duration_ms
                );
            }
            if summary.passed != summary.total {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Metrics { json } => {
            let m = RunLedger::new(RunLedger::default_path()).compute_metrics();
            if json {
                println!("{}", serde_json::to_string_pretty(&m)?);
            } else {
                println!(
                    "========================================================================"
                );
                println!("  CUSTODIAN SEAL — LONGITUDINAL DOGFOOD PRECISION SCORECARD");
                println!(
                    "========================================================================"
                );
                println!(
                    "  Real Repo Runs: {} (MCP: {}, CLI: {}, GUI: {}) | Unique Repos: {} | Bench Runs: {}",
                    m.real_runs_total, m.mcp_runs, m.cli_runs, m.gui_runs, m.unique_repos_verified, m.incident_lab_runs
                );
                println!(
                    "  Real Catches: {} (Surviving Poisons: {}, Oracle/Silent: {}, Sec/Secrets: {}, Framing: {})",
                    m.real_catches_total,
                    m.surviving_poisons_caught,
                    m.oracle_or_silent_failure_catches,
                    m.security_or_secret_catches,
                    m.framing_biases_caught
                );
                println!(
                    "  Mutation Precision: True Kill Rate {:.1}% ({} killed / {} survived) | AST Stillborn Rate {:.1}% ({} compile err / {} exec)",
                    m.true_assertion_kill_rate_pct,
                    m.total_poisons_killed,
                    m.total_poisons_survived,
                    m.ast_stillborn_rate_pct,
                    m.total_stillborn_compile_errors,
                    m.total_poisons_executed
                );
                println!(
                    "  Integrity: Pinned Keys {:.1}% | Strong Sandbox {:.1}% | Verdicts: {} AUTO, {} REVIEW, {} BLOCK",
                    m.pinned_cert_ratio_pct,
                    m.strong_sandbox_ratio_pct,
                    m.auto_approve_count,
                    m.human_review_count,
                    m.block_count
                );
                for r in &m.repos {
                    let kr = r
                        .latest_kill_rate_pct
                        .map(|k| format!("{k:.1}%"))
                        .unwrap_or_else(|| "N/A".into());
                    println!(
                        "    - {:<20} | runs: {:>2} | latest: {:<21} ({:>3}/100, kill {:<6}) | survivors: {} | findings: {}",
                        r.repo, r.runs, r.latest_decision, r.latest_trust_score, kr, r.surviving_poisons_caught, r.findings_caught
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verigate_core::CertificateVerification;

    #[test]
    fn cert_verify_gate_fails_closed_on_block_rejected_and_enforces_human_approval() {
        let mk = |kind: &str, gate: Option<&str>, human: Option<&str>| CertificateVerification {
            valid: true,
            digest_matches: true,
            signature_valid: true,
            key_trusted: true,
            not_expired: true,
            expected_sha256: "a".repeat(64),
            recorded_sha256: "a".repeat(64),
            reason: "VERIFIED".to_string(),
            artifact_kind: Some(kind.to_string()),
            gate_decision: gate.map(String::from),
            human_decision: human.map(String::from),
        };

        // 1. Cryptographically valid BLOCK cert MUST fail exit gate unless --allow-blocked-envelope
        let blocked_cert = mk("verification_certificate", Some("block"), None);
        assert!(evaluate_cert_verify_gate(&blocked_cert, false, false).is_err());
        assert!(evaluate_cert_verify_gate(&blocked_cert, true, false).is_ok());

        // 2. Cryptographically valid REJECTED human DSSE MUST fail unless --allow-blocked-envelope
        let rejected_human = mk(
            "human_approval",
            Some("human_evidence_review"),
            Some("rejected"),
        );
        assert!(evaluate_cert_verify_gate(&rejected_human, false, false).is_err());
        assert!(evaluate_cert_verify_gate(&rejected_human, true, false).is_ok());
        assert!(evaluate_cert_verify_gate(&rejected_human, true, true).is_err());

        // 3. --require-human-approval rejects machine AUTO_APPROVE certs and passes APPROVED human DSSE
        let machine_auto = mk("verification_certificate", Some("auto_approve"), None);
        assert!(evaluate_cert_verify_gate(&machine_auto, false, false).is_ok());
        assert!(evaluate_cert_verify_gate(&machine_auto, false, true).is_err());

        let approved_human = mk(
            "human_approval",
            Some("human_evidence_review"),
            Some("approved"),
        );
        assert!(evaluate_cert_verify_gate(&approved_human, false, true).is_ok());
    }

    #[test]
    fn git_diff_flag_parses_default_and_explicit_rev_and_rejects_flag_injection() {
        let cli_default = Cli::try_parse_from(["custodian", "verify", ".", "--git-diff"]).unwrap();
        match cli_default.command {
            Commands::Verify { git_diff, .. } => assert_eq!(git_diff.as_deref(), Some("HEAD")),
            _ => panic!("expected Verify"),
        }

        let cli_rev =
            Cli::try_parse_from(["custodian", "verify", ".", "--git-diff", "origin/main"]).unwrap();
        match cli_rev.command {
            Commands::Verify { git_diff, .. } => {
                assert_eq!(git_diff.as_deref(), Some("origin/main"))
            }
            _ => panic!("expected Verify"),
        }

        assert!(compute_git_diff_text(Path::new("."), "--output=evil").is_err());
        assert!(compute_git_diff_text(Path::new("."), "HEAD\n--evil").is_err());
    }
}
