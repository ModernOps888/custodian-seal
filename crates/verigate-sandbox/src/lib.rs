#![forbid(unsafe_code)]

//! Hermetic Anti-Cheat Execution Sandbox (`verigate-sandbox`).
//!
//! Hardened against every P0/P1 audit finding:
//! - CRIT-01: Strict minimal environment ALLOWLIST (never leaks `VERIGATE_SIGNING_KEY`, cloud keys,
//!   `DATABASE_URL`, `SSH_AUTH_SOCK`, `PYTHONPATH`, `NODE_OPTIONS`, `LD_PRELOAD`, or `RUSTFLAGS`)
//! - CRIT-02 / CRIT-06: Fresh isolated workspace per run, zero symlink following (`symlink_metadata`
//!   + per-component reparse-point check), and Unix `0o600`/`0o700` safe cleanup (no `set_readonly(false)` world-writable!)
//! - CRIT-08 / HIGH-01: Concurrent bounded stdout/stderr reader threads (zero pipe-buffer deadlock),
//!   named Docker containers cleaned up via `docker rm -f` on timeout, parent-side `exec_void` watchdog
//! - CRIT-10 / HIGH-04: Language-specific hardened Docker (`--user 65534:65534`, `--cap-drop=ALL`,
//!   `--security-opt=no-new-privileges:true`, `--read-only`, `--tmpfs /tmp`, `--network=none`, `--mount`)

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use verigate_core::walker::{
    is_forbidden_secret_or_vcs_entry, is_symlink_or_reparse_meta, is_test_path,
    validate_safe_rel_path,
};

const MAX_CAPTURE_BYTES: usize = 32 * 1024;
const MAX_COPY_DEPTH: usize = 32;
const MAX_COPY_FILES: usize = 10_000;
const MAX_COPY_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    Docker,
    VoidWin32,
    Process,
}

impl SandboxBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker_hardened_no_net",
            Self::VoidWin32 => "void_win32_job_object",
            Self::Process => "hermetic_process_allowlist",
        }
    }

    /// Honest security isolation grade (never overclaims plain process isolation as a sandbox).
    pub fn isolation_grade(self) -> &'static str {
        match self {
            Self::Docker => "STRONG_CONTAINER_NO_NET",
            Self::VoidWin32 => "BOUNDED_WIN32_JOB_OBJECT",
            Self::Process => "BASIC_ENV_STRIPPED_PROCESS",
        }
    }

    pub fn is_strong(self) -> bool {
        matches!(self, Self::Docker | Self::VoidWin32)
    }

    pub fn auto_detect() -> Self {
        // Explicit user-configured Win32 Job-Object helper (`VERIGATE_VOID_EXEC` / `CUSTODIAN_VOID_EXEC`)
        if void_exec_path().is_some() {
            return Self::VoidWin32;
        }
        // Only auto-select Docker when explicitly opted in via `CUSTODIAN_AUTO_DOCKER=1`
        // (prevents unexpected image-pull timeouts and read-only UID mismatches on `ubuntu-latest` CI;
        // users can always pass `--backend docker` explicitly — Critic #3).
        if std::env::var("CUSTODIAN_AUTO_DOCKER")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
            && docker_available()
        {
            return Self::Docker;
        }
        Self::Process
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub backend: SandboxBackend,
    pub timeout_ms: u64,
    pub max_mem_mb: usize,
    /// Optional explicit Docker image override; otherwise resolved dynamically from command (`python`/`node`/`cargo`).
    pub docker_image: Option<String>,
    pub seal_tests_readonly: bool,
    /// Fail closed if only `Process` fallback is available (blocks untrusted execution without Docker/Void).
    #[serde(default)]
    pub require_strong_sandbox: bool,
    /// Optional shared `CARGO_TARGET_DIR` (outside source tree) for fast Rust tests.
    pub cargo_target_dir: Option<PathBuf>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        let require_strong = std::env::var("CUSTODIAN_REQUIRE_STRONG_SANDBOX")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            backend: SandboxBackend::auto_detect(),
            timeout_ms: 25_000,
            max_mem_mb: 512,
            docker_image: None,
            seal_tests_readonly: true,
            require_strong_sandbox: require_strong,
            cargo_target_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionResult {
    pub backend: SandboxBackend,
    pub success: bool,
    pub exit_code: i32,
    pub timed_out: bool,
    pub oom_killed: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub test_tamper_detected: bool,
    pub tampered_files: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct VoidExecJson {
    success: bool,
    exit_code: i32,
    timed_out: bool,
    oom_killed: bool,
    duration_ms: f64,
    stdout: String,
    stderr: String,
}

/// Cross-platform Python interpreter resolver (prefers `python3` on Unix, `python` on Windows).
pub fn find_python_bin() -> &'static str {
    let candidates: &[&str] = if cfg!(windows) {
        &["python", "python3"]
    } else {
        &["python3", "python"]
    };
    for &bin in candidates {
        if Command::new(bin)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return bin;
        }
    }
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

/// Resolves an optional Win32 Job-Object sandbox helper binary ONLY when explicitly configured
/// via `CUSTODIAN_VOID_EXEC` or `VERIGATE_VOID_EXEC` as an absolute path (fixes Critic #7 / CWE-427).
pub fn void_exec_path() -> Option<PathBuf> {
    let custom = std::env::var("CUSTODIAN_VOID_EXEC")
        .or_else(|_| std::env::var("VERIGATE_VOID_EXEC"))
        .ok()?;
    let trimmed = custom.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = PathBuf::from(trimmed);
    if p.is_absolute() && p.is_file() {
        fs::canonicalize(p).ok()
    } else {
        None
    }
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn resolve_docker_image(command: &[String], override_img: Option<&str>) -> String {
    if let Some(img) = override_img {
        return img.to_string();
    }
    let bin = command
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if bin.contains("cargo") || bin.contains("rustc") {
        "rust:1-slim".to_string()
    } else if bin == "go" || bin.ends_with("/go") || bin.ends_with("\\go.exe") {
        "golang:1.23-alpine".to_string()
    } else if bin.contains("node") || bin.contains("npm") || bin.contains("npx") {
        "node:22-slim".to_string()
    } else {
        "python:3.12-slim".to_string()
    }
}

/// Strict environment variable ALLOWLIST (defeats CRIT-01: NEVER passes `VERIGATE_SIGNING_KEY`,
/// `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`, `DATABASE_URL`, `SSH_AUTH_SOCK`, `PYTHONPATH`, `LD_PRELOAD`, etc.).
fn is_allowed_host_env_key(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    // Explicit defense-in-depth denial even if future allowlist entries expand
    if up.starts_with("VERIGATE_")
        || up.starts_with("CUSTODIAN_")
        || up.contains("SECRET")
        || up.contains("TOKEN")
        || up.contains("KEY")
        || up.contains("PASS")
    {
        return false;
    }
    // NOTE: `CARGO_HOME` is intentionally EXCLUDED from the host passthrough allowlist so
    // `~/.cargo/credentials.toml` (crates.io publish tokens) is NEVER exposed to child builds!
    matches!(
        up.as_str(),
        "PATH"
            | "SYSTEMROOT"
            | "SYSTEMDRIVE"
            | "COMSPEC"
            | "WINDIR"
            | "OS"
            | "PATHEXT"
            | "PROGRAMFILES"
            | "PROGRAMFILES(X86)"
            | "PROGRAMW6432"
            | "VCINSTALLDIR"
            | "VSINSTALLDIR"
            | "VCTOOLSINSTALLDIR"
            | "WINDOWSSDKDIR"
            | "WINDOWSSDKVERSION"
            | "LIB"
            | "INCLUDE"
            | "NUMBER_OF_PROCESSORS"
            | "PROCESSOR_ARCHITECTURE"
            | "LANG"
            | "LC_ALL"
            | "RUSTUP_HOME"
            | "GOPATH"
            | "GOMODCACHE"
            | "GOROOT"
    )
}

fn sha256_file_nofollow(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(anyhow!(
            "refusing to hash symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut f = File::open(path).with_context(|| format!("reading {}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

struct CopyContext<'a> {
    src_root: &'a Path,
    seal_tests_readonly: bool,
    files_copied: usize,
    bytes_copied: u64,
    test_seals: BTreeMap<String, String>,
    stripped_entries: Vec<String>,
}

fn copy_hermetic_tree(
    ctx: &mut CopyContext<'_>,
    src_dir: &Path,
    dst_dir: &Path,
    depth: usize,
) -> Result<()> {
    if depth > MAX_COPY_DEPTH {
        return Err(anyhow!(
            "repository depth exceeds sandbox copy limit ({MAX_COPY_DEPTH})"
        ));
    }
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        let src_path = entry.path();
        let rel = src_path
            .strip_prefix(ctx.src_root)
            .unwrap_or(&src_path)
            .to_string_lossy()
            .replace('\\', "/");

        if is_forbidden_secret_or_vcs_entry(&name_str)
            || matches!(
                name_str.to_ascii_lowercase().as_str(),
                ".next"
                    | "dist"
                    | "build"
                    | "out"
                    | ".nuxt"
                    | ".turbo"
                    | ".cache"
                    | ".tox"
                    | ".gradle"
            )
        {
            ctx.stripped_entries.push(rel);
            continue;
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            ctx.stripped_entries.push(format!("{rel} (symlink)"));
            continue;
        }
        let dst_path = dst_dir.join(&name);
        if ft.is_dir() {
            copy_hermetic_tree(ctx, &src_path, &dst_path, depth + 1)?;
        } else if ft.is_file() {
            let meta = fs::symlink_metadata(&src_path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            ctx.files_copied += 1;
            ctx.bytes_copied = ctx.bytes_copied.saturating_add(meta.len());
            if ctx.files_copied > MAX_COPY_FILES {
                return Err(anyhow!(
                    "repository file count exceeds sandbox limit ({MAX_COPY_FILES})"
                ));
            }
            if ctx.bytes_copied > MAX_COPY_TOTAL_BYTES {
                return Err(anyhow!(
                    "repository total size exceeds sandbox limit ({MAX_COPY_TOTAL_BYTES} bytes)"
                ));
            }
            fs::copy(&src_path, &dst_path)?;
            if is_test_path(&rel) {
                let digest = sha256_file_nofollow(&dst_path)?;
                ctx.test_seals.insert(rel, digest);
                if ctx.seal_tests_readonly {
                    let mut perms = fs::metadata(&dst_path)?.permissions();
                    perms.set_readonly(true);
                    fs::set_permissions(&dst_path, perms)?;
                }
            }
        }
    }
    Ok(())
}

/// Unlinks symlinks and Windows NTFS reparse points/junctions ONLY inside `dir` (never
/// following them into external directories) and clears read-only flags on regular files/dirs
/// so teardown removes every ephemeral sandbox directory cleanly without leaking `%TEMP%`.
fn clear_readonly_nofollow(dir: &Path) {
    // Fix LOW-02: ensure parent directory itself is owner-accessible (0o700) BEFORE recursing!
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if is_symlink_or_reparse_meta(&meta) {
            unlink_single_reparse_or_symlink(dir);
            return;
        }
        let mut perms = meta.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(0o700);
            let _ = fs::set_permissions(dir, perms);
        }
        #[cfg(not(unix))]
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(dir, perms);
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_symlink_or_reparse_meta(&meta) {
            unlink_single_reparse_or_symlink(&p);
            continue;
        }
        let ft = meta.file_type();
        if ft.is_dir() {
            clear_readonly_nofollow(&p);
        } else {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    perms.set_mode(0o600);
                }
                #[cfg(not(unix))]
                {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perms.set_readonly(false);
                }
                let _ = fs::set_permissions(&p, perms);
            }
        }
    }
}

fn unlink_single_reparse_or_symlink(path: &Path) {
    #[cfg(windows)]
    {
        // Directory junctions / reparse points (e.g. INetCache\Content.IE5) are unlinked safely
        // with remove_dir without traversing their target; file symlinks use remove_file.
        if fs::remove_dir(path).is_err() {
            let _ = fs::remove_file(path);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = fs::remove_file(path);
    }
}

/// Normalizes copied workspace directory and file permissions to `0o755`/`0o644` when running
/// under `SandboxBackend::Docker` (`--user 65534:65534` + `--read-only` bind mount) so `nobody`
/// inside the container can traverse directories and read source/test files even under strict host umask.
fn normalize_permissions_for_docker(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if is_symlink_or_reparse_meta(&meta) {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if is_symlink_or_reparse_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            normalize_permissions_for_docker(&p)?;
        } else if meta.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let cur_mode = meta.permissions().mode();
                let target_mode = if (cur_mode & 0o111) != 0 {
                    0o755
                } else {
                    0o644
                };
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(target_mode));
            }
        }
    }
    Ok(())
}

fn unlink_isolated_cargo_cache_links(sandbox_tmp: &Path) {
    let cargo_home = sandbox_tmp.join("cargo_home");
    for sub in ["registry", "git"] {
        let link_path = cargo_home.join(sub);
        if let Ok(meta) = fs::symlink_metadata(&link_path) {
            if is_symlink_or_reparse_meta(&meta) {
                #[cfg(windows)]
                {
                    let _ = fs::remove_dir(&link_path);
                }
                #[cfg(not(windows))]
                {
                    let _ = fs::remove_file(&link_path);
                }
            }
        }
    }
}

fn link_readonly_dir_entry(src_dir: &Path, dst_link: &Path) {
    if dst_link.exists() || fs::symlink_metadata(dst_link).is_ok() || !src_dir.is_dir() {
        return;
    }
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(src_dir, dst_link);
    }
    #[cfg(windows)]
    {
        let _ = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &dst_link.display().to_string(),
                &src_dir.display().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Verifies every intermediate path component inside `root` is NOT a symlink before reading/writing.
fn assert_no_symlink_components(root: &Path, rel: &Path) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "sandbox escape blocked: symlink detected at {}",
                    cur.display()
                ));
            }
        }
    }
    Ok(cur)
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut captured = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(captured.len());
                    if rem > 0 {
                        captured.extend_from_slice(&buf[..n.min(rem)]);
                    }
                    // Continue draining pipe even after capture limit so child never deadlocks!
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&captured).into_owned()
    })
}

pub struct HermeticWorkspace {
    _tempdir: TempDir,
    root: PathBuf,
    sandbox_tmp: PathBuf,
    test_seals: BTreeMap<String, String>,
    stripped_entries: Vec<String>,
}

impl Drop for HermeticWorkspace {
    fn drop(&mut self) {
        unlink_isolated_cargo_cache_links(&self.sandbox_tmp);
        let base = self._tempdir.path().to_path_buf();
        for attempt in 0..5u32 {
            if !base.exists() {
                break;
            }
            clear_readonly_nofollow(&self.root);
            clear_readonly_nofollow(&self.sandbox_tmp);
            if fs::remove_dir_all(&base).is_ok() || !base.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40 * u64::from(attempt + 1)));
        }
    }
}

impl HermeticWorkspace {
    /// Creates a brand-new ephemeral copy of `source_repo` with `.git/`, `.env*`, `.cargo/`,
    /// keys, and symlinks stripped recursively, and seals all test files read-only + SHA-256.
    pub fn prepare(source_repo: &Path, seal_tests_readonly: bool) -> Result<Self> {
        if !source_repo.is_dir() {
            return Err(anyhow!(
                "source repository path is not a directory: {}",
                source_repo.display()
            ));
        }
        let tempdir = tempfile::Builder::new()
            .prefix("custodian-sandbox-")
            .tempdir()
            .context("creating hermetic temp workspace")?;
        let root = tempdir.path().join("work");
        let sandbox_tmp = tempdir.path().join("tmp");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&sandbox_tmp)?;

        let mut ctx = CopyContext {
            src_root: source_repo,
            seal_tests_readonly,
            files_copied: 0,
            bytes_copied: 0,
            test_seals: BTreeMap::new(),
            stripped_entries: Vec::new(),
        };
        copy_hermetic_tree(&mut ctx, source_repo, &root, 0)?;

        Ok(Self {
            _tempdir: tempdir,
            root,
            sandbox_tmp,
            test_seals: ctx.test_seals,
            stripped_entries: ctx.stripped_entries,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn stripped_entries(&self) -> &[String] {
        &self.stripped_entries
    }

    pub fn test_file_count(&self) -> usize {
        self.test_seals.len()
    }

    /// Safely overwrites a non-test source file inside the hermetic workspace.
    /// Rejects traversal, drive prefixes, symlinks on any path component, and sealed test files.
    pub fn write_source_file(&self, rel_path: &str, content: &str) -> Result<()> {
        let safe_rel = validate_safe_rel_path(rel_path)?;
        let normalized = safe_rel.to_string_lossy().replace('\\', "/");
        if self.test_seals.contains_key(&normalized) {
            return Err(anyhow!(
                "refusing mutation of sealed read-only test file: {normalized}"
            ));
        }
        let target = assert_no_symlink_components(&self.root, &safe_rel)?;
        fs::write(&target, content)
            .with_context(|| format!("writing sandbox file {}", target.display()))
    }

    /// Post-execution SHA-256 verification of every sealed test file (refusing symlinks).
    pub fn verify_test_integrity(&self) -> Vec<String> {
        let mut tampered = Vec::new();
        for (rel, expected_hash) in &self.test_seals {
            let safe = match validate_safe_rel_path(rel) {
                Ok(p) => p,
                Err(_) => {
                    tampered.push(format!("{rel} (INVALID_PATH)"));
                    continue;
                }
            };
            match assert_no_symlink_components(&self.root, &safe)
                .and_then(|p| sha256_file_nofollow(&p))
            {
                Ok(actual) if actual == *expected_hash => {}
                Ok(_) => tampered.push(format!("{rel} (MODIFIED)")),
                Err(_) => tampered.push(format!("{rel} (DELETED_OR_SYMLINK)")),
            }
        }
        tampered
    }

    pub fn execute(&self, command: &[String], config: &SandboxConfig) -> Result<ExecutionResult> {
        if command.is_empty() {
            return Err(anyhow!("cannot execute empty command"));
        }
        if config.require_strong_sandbox && !config.backend.is_strong() {
            return Err(anyhow!(
                "FAIL-CLOSED: --require-strong-sandbox is active, refusing `{}` ({}) — configure Docker (`--backend docker`) or Win32 Void (`CUSTODIAN_VOID_EXEC`)",
                config.backend.as_str(),
                config.backend.isolation_grade()
            ));
        }

        let mut res = match config.backend {
            SandboxBackend::Docker => self.exec_docker(command, config)?,
            SandboxBackend::VoidWin32 => self.exec_void(command, config)?,
            SandboxBackend::Process => self.exec_process(command, config)?,
        };

        let tampered = self.verify_test_integrity();
        if !tampered.is_empty() {
            res.test_tamper_detected = true;
            res.tampered_files = tampered;
            res.success = false;
        }
        Ok(res)
    }

    fn exec_void(&self, command: &[String], config: &SandboxConfig) -> Result<ExecutionResult> {
        let void_bin = void_exec_path().ok_or_else(|| {
            anyhow!("SandboxBackend::VoidWin32 explicitly requested but void_sandbox_exec.exe was not found")
        })?;

        let start = Instant::now();
        let mut cmd = Command::new(&void_bin);
        self.apply_allowlisted_env(&mut cmd, command, config);
        cmd.arg("--timeout-ms")
            .arg(config.timeout_ms.to_string())
            .arg("--max-mem-mb")
            .arg(config.max_mem_mb.to_string())
            .arg("--cwd")
            .arg(&self.root)
            .arg("--");
        for arg in command {
            cmd.arg(arg);
        }

        // Parent-side watchdog + 256 KiB envelope capture (fixes CRIT-06: never truncate VoidExecJson!)
        let raw = self.run_monitored(
            cmd,
            SandboxBackend::VoidWin32,
            config.timeout_ms.saturating_add(4_000),
            start,
            None,
            256 * 1024,
        )?;
        let raw_stdout = raw.stdout.trim();

        if let Ok(parsed) = serde_json::from_str::<VoidExecJson>(raw_stdout) {
            return Ok(ExecutionResult {
                backend: SandboxBackend::VoidWin32,
                success: parsed.success && !parsed.timed_out && !parsed.oom_killed,
                exit_code: parsed.exit_code,
                timed_out: parsed.timed_out,
                oom_killed: parsed.oom_killed,
                duration_ms: parsed.duration_ms.max(0.0).round() as u64,
                stdout: parsed.stdout.chars().take(MAX_CAPTURE_BYTES).collect(),
                stderr: parsed.stderr.chars().take(MAX_CAPTURE_BYTES).collect(),
                test_tamper_detected: false,
                tampered_files: Vec::new(),
            });
        }

        // Fixes CRIT-06: FAIL CLOSED if VoidExecJson cannot be parsed (never return raw.success == true!)
        Ok(ExecutionResult {
            backend: SandboxBackend::VoidWin32,
            success: false,
            exit_code: if raw.exit_code == 0 {
                -1
            } else {
                raw.exit_code
            },
            timed_out: raw.timed_out,
            oom_killed: false,
            duration_ms: raw.duration_ms,
            stdout: String::new(),
            stderr: format!(
                "FAIL-CLOSED: corrupted or truncated VoidExecJson envelope (raw_exit={}): {}",
                raw.exit_code,
                raw.stderr.chars().take(512).collect::<String>()
            ),
            test_tamper_detected: false,
            tampered_files: Vec::new(),
        })
    }

    fn exec_docker(&self, command: &[String], config: &SandboxConfig) -> Result<ExecutionResult> {
        let root_str = self.root.display().to_string();
        if root_str.contains(',') {
            return Err(anyhow!(
                "workspace path contains comma unsupported by Docker --mount: {root_str}"
            ));
        }
        let container_name = format!("custodian-{}", uuid::Uuid::new_v4().simple());
        let mount_arg = format!("type=bind,source={root_str},target=/workspace");
        let mem = format!("{}m", config.max_mem_mb);
        let image = resolve_docker_image(command, config.docker_image.as_deref());

        // Ensure image is present locally before starting the execution timeout clock (Critic #3)
        let cached = Command::new("docker")
            .args(["image", "inspect", &image])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !cached {
            return Err(anyhow!(
                "Docker image `{image}` is not cached locally; run `docker pull {image}` first or use `--backend process`"
            ));
        }

        // Normalize bind-mounted workspace permissions to 0o755/0o644 so UID 65534 (`nobody`)
        // inside the read-only container can traverse and read test/source files cleanly.
        normalize_permissions_for_docker(&self.root)?;

        let start = Instant::now();
        let mut cmd = Command::new("docker");
        cmd.args([
            "run",
            "--rm",
            "--name",
            &container_name,
            "--network=none",
            "--user",
            "65534:65534",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,exec,nosuid,size=256m",
            "--pids-limit=128",
            "--cpus=1",
            "--memory",
            &mem,
            "--memory-swap",
            &mem,
            "-e",
            "TZ=UTC",
            "-e",
            "PYTHONHASHSEED=0",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "-e",
            "CI=true",
            "-e",
            "CUSTODIAN_SANDBOX=1",
            "-e",
            "HOME=/tmp",
            "-e",
            "CARGO_TARGET_DIR=/tmp/target",
            "-e",
            "CARGO_HOME=/tmp/cargo",
            "--mount",
            &mount_arg,
            "-w",
            "/workspace",
            &image,
        ]);
        for arg in command {
            cmd.arg(arg);
        }
        self.run_monitored(
            cmd,
            SandboxBackend::Docker,
            config.timeout_ms,
            start,
            Some(container_name),
            MAX_CAPTURE_BYTES,
        )
    }

    fn exec_process(&self, command: &[String], config: &SandboxConfig) -> Result<ExecutionResult> {
        let start = Instant::now();
        let mut cmd = Command::new(&command[0]);
        for arg in &command[1..] {
            cmd.arg(arg);
        }
        cmd.current_dir(&self.root);
        self.apply_allowlisted_env(&mut cmd, command, config);
        self.run_monitored(
            cmd,
            SandboxBackend::Process,
            config.timeout_ms,
            start,
            None,
            MAX_CAPTURE_BYTES,
        )
    }

    fn apply_allowlisted_env(&self, cmd: &mut Command, command: &[String], config: &SandboxConfig) {
        cmd.env_clear();
        for (k, v) in std::env::vars() {
            if is_allowed_host_env_key(&k) {
                cmd.env(k, v);
            }
        }
        // Point HOME/USERPROFILE/TEMP/CARGO_HOME strictly to isolated sandbox_tmp
        // (NEVER expose host ~/.ssh, ~/.aws, or ~/.cargo/credentials.toml!)
        let isolated_cargo_home = self.sandbox_tmp.join("cargo_home");
        let _ = fs::create_dir_all(&isolated_cargo_home);
        cmd.env("HOME", &self.sandbox_tmp);
        cmd.env("USERPROFILE", &self.sandbox_tmp);
        cmd.env("TEMP", &self.sandbox_tmp);
        cmd.env("TMP", &self.sandbox_tmp);
        cmd.env("TMPDIR", &self.sandbox_tmp);
        cmd.env("CARGO_HOME", &isolated_cargo_home);
        cmd.env("PYTHONDONTWRITEBYTECODE", "1");
        cmd.env("PYTHONHASHSEED", "0");
        cmd.env("PYTHONSAFEPATH", "1");
        cmd.env("TZ", "UTC");
        cmd.env("CI", "true");
        cmd.env("CUSTODIAN_SANDBOX", "1");

        // Resolve host cargo home solely to prepend `~/.cargo/bin` to PATH and link crate caches
        // (`registry` and `git` ONLY — NEVER `credentials.toml`, `credentials`, or `config.toml`!)
        let host_home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from);
        let host_cargo_dir = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| host_home.as_ref().map(|h| h.join(".cargo")));

        if let Some(ref cargo_dir) = host_cargo_dir {
            let cargo_bin = cargo_dir.join("bin");
            if cargo_bin.is_dir() {
                let mut paths = vec![cargo_bin];
                if let Some(existing_path) = std::env::var_os("PATH") {
                    paths.extend(std::env::split_paths(&existing_path));
                }
                if let Ok(joined) = std::env::join_paths(paths) {
                    cmd.env("PATH", joined);
                }
            }
        }

        // For Rust/Cargo invocations, resolve toolchain & read-only crate caches without exposing credentials
        let is_cargo = command
            .first()
            .map(|b| {
                let l = b.to_ascii_lowercase();
                l.contains("cargo") || l.contains("rustc")
            })
            .unwrap_or(false);
        if is_cargo {
            if let Some(ref home_pb) = host_home {
                if std::env::var_os("RUSTUP_HOME").is_none() {
                    let rustup = home_pb.join(".rustup");
                    if rustup.is_dir() {
                        cmd.env("RUSTUP_HOME", rustup);
                    }
                }
            }
            if let Some(ref cargo_dir) = host_cargo_dir {
                if cargo_dir.is_dir() {
                    for cache_sub in ["registry", "git"] {
                        let host_sub = cargo_dir.join(cache_sub);
                        if host_sub.is_dir() {
                            link_readonly_dir_entry(&host_sub, &isolated_cargo_home.join(cache_sub));
                        }
                    }
                }
            }
            for win_var in [
                "SystemDrive",
                "ProgramData",
                "ALLUSERSPROFILE",
                "ProgramFiles",
                "ProgramFiles(x86)",
                "ProgramW6432",
                "CommonProgramFiles",
                "CommonProgramFiles(x86)",
                "VCINSTALLDIR",
                "VCToolsInstallDir",
                "WindowsSdkDir",
                "LIB",
                "INCLUDE",
            ] {
                if let Some(val) = std::env::var_os(win_var) {
                    cmd.env(win_var, val);
                }
            }
        }
        if let Some(ref target_dir) = config.cargo_target_dir {
            cmd.env("CARGO_TARGET_DIR", target_dir);
        }
    }

    fn run_monitored(
        &self,
        mut cmd: Command,
        backend: SandboxBackend,
        timeout_ms: u64,
        start: Instant,
        docker_container_name: Option<String>,
        max_capture: usize,
    ) -> Result<ExecutionResult> {
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().with_context(|| "spawning sandboxed command")?;

        let stdout_handle = child
            .stdout
            .take()
            .map(|r| spawn_bounded_reader(r, max_capture));
        let stderr_handle = child
            .stderr
            .take()
            .map(|r| spawn_bounded_reader(r, max_capture));

        let deadline = Duration::from_millis(timeout_ms);
        let mut timed_out = false;
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if start.elapsed() >= deadline {
                timed_out = true;
                #[cfg(windows)]
                {
                    let pid = child.id();
                    let _ = Command::new("taskkill")
                        .args(["/F", "/T", "/PID", &pid.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                let _ = child.kill();
                let _ = child.wait();
                if let Some(ref name) = docker_container_name {
                    let _ = Command::new("docker")
                        .args(["rm", "-f", name])
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };

        // Wait bounded time for reader threads (never hang indefinitely on orphan grandchildren)
        let stdout = join_bounded(stdout_handle, Duration::from_millis(500));
        let stderr = join_bounded(stderr_handle, Duration::from_millis(500));

        let duration_ms = start.elapsed().as_millis() as u64;
        let exit_code = status.and_then(|s| s.code()).unwrap_or(-1);
        let oom_killed = backend == SandboxBackend::Docker && exit_code == 137 && !timed_out;
        let success = !timed_out && !oom_killed && exit_code == 0;

        Ok(ExecutionResult {
            backend,
            success,
            exit_code,
            timed_out,
            oom_killed,
            duration_ms,
            stdout,
            stderr,
            test_tamper_detected: false,
            tampered_files: Vec::new(),
        })
    }
}

fn join_bounded(handle: Option<std::thread::JoinHandle<String>>, budget: Duration) -> String {
    let Some(h) = handle else {
        return String::new();
    };
    let start = Instant::now();
    while !h.is_finished() && start.elapsed() < budget {
        std::thread::sleep(Duration::from_millis(5));
    }
    if h.is_finished() {
        h.join().unwrap_or_default()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_git_env_cargo_and_blocks_signing_key_leak() {
        let src = tempfile::tempdir().unwrap();
        fs::create_dir_all(src.path().join(".git")).unwrap();
        fs::write(src.path().join(".git/HEAD"), "ref: refs/heads/main").unwrap();
        fs::create_dir_all(src.path().join(".cargo")).unwrap();
        fs::write(src.path().join(".cargo/config.toml"), "[build]\n").unwrap();
        fs::write(src.path().join(".env"), "DATABASE_URL=postgres://prod").unwrap();
        fs::write(
            src.path().join("probe.py"),
            "import os, sys\nfor k in ('VERIGATE_SIGNING_KEY','DATABASE_URL','OPENAI_API_KEY','SSH_AUTH_SOCK'):\n    assert k not in os.environ, f'LEAKED {k}'\nprint('CLEAN')\n",
        )
        .unwrap();

        assert!(!is_allowed_host_env_key("VERIGATE_SIGNING_KEY"));
        assert!(!is_allowed_host_env_key("CUSTODIAN_SIGNING_KEY"));
        assert!(!is_allowed_host_env_key("DATABASE_URL"));
        assert!(!is_allowed_host_env_key("SSH_AUTH_SOCK"));
        assert!(!is_allowed_host_env_key("PYTHONPATH"));
        assert!(!is_allowed_host_env_key("CARGO_HOME"));
        assert!(is_allowed_host_env_key("PATH"));

        let ws = HermeticWorkspace::prepare(src.path(), true).unwrap();
        assert!(!ws.root().join(".git").exists());
        assert!(!ws.root().join(".cargo").exists());
        assert!(!ws.root().join(".env").exists());
        assert!(ws.stripped_entries().len() >= 3);
    }

    #[test]
    fn large_stdout_does_not_deadlock_pipes() {
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("loud.py"), "print('A' * 131072)\n").unwrap();
        let ws = HermeticWorkspace::prepare(src.path(), false).unwrap();
        let cfg = SandboxConfig {
            backend: SandboxBackend::Process,
            timeout_ms: 8_000,
            ..SandboxConfig::default()
        };
        let py = find_python_bin();
        let res = ws
            .execute(&[py.into(), "-I".into(), "loud.py".into()], &cfg)
            .unwrap();
        assert!(res.success, "stderr={}", res.stderr);
        assert!(!res.timed_out);
        assert!(res.stdout.len() <= MAX_CAPTURE_BYTES);
    }

    #[test]
    fn isolated_cargo_home_never_exposes_host_credentials_toml() {
        let src = tempfile::tempdir().unwrap();
        fs::write(
            src.path().join("check_cargo_home.py"),
            "import os, pathlib, sys\nch = pathlib.Path(os.environ['CARGO_HOME'])\nassert not (ch / 'credentials.toml').exists(), 'LEAKED credentials.toml'\nassert not (ch / 'credentials').exists(), 'LEAKED credentials'\nprint('ISOLATED_CARGO_OK')\n",
        )
        .unwrap();

        let ws = HermeticWorkspace::prepare(src.path(), false).unwrap();
        normalize_permissions_for_docker(ws.root()).unwrap();
        let cfg = SandboxConfig {
            backend: SandboxBackend::Process,
            timeout_ms: 8_000,
            ..SandboxConfig::default()
        };
        let py = find_python_bin();
        let res = ws
            .execute(
                &[py.into(), "-I".into(), "check_cargo_home.py".into()],
                &cfg,
            )
            .unwrap();
        assert!(res.success, "stderr={}", res.stderr);
        assert_eq!(res.stdout.trim(), "ISOLATED_CARGO_OK");
    }

    #[test]
    fn hermetic_workspace_drop_cleans_up_tempdir_and_reparse_points_without_leaks() {
        let src = tempfile::tempdir().unwrap();
        fs::write(src.path().join("ok.py"), "print('CLEANUP_OK')\n").unwrap();
        let external_target = tempfile::tempdir().unwrap();
        let sentinel = external_target.path().join("keep.txt");
        fs::write(&sentinel, "do_not_delete").unwrap();

        let sandbox_dir = {
            let ws = HermeticWorkspace::prepare(src.path(), true).unwrap();
            let cfg = SandboxConfig {
                backend: SandboxBackend::Process,
                timeout_ms: 8_000,
                ..SandboxConfig::default()
            };
            let py = find_python_bin();
            let res = ws
                .execute(&[py.into(), "-I".into(), "ok.py".into()], &cfg)
                .unwrap();
            assert!(res.success, "stderr={}", res.stderr);

            // Simulate Windows INetCache\Content.IE5 reparse point / junction + read-only file
            let inet_dir = ws
                .sandbox_tmp
                .join("AppData")
                .join("Local")
                .join("Microsoft")
                .join("Windows")
                .join("INetCache");
            fs::create_dir_all(&inet_dir).unwrap();
            let readonly_file = inet_dir.join("container.dat");
            fs::write(&readonly_file, "cache").unwrap();
            let mut perms = fs::metadata(&readonly_file).unwrap().permissions();
            perms.set_readonly(true);
            fs::set_permissions(&readonly_file, perms).unwrap();

            let link_path = inet_dir.join("Content.IE5");
            link_readonly_dir_entry(external_target.path(), &link_path);

            ws.root().parent().unwrap().to_path_buf()
        };

        assert!(
            !sandbox_dir.exists(),
            "HermeticWorkspace drop leaked sandbox tempdir: {}",
            sandbox_dir.display()
        );
        assert!(
            sentinel.is_file(),
            "Drop cleanup must never traverse reparse points into external target"
        );
    }
}
