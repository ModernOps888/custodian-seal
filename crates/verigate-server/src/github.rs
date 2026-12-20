//! Hardened Ephemeral GitHub Repository Verification Cloner (`verigate-server::github`).
//!
//! Security-by-Design controls (defeats SSRF, CVE-2025-48384, CVE-2026-111760, and flag injection):
//! - Strict pure-Rust URL parser accepting ONLY `https://github.com/<owner>/<repo>` (optional
//!   `/tree/<ref>` or `/pull/<number>`, or explicit `github:<owner>/<repo>` shorthand).
//! - Rejects `http://`, `file://`, `ssh://`, `ext::`, userinfo (`@`), query/fragments, private IPs,
//!   lookalike hostnames, path traversal (`..`), and leading `-` (git argument injection).
//! - Clones into an isolated `tempfile::TempDir` (auto-deleted on Drop) using argument arrays only
//!   with every Git RCE vector explicitly disabled:
//!   `-c protocol.allow=never -c protocol.https.allow=always -c core.hooksPath=<empty_dir>
//!    -c core.fsmonitor=false -c core.symlinks=false -c submodule.recurse=false
//!    -c credential.interactive=never` + `GIT_TERMINAL_PROMPT=0` + `GIT_ALLOW_PROTOCOL=https`.

use anyhow::{anyhow, Context, Result};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const CLONE_TIMEOUT_SECS: u64 = 45;
const MAX_STDERR_CHARS: usize = 600;
const MAX_GIT_PIPE_CAPTURE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubRef {
    DefaultBranch,
    BranchOrTag(String),
    PullRequest(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubTarget {
    pub owner: String,
    pub repo: String,
    pub git_ref: GitHubRef,
}

impl GitHubTarget {
    pub fn clone_url(&self) -> String {
        format!("https://github.com/{}/{}.git", self.owner, self.repo)
    }

    pub fn display_name(&self) -> String {
        match &self.git_ref {
            GitHubRef::DefaultBranch => format!("github:{}/{}", self.owner, self.repo),
            GitHubRef::BranchOrTag(r) => format!("github:{}/{}@{}", self.owner, self.repo, r),
            GitHubRef::PullRequest(n) => format!("github:{}/{}#pr-{}", self.owner, self.repo, n),
        }
    }
}

pub struct ClonedGitHubRepo {
    _workspace_tmp: tempfile::TempDir,
    _empty_hooks_tmp: tempfile::TempDir,
    pub repo_path: PathBuf,
    pub display_name: String,
    pub commit_sha: Option<String>,
}

/// Returns `true` if `raw` looks like a GitHub URL or explicit `github:owner/repo` target.
pub fn looks_like_github_target(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with("https://github.com/")
        || t.starts_with("http://github.com/")
        || t.starts_with("github:")
}

fn is_valid_github_ident(s: &str, max_len: usize) -> bool {
    if s.is_empty() || s.len() > max_len {
        return false;
    }
    if s.starts_with('-') || s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_git_ref_name(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    if s.starts_with('-')
        || s.starts_with('/')
        || s.ends_with('/')
        || s.starts_with('.')
        || s.ends_with('.')
        || s.contains("..")
        || s.contains("//")
        || s.contains("@{")
    {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

/// Strictly parses a GitHub repository target without regexes or SSRF-prone redirects.
///
/// Accepted forms:
/// - `https://github.com/<owner>/<repo>` (with optional `.git`)
/// - `https://github.com/<owner>/<repo>/tree/<branch-or-tag>`
/// - `https://github.com/<owner>/<repo>/pull/<pr-number>`
/// - `github:<owner>/<repo>` or `<owner>/<repo>` (when called via GitHub-specific endpoints)
pub fn parse_github_target(raw: &str) -> Result<GitHubTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(anyhow!("GitHub target must be 1..=256 characters"));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(anyhow!(
            "GitHub target contains disallowed whitespace or control characters"
        ));
    }
    if trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(anyhow!(
            "GitHub target contains disallowed URL characters (@, ?, #, \\, or ..)"
        ));
    }

    let path_part = if let Some(rest) = trimmed.strip_prefix("https://") {
        let Some((host, path)) = rest.split_once('/') else {
            return Err(anyhow!(
                "expected https://github.com/<owner>/<repo>, missing repository path"
            ));
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return Err(anyhow!(
                "only https://github.com repositories are permitted (got host `{host}`)"
            ));
        }
        path
    } else if trimmed.contains("://") {
        return Err(anyhow!(
            "unsupported URL scheme; only https://github.com/<owner>/<repo> is permitted"
        ));
    } else if let Some(rest) = trimmed.strip_prefix("github:") {
        rest
    } else if !trimmed.contains(':') {
        trimmed
    } else {
        return Err(anyhow!(
            "unsupported repository specification; use https://github.com/<owner>/<repo>"
        ));
    };

    let path_clean = path_part.trim_end_matches('/');
    let parts: Vec<&str> = path_clean.split('/').collect();
    if parts.len() < 2 {
        return Err(anyhow!(
            "expected <owner>/<repo> (for example https://github.com/owner/repo)"
        ));
    }

    let owner = parts[0];
    let repo_raw = parts[1];
    let repo = repo_raw.strip_suffix(".git").unwrap_or(repo_raw);

    if !is_valid_github_ident(owner, 64) {
        return Err(anyhow!("invalid GitHub owner name `{owner}`"));
    }
    if !is_valid_github_ident(repo, 100) {
        return Err(anyhow!("invalid GitHub repository name `{repo}`"));
    }

    let git_ref = match parts.len() {
        2 => GitHubRef::DefaultBranch,
        4 if parts[2] == "pull" => {
            let pr_num: u64 = parts[3]
                .parse()
                .map_err(|_| anyhow!("invalid GitHub pull request number `{}`", parts[3]))?;
            if pr_num == 0 {
                return Err(anyhow!("GitHub pull request number must be > 0"));
            }
            GitHubRef::PullRequest(pr_num)
        }
        n if n >= 4 && parts[2] == "tree" => {
            let ref_name = parts[3..].join("/");
            if !is_valid_git_ref_name(&ref_name) {
                return Err(anyhow!("invalid GitHub branch or tag name `{ref_name}`"));
            }
            GitHubRef::BranchOrTag(ref_name)
        }
        _ => {
            return Err(anyhow!(
                "unsupported GitHub URL path; use https://github.com/<owner>/<repo>, /tree/<ref>, or /pull/<number>"
            ));
        }
    };

    Ok(GitHubTarget {
        owner: owner.to_string(),
        repo: repo.to_string(),
        git_ref,
    })
}

fn hardened_git_cmd(empty_hooks_dir: &Path) -> Command {
    let hooks_subdir = empty_hooks_dir.join("hooks");
    let _ = std::fs::create_dir_all(&hooks_subdir);
    let empty_gitconfig = empty_hooks_dir.join(".gitconfig");
    if !empty_gitconfig.exists() {
        let _ = std::fs::write(&empty_gitconfig, b"");
    }

    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", &empty_gitconfig)
        .env("GIT_ALLOW_PROTOCOL", "https")
        .env("GIT_LFS_SKIP_SMUDGE", "1")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GH_TOKEN")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env_remove("GIT_SSH")
        .env_remove("GIT_SSH_COMMAND")
        .arg("-c")
        .arg("protocol.allow=never")
        .arg("-c")
        .arg("protocol.https.allow=always")
        .arg("-c")
        .arg(format!("core.hooksPath={}", hooks_subdir.display()))
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("-c")
        .arg("core.symlinks=false")
        .arg("-c")
        .arg("submodule.recurse=false")
        .arg("-c")
        .arg("credential.interactive=never")
        .arg("-c")
        .arg("credential.helper=")
        .arg("-c")
        .arg("filter.lfs.clean=")
        .arg("-c")
        .arg("filter.lfs.smudge=")
        .arg("-c")
        .arg("filter.lfs.process=")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn spawn_git_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut captured = Vec::with_capacity(2048);
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(captured.len());
                    if rem > 0 {
                        captured.extend_from_slice(&buf[..n.min(rem)]);
                    }
                    // Keep draining past max_bytes so child git never blocks on a 4 KB pipe!
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&captured).into_owned()
    })
}

fn join_git_reader_bounded(
    handle: Option<std::thread::JoinHandle<String>>,
    budget: Duration,
) -> String {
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

fn kill_git_process_tree(child: &mut std::process::Child) {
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
}

fn run_git_bounded(mut cmd: Command, timeout: Duration, step_label: &str) -> Result<String> {
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to start git for {step_label} (is git installed?)"))?;

    let out_handle = child
        .stdout
        .take()
        .map(|r| spawn_git_pipe_reader(r, MAX_GIT_PIPE_CAPTURE_BYTES));
    let err_handle = child
        .stderr
        .take()
        .map(|r| spawn_git_pipe_reader(r, MAX_GIT_PIPE_CAPTURE_BYTES));

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let stdout_txt = join_git_reader_bounded(out_handle, Duration::from_millis(500));
            let stderr_txt = join_git_reader_bounded(err_handle, Duration::from_millis(500));
            if !status.success() {
                let trimmed: String = stderr_txt.trim().chars().take(MAX_STDERR_CHARS).collect();
                return Err(anyhow!(
                    "git {step_label} failed (public repo required for tokenless fetch): {trimmed}"
                ));
            }
            return Ok(stdout_txt.trim().to_string());
        }
        if start.elapsed() >= timeout {
            kill_git_process_tree(&mut child);
            let _ = join_git_reader_bounded(out_handle, Duration::from_millis(250));
            let _ = join_git_reader_bounded(err_handle, Duration::from_millis(250));
            return Err(anyhow!(
                "git {step_label} timed out after {}s",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

/// Performs a shallow, RCE-hardened ephemeral clone of a public GitHub repository or PR into a
/// temporary directory that is deleted automatically when the returned handle drops.
pub fn clone_github_ephemeral(target: &GitHubTarget) -> Result<ClonedGitHubRepo> {
    let empty_hooks_tmp = tempfile::Builder::new()
        .prefix("custodian-nohooks-")
        .tempdir()
        .context("creating isolated empty git hooks dir")?;
    std::fs::create_dir_all(empty_hooks_tmp.path().join("hooks"))
        .context("creating empty hooks subdir")?;
    std::fs::write(empty_hooks_tmp.path().join(".gitconfig"), b"")
        .context("creating isolated empty .gitconfig")?;
    let workspace_tmp = tempfile::Builder::new()
        .prefix("custodian-gh-")
        .tempdir()
        .context("creating isolated GitHub verification dir")?;
    let repo_path = workspace_tmp.path().join(&target.repo);
    let url = target.clone_url();
    let timeout = Duration::from_secs(CLONE_TIMEOUT_SECS);

    match &target.git_ref {
        GitHubRef::DefaultBranch => {
            let mut cmd = hardened_git_cmd(empty_hooks_tmp.path());
            cmd.args([
                "clone",
                "--depth",
                "1",
                "--filter=blob:limit=4m",
                "--no-local",
                "--no-tags",
                "--single-branch",
                "--",
                &url,
            ])
            .arg(&repo_path);
            run_git_bounded(cmd, timeout, "shallow clone")?;
        }
        GitHubRef::BranchOrTag(ref_name) => {
            let mut cmd = hardened_git_cmd(empty_hooks_tmp.path());
            cmd.args([
                "clone",
                "--depth",
                "1",
                "--filter=blob:limit=4m",
                "--no-local",
                "--no-tags",
                "--single-branch",
                "--branch",
                ref_name,
                "--",
                &url,
            ])
            .arg(&repo_path);
            run_git_bounded(cmd, timeout, "branch/tag shallow clone")?;
        }
        GitHubRef::PullRequest(pr_num) => {
            std::fs::create_dir_all(&repo_path)?;
            let mut init_cmd = hardened_git_cmd(empty_hooks_tmp.path());
            init_cmd.current_dir(&repo_path).args(["init", "-q"]);
            run_git_bounded(init_cmd, Duration::from_secs(10), "init")?;

            let mut fetch_cmd = hardened_git_cmd(empty_hooks_tmp.path());
            fetch_cmd.current_dir(&repo_path).args([
                "fetch",
                "--depth",
                "1",
                "--filter=blob:limit=4m",
                "--no-tags",
                "--",
                &url,
                &format!("refs/pull/{pr_num}/head:FETCH_HEAD"),
            ]);
            run_git_bounded(fetch_cmd, timeout, "pull request fetch")?;

            let mut co_cmd = hardened_git_cmd(empty_hooks_tmp.path());
            co_cmd
                .current_dir(&repo_path)
                .args(["checkout", "-q", "--detach", "FETCH_HEAD"]);
            run_git_bounded(co_cmd, Duration::from_secs(15), "pull request checkout")?;
        }
    }

    let mut sha_cmd = hardened_git_cmd(empty_hooks_tmp.path());
    sha_cmd
        .current_dir(&repo_path)
        .args(["rev-parse", "HEAD"]);
    let commit_sha = run_git_bounded(sha_cmd, Duration::from_secs(5), "rev-parse HEAD")
        .ok()
        .filter(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit()));

    Ok(ClonedGitHubRepo {
        _workspace_tmp: workspace_tmp,
        _empty_hooks_tmp: empty_hooks_tmp,
        repo_path,
        display_name: target.display_name(),
        commit_sha,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_github_urls_branches_and_prs() {
        let t1 = parse_github_target("https://github.com/ModernOps888/custodian-seal").unwrap();
        assert_eq!(t1.owner, "ModernOps888");
        assert_eq!(t1.repo, "custodian-seal");
        assert_eq!(t1.git_ref, GitHubRef::DefaultBranch);
        assert_eq!(
            t1.clone_url(),
            "https://github.com/ModernOps888/custodian-seal.git"
        );

        let t2 = parse_github_target("https://github.com/org/app/tree/release/v1.2").unwrap();
        assert_eq!(
            t2.git_ref,
            GitHubRef::BranchOrTag("release/v1.2".to_string())
        );

        let t3 = parse_github_target("https://github.com/org/app/pull/42").unwrap();
        assert_eq!(t3.git_ref, GitHubRef::PullRequest(42));

        let t4 = parse_github_target("github:ModernOps888/custodian-seal").unwrap();
        assert_eq!(t4.display_name(), "github:ModernOps888/custodian-seal");
    }

    #[test]
    fn rejects_ssrf_schemes_flag_injection_and_lookalikes() {
        let bad_cases = [
            "http://github.com/org/repo",
            "file:///etc/passwd",
            "ssh://git@github.com/org/repo",
            "ext::sh -c id",
            "https://github.com.evil.com/org/repo",
            "https://attacker.com@github.com/org/repo",
            "https://127.0.0.1/org/repo",
            "https://github.com/--upload-pack=calc/repo",
            "https://github.com/org/--config=evil",
            "https://github.com/org/repo/tree/--upload-pack=x",
            "https://github.com/org/repo/tree/a/../b",
            "https://github.com/org/repo?foo=bar",
            "https://github.com/org/repo#frag",
            "https://github.com/org/repo/pull/0",
        ];
        for bad in bad_cases {
            assert!(
                parse_github_target(bad).is_err(),
                "expected rejection for `{bad}`"
            );
        }
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn prop_parse_github_target_never_panics_and_enforces_strict_host_and_no_flags(
                raw in "\\PC{0,300}"
            ) {
                if let Ok(target) = parse_github_target(&raw) {
                    prop_assert!(!target.owner.starts_with('-'));
                    prop_assert!(!target.owner.starts_with('.'));
                    prop_assert!(!target.owner.contains(".."));
                    prop_assert!(!target.repo.starts_with('-'));
                    prop_assert!(!target.repo.starts_with('.'));
                    prop_assert!(!target.repo.contains(".."));
                    let url = target.clone_url();
                    prop_assert!(url.starts_with("https://github.com/"));
                    prop_assert!(!url.contains('@'));
                    prop_assert!(!url.contains('?'));
                    prop_assert!(!url.contains('#'));
                }
            }

            #[test]
            fn prop_rejects_ssrf_hosts_schemes_and_git_flag_injections(
                scheme in prop_oneof![
                    Just("http://"),
                    Just("file://"),
                    Just("ssh://"),
                    Just("git://"),
                    Just("ftp://"),
                    Just("ext::"),
                ],
                bad_host in prop_oneof![
                    Just("127.0.0.1"),
                    Just("localhost"),
                    Just("169.254.169.254"),
                    Just("github.com.attacker.tld"),
                    Just("evil@github.com"),
                ],
                flag in "--[a-z0-9-]+=[a-z0-9/._-]{1,20}",
                ident in "[a-zA-Z0-9_]{1,16}",
            ) {
                let u1 = format!("{scheme}github.com/{ident}/{ident}");
                let u2 = format!("https://{bad_host}/{ident}/{ident}");
                let u3 = format!("https://github.com/{flag}/{ident}");
                let u4 = format!("https://github.com/{ident}/{flag}");
                let u5 = format!("https://github.com/{ident}/{ident}/tree/{flag}");
                prop_assert!(parse_github_target(&u1).is_err());
                prop_assert!(parse_github_target(&u2).is_err());
                prop_assert!(parse_github_target(&u3).is_err());
                prop_assert!(parse_github_target(&u4).is_err());
                prop_assert!(parse_github_target(&u5).is_err());
            }
        }
    }
}
