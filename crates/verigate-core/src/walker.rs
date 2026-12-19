//! Pentest-Hardened Single-Read Safe Repository Walker & Confinement (`verigate-core::walker`).
//!
//! Fixes CRIT-01 (records `non_utf8_files` explicitly), CRIT-07 (`spec/` dir no longer exempts
//! production modules from security/autopoisoning), HIGH-06 (single-read file open eliminates
//! double-read TOCTOU), HIGH-09 (case-insensitive `is_auditable_file`), MED-05 (opaque confinement
//! error defeating path-existence oracle), and MED-06 (case-insensitive `is_ignored_walk_dir`).

use crate::types::Language;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct RepoWalkConfig {
    pub max_depth: usize,
    pub max_files: usize,
    pub max_text_file_bytes: u64,
    pub max_total_hash_bytes: u64,
}

impl Default for RepoWalkConfig {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_files: 10_000,
            max_text_file_bytes: 2 * 1024 * 1024,
            max_total_hash_bytes: 256 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepoFile {
    pub rel_path: String,
    pub size_bytes: u64,
    pub content: Option<String>,
    pub skipped_oversized: bool,
    pub non_utf8: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoWalkSummary {
    pub target_sha256: String,
    pub total_files_hashed: usize,
    pub oversized_source_files: Vec<String>,
    pub non_utf8_files: Vec<String>,
    pub symlinks_skipped: Vec<String>,
    pub stripped_secret_entries: Vec<String>,
}

/// Shared case-insensitive predicate identifying any executable, formal, config, CI, or secret file
/// that MUST fail closed if oversized or non-UTF8 (fixes CRIT-01 + HIGH-09).
pub fn is_auditable_file(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase().replace('\\', "/");
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let ext = Path::new(&lower)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");

    Language::from_extension(ext).is_some()
        || matches!(
            ext,
            "go" | "java"
                | "cs"
                | "c"
                | "cpp"
                | "h"
                | "hpp"
                | "sql"
                | "lean"
                | "dfy"
                | "v"
                | "sol"
                | "sh"
                | "ps1"
                | "yml"
                | "yaml"
                | "toml"
                | "json"
                | "tf"
                | "env"
        )
        || file_name == "dockerfile"
        || file_name == ".env"
        || file_name.starts_with(".env.")
        || lower.contains(".github/workflows/")
}

/// Canonical unified test-file predicate across ALL Custodian Seal crates.
/// Tightened (fixes CRIT-07 & Critic #6): `"spec/"` and `"src/test/"` never exempt production files
/// like `src/spec/billing.py`, while standard Cargo workspace / monorepo integration test directories
/// (`crates/*/tests/...`, `packages/*/tests/...`, `apps/*/tests/...`, `services/*/tests/...`) ARE recognized!
pub fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let parts: Vec<&str> = lower.split('/').collect();
    if let Some(first) = parts.first().copied() {
        if parts.len() > 1 && matches!(first, "tests" | "__tests__") {
            return true;
        }
        // Standard Cargo workspace / monorepo integration test directories: crates/<pkg>/tests/...
        if parts.len() > 3
            && matches!(
                first,
                "crates" | "packages" | "apps" | "services" | "libs" | "modules"
            )
            && matches!(parts[2], "tests" | "__tests__")
        {
            return true;
        }
    }
    if parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .any(|seg| *seg == "__tests__")
    {
        return true;
    }
    let file_name = parts.last().copied().unwrap_or("");
    if (file_name.starts_with("test_") && file_name.ends_with(".py"))
        || file_name == "conftest.py"
        || file_name == "tests.py"
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.go")
    {
        return true;
    }
    for kind in [".test.", ".spec."] {
        for ext in ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"] {
            let suffix = format!("{kind}{ext}");
            if file_name.ends_with(&suffix) {
                return true;
            }
        }
    }
    false
}

pub fn is_forbidden_secret_or_vcs_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".git"
            | ".hg"
            | ".svn"
            | ".env"
            | ".envrc"
            | ".aws"
            | ".ssh"
            | ".gnupg"
            | ".kube"
            | ".docker"
            | ".gcloud"
            | ".azure"
            | ".cargo"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
            | "_netrc"
            | ".git-credentials"
            | ".pgpass"
            | "target"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | "node_modules"
            | ".venv"
            | "venv"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "credentials.json"
            | "sitecustomize.py"
            | "usercustomize.py"
    ) || lower.starts_with(".env.")
        || lower.ends_with(".env")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".jks")
        || lower.ends_with(".ppk")
        || lower.ends_with(".kdbx")
        || lower.ends_with(".tfstate")
        || lower.ends_with(".pth")
        || (lower.starts_with("service-account") && lower.ends_with(".json"))
}

pub fn validate_safe_rel_path(rel_path: &str) -> Result<PathBuf> {
    if rel_path.is_empty() || rel_path.contains('\0') {
        return Err(anyhow!("empty or NUL-containing path"));
    }
    let normalized = rel_path.replace('\\', "/");
    let p = Path::new(&normalized);
    if p.is_absolute() {
        return Err(anyhow!("absolute path rejected: {rel_path}"));
    }
    let mut clean = PathBuf::new();
    let mut count = 0usize;
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains(':') {
                    return Err(anyhow!(
                        "colon/drive-relative path component rejected: {rel_path}"
                    ));
                }
                clean.push(seg);
                count += 1;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(anyhow!(
                    "unsafe path traversal component rejected: {rel_path}"
                ));
            }
        }
    }
    if count == 0 {
        return Err(anyhow!("path resolves to empty root: {rel_path}"));
    }
    Ok(clean)
}

/// Ensures `target` resolves strictly inside `allowed_roots` returning a uniform opaque error
/// to eliminate host path-existence oracles (fixes MED-05).
pub fn canonicalize_within_root(target: &Path, allowed_roots: &[PathBuf]) -> Result<PathBuf> {
    let opaque_err = || anyhow!("access denied or invalid workspace path");
    let canon_target = fs::canonicalize(target).map_err(|_| opaque_err())?;
    for root in allowed_roots {
        if let Ok(canon_root) = fs::canonicalize(root) {
            if canon_target.starts_with(&canon_root) {
                return Ok(canon_target);
            }
        }
    }
    Err(opaque_err())
}

/// Case-insensitive ignored directory check (fixes MED-06 & Critic #15 build output dirs).
fn is_ignored_walk_dir(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".git"
            | ".hg"
            | ".svn"
            | "target"
            | "node_modules"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".venv"
            | "venv"
            | ".next"
            | "dist"
            | "build"
            | "out"
            | ".nuxt"
            | ".turbo"
            | ".cache"
            | ".tox"
            | ".gradle"
    )
}

/// Single-read streaming file hasher & optional bounded UTF-8 capture (eliminates double-read TOCTOU!).
fn read_and_hash_once(
    path: &Path,
    hasher: &mut Sha256,
    max_text_bytes: u64,
    remaining_hash_budget: u64,
) -> Result<(u64, Option<Vec<u8>>, bool)> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(anyhow!("refusing symlink or non-regular file"));
    }

    let mut f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    let mut captured: Option<Vec<u8>> = Some(Vec::new());
    let mut oversized = false;

    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > remaining_hash_budget {
            return Err(anyhow!("repository exceeds total hash byte limit"));
        }
        hasher.update(&buf[..n]);
        if let Some(ref mut vec) = captured {
            if total <= max_text_bytes {
                vec.extend_from_slice(&buf[..n]);
            } else {
                oversized = true;
                captured = None;
            }
        }
    }

    Ok((total, captured, oversized))
}

pub fn walk_repository(
    root: &Path,
    cfg: &RepoWalkConfig,
) -> Result<(Vec<RepoFile>, RepoWalkSummary)> {
    if !root.is_dir() {
        return Err(anyhow!(
            "repository path is not a directory: {}",
            root.display()
        ));
    }

    let mut entries_list: Vec<(String, PathBuf)> = Vec::new();
    let mut symlinks_skipped = Vec::new();
    let mut stripped_secret_entries = Vec::new();

    walk_rec(
        root,
        root,
        0,
        cfg,
        &mut entries_list,
        &mut symlinks_skipped,
        &mut stripped_secret_entries,
    )?;

    entries_list.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = Sha256::new();
    hasher.update(b"CUSTODIAN-REPO-DIGEST-V2\n");
    let mut total_hashed_bytes = 0u64;
    let mut files = Vec::with_capacity(entries_list.len());
    let mut oversized_source_files = Vec::new();
    let mut non_utf8_files = Vec::new();

    for (rel, full) in entries_list {
        let remaining = cfg.max_total_hash_bytes.saturating_sub(total_hashed_bytes);
        hasher.update((rel.len() as u64).to_le_bytes());
        hasher.update(rel.as_bytes());

        let (actual_len, captured, oversized) =
            read_and_hash_once(&full, &mut hasher, cfg.max_text_file_bytes, remaining)?;
        hasher.update(actual_len.to_le_bytes());
        total_hashed_bytes = total_hashed_bytes.saturating_add(actual_len);

        if oversized {
            oversized_source_files.push(rel.clone());
            files.push(RepoFile {
                rel_path: rel,
                size_bytes: actual_len,
                content: None,
                skipped_oversized: true,
                non_utf8: false,
            });
        } else if let Some(raw_bytes) = captured {
            match String::from_utf8(raw_bytes) {
                Ok(text) => files.push(RepoFile {
                    rel_path: rel,
                    size_bytes: actual_len,
                    content: Some(text),
                    skipped_oversized: false,
                    non_utf8: false,
                }),
                Err(_) => {
                    non_utf8_files.push(rel.clone());
                    files.push(RepoFile {
                        rel_path: rel,
                        size_bytes: actual_len,
                        content: None,
                        skipped_oversized: false,
                        non_utf8: true,
                    });
                }
            }
        }
    }

    let summary = RepoWalkSummary {
        target_sha256: hex::encode(hasher.finalize()),
        total_files_hashed: files.len(),
        oversized_source_files,
        non_utf8_files,
        symlinks_skipped,
        stripped_secret_entries,
    };

    Ok((files, summary))
}

fn walk_rec(
    root: &Path,
    dir: &Path,
    depth: usize,
    cfg: &RepoWalkConfig,
    out: &mut Vec<(String, PathBuf)>,
    symlinks_skipped: &mut Vec<String>,
    stripped_secret_entries: &mut Vec<String>,
) -> Result<()> {
    if depth > cfg.max_depth {
        return Err(anyhow!(
            "repository directory depth exceeds max_depth ({})",
            cfg.max_depth
        ));
    }

    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if is_ignored_walk_dir(&name) {
            continue;
        }
        if is_forbidden_secret_or_vcs_entry(&name) {
            stripped_secret_entries.push(rel.clone());
        }

        let ft = entry.file_type()?;
        if ft.is_symlink() {
            symlinks_skipped.push(rel);
            continue;
        }
        if ft.is_dir() {
            walk_rec(
                root,
                &path,
                depth + 1,
                cfg,
                out,
                symlinks_skipped,
                stripped_secret_entries,
            )?;
        } else if ft.is_file() {
            if out.len() >= cfg.max_files {
                return Err(anyhow!(
                    "repository file count exceeds max_files ({})",
                    cfg.max_files
                ));
            }
            out.push((rel, path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crit07_spec_subdir_is_not_exempt_as_test_path() {
        assert!(!is_test_path("src/spec/billing.py"));
        assert!(!is_test_path("src/test/evil.py"));
        assert!(is_test_path("tests/integration.rs"));
        assert!(is_test_path("authz.test.mjs"));
        assert!(is_test_path("Button.spec.tsx"));
        assert!(is_test_path("test_billing.py"));
        assert!(is_test_path("conftest.py"));
    }

    #[test]
    fn safe_rel_path_rejects_traversal_and_drive_prefixes() {
        assert!(validate_safe_rel_path("src/foo..bar.py").is_ok());
        assert!(validate_safe_rel_path("../etc/passwd").is_err());
        assert!(validate_safe_rel_path("C:evil.py").is_err());
        assert!(validate_safe_rel_path("/abs/path.py").is_err());
    }
}
