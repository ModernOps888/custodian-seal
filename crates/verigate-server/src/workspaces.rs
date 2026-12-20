//! Persistent Local Workspace Registry & Hardened Path Policy (`verigate-server::workspaces`).
//!
//! Security-by-Design controls:
//! - Persists user-approved local workspaces in `~/.custodian-seal/workspaces.json` (atomic write,
//!   symlink-refused, mode `0600` on Unix) so CLI, Cockpit GUI, and MCP share one allowlist.
//! - Supports explicit `denied_roots` (hard operator exclusions such as private/prod repositories
//!   or `C:\Users`) that are enforced across GUI additions, CLI registry commands, and MCP startup.
//! - Blocks filesystem roots, OS system directories, user home roots, and credential directories
//!   (`.ssh`, `.aws`, `.gnupg`, `.custodian-seal`, `.gemini`, `.kube`, `.docker`, `.spine`).
//! - Provides an interactive native OS folder picker (desktop consent gesture) with zero shell
//!   interpolation.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use verigate_core::walker::{
    is_symlink_or_reparse_meta, path_has_blocked_credential_segment,
    path_has_symlink_or_reparse_ancestor,
};

pub const WORKSPACES_SCHEMA_VERSION: &str = "custodian-workspaces/v1";
const MAX_REGISTRY_WORKSPACES: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceEntry {
    pub path: String,
    pub label: String,
    pub added_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceRegistryFile {
    pub schema_version: String,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceEntry>,
    #[serde(default)]
    pub denied_roots: Vec<String>,
}

impl Default for WorkspaceRegistryFile {
    fn default() -> Self {
        Self {
            schema_version: WORKSPACES_SCHEMA_VERSION.to_string(),
            workspaces: Vec::new(),
            denied_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolvedWorkspaceItem {
    pub path: String,
    pub label: String,
    pub source: String, // "cli" | "registry"
    pub removable: bool,
    pub exists: bool,
}

#[derive(Debug, Clone)]
pub struct WorkspaceRegistry {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl WorkspaceRegistry {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(custom) = std::env::var("CUSTODIAN_WORKSPACES_PATH") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        let base = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join(".custodian-seal").join("workspaces.json")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> WorkspaceRegistryFile {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if is_symlink_or_reparse_meta(&meta) {
                return WorkspaceRegistryFile::default();
            }
        }
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return WorkspaceRegistryFile::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn persist_with_retry(mut tmp: tempfile::NamedTempFile, target: &Path) -> Result<()> {
        let delays_ms = [10u64, 25, 50, 100, 200];
        for (attempt, &delay_ms) in delays_ms.iter().enumerate() {
            match tmp.persist(target) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    if attempt + 1 == delays_ms.len() {
                        return Err(anyhow!(
                            "atomic workspace registry write failed: {}",
                            e.error
                        ));
                    }
                    tmp = e.file;
                    std::thread::sleep(Duration::from_millis(delay_ms));
                }
            }
        }
        Ok(())
    }

    fn save_locked(&self, data: &WorkspaceRegistryFile) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating workspace registry dir {}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if is_symlink_or_reparse_meta(&meta) {
                return Err(anyhow!(
                    "refusing to write workspace registry through symlink {}",
                    self.path.display()
                ));
            }
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("workspace registry path has no parent directory"))?;
        let json = serde_json::to_string_pretty(data)?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        tmp.write_all(json.as_bytes())?;
        tmp.write_all(b"\n")?;
        tmp.as_file().flush()?;
        Self::persist_with_retry(tmp, &self.path)?;
        Ok(())
    }

    /// Validates and persists a local repository directory into the registry.
    pub fn add_workspace(
        &self,
        raw_path: &Path,
        extra_denied: &[PathBuf],
    ) -> Result<WorkspaceEntry> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("workspace registry mutex poisoned"))?;
        let mut data = self.load();
        let mut denied: Vec<PathBuf> = data.denied_roots.iter().map(PathBuf::from).collect();
        denied.extend(extra_denied.iter().cloned());

        let clean = validate_new_workspace_path(raw_path, &denied)?;
        let clean_str = clean_display_path(&clean);
        let key = norm_path_key(&clean);

        if let Some(existing) = data
            .workspaces
            .iter()
            .find(|w| norm_path_key(Path::new(&w.path)) == key)
        {
            return Ok(existing.clone());
        }

        if data.workspaces.len() >= MAX_REGISTRY_WORKSPACES {
            return Err(anyhow!(
                "workspace registry limit reached ({MAX_REGISTRY_WORKSPACES} entries); remove an unused workspace first"
            ));
        }

        let label = clean
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("workspace")
            .to_string();

        let entry = WorkspaceEntry {
            path: clean_str,
            label,
            added_at_utc: chrono::Utc::now().to_rfc3339(),
        };
        data.workspaces.push(entry.clone());
        self.save_locked(&data)?;
        Ok(entry)
    }

    /// Removes a workspace entry from the persistent registry.
    pub fn remove_workspace(&self, raw_path: &Path) -> Result<bool> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("workspace registry mutex poisoned"))?;
        let mut data = self.load();
        let target_key = canonical_or_raw_key(raw_path);
        let before = data.workspaces.len();
        data.workspaces
            .retain(|w| canonical_or_raw_key(Path::new(&w.path)) != target_key);
        let removed = data.workspaces.len() < before;
        if removed {
            self.save_locked(&data)?;
        }
        Ok(removed)
    }

    /// Adds a hard-excluded directory to `denied_roots` and prunes any matching registered workspaces.
    pub fn add_denied_root(&self, raw_path: &Path) -> Result<String> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("workspace registry mutex poisoned"))?;
        let mut data = self.load();
        let display = clean_display_path(raw_path);
        let key = canonical_or_raw_key(raw_path);
        if !data
            .denied_roots
            .iter()
            .any(|d| canonical_or_raw_key(Path::new(d)) == key)
        {
            data.denied_roots.push(display.clone());
        }
        let denied_paths: Vec<PathBuf> = data.denied_roots.iter().map(PathBuf::from).collect();
        data.workspaces
            .retain(|w| !is_path_denied(Path::new(&w.path), &denied_paths));
        self.save_locked(&data)?;
        Ok(display)
    }

    /// Merges CLI `--workspace-root` flags with persisted registry workspaces (filtering out
    /// any path under `denied_roots`).
    pub fn resolve_effective(
        &self,
        cli_roots: &[PathBuf],
        extra_denied: &[PathBuf],
        include_registry: bool,
    ) -> (Vec<PathBuf>, Vec<ResolvedWorkspaceItem>) {
        let data = if include_registry {
            self.load()
        } else {
            WorkspaceRegistryFile::default()
        };
        let mut denied: Vec<PathBuf> = data.denied_roots.iter().map(PathBuf::from).collect();
        denied.extend(extra_denied.iter().cloned());

        let mut merged: BTreeMap<String, ResolvedWorkspaceItem> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();

        for p in cli_roots {
            let Ok(valid_canon) = validate_new_workspace_path(p, &denied) else {
                continue;
            };
            let key = norm_path_key(&valid_canon);
            if let std::collections::btree_map::Entry::Vacant(e) = merged.entry(key.clone()) {
                let display = clean_display_path(&valid_canon);
                let label = Path::new(&display)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&display)
                    .to_string();
                order.push(key);
                e.insert(ResolvedWorkspaceItem {
                    path: display,
                    label,
                    source: "cli".to_string(),
                    removable: false,
                    exists: true,
                });
            }
        }

        if include_registry {
            for entry in data.workspaces {
                let p = PathBuf::from(&entry.path);
                let Ok(valid_canon) = validate_new_workspace_path(&p, &denied) else {
                    continue;
                };
                let key = norm_path_key(&valid_canon);
                if let std::collections::btree_map::Entry::Vacant(e) = merged.entry(key.clone()) {
                    let display = clean_display_path(&valid_canon);
                    order.push(key);
                    e.insert(ResolvedWorkspaceItem {
                        path: display,
                        label: entry.label,
                        source: "registry".to_string(),
                        removable: true,
                        exists: true,
                    });
                }
            }
        }

        let items: Vec<ResolvedWorkspaceItem> = order
            .into_iter()
            .filter_map(|k| merged.remove(&k))
            .collect();
        let roots: Vec<PathBuf> = items.iter().map(|i| PathBuf::from(&i.path)).collect();
        (roots, items)
    }
}

/// Strips Windows extended-length `\\?\` prefix for readable display while preserving real path.
pub fn clean_display_path(path: &Path) -> String {
    let s = path.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    }
}

fn norm_path_key(path: &Path) -> String {
    let cleaned = clean_display_path(path)
        .trim_end_matches(['\\', '/'])
        .to_string();
    #[cfg(windows)]
    {
        cleaned.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        cleaned
    }
}

fn canonical_or_raw_key(path: &Path) -> String {
    match fs::canonicalize(path) {
        Ok(c) => norm_path_key(&c),
        Err(_) => norm_path_key(path),
    }
}

fn path_starts_with_norm(candidate: &Path, root: &Path) -> bool {
    let c = canonical_or_raw_key(candidate);
    let r = canonical_or_raw_key(root);
    if r.is_empty() {
        return false;
    }
    if c == r {
        return true;
    }
    if let Some(rest) = c.strip_prefix(&r) {
        return rest.starts_with('\\') || rest.starts_with('/');
    }
    false
}

pub fn is_path_denied(candidate: &Path, denied_roots: &[PathBuf]) -> bool {
    denied_roots
        .iter()
        .any(|d| path_starts_with_norm(candidate, d))
}

/// Validates that a user-supplied folder is safe to register as a Custodian Seal workspace.
/// Blocks symlinks, non-directories, filesystem roots, OS system directories, user profile roots,
/// sensitive credential directories, and explicit `denied_roots`.
pub fn validate_new_workspace_path(raw_path: &Path, denied_roots: &[PathBuf]) -> Result<PathBuf> {
    if raw_path.as_os_str().is_empty() {
        return Err(anyhow!("workspace path cannot be empty"));
    }
    let meta = fs::symlink_metadata(raw_path)
        .with_context(|| format!("directory not found: {}", raw_path.display()))?;
    if is_symlink_or_reparse_meta(&meta) {
        return Err(anyhow!(
            "refusing to register symlinked or junction directory: {}",
            raw_path.display()
        ));
    }
    if path_has_symlink_or_reparse_ancestor(raw_path)? {
        return Err(anyhow!(
            "refusing workspace path with symlink or junction ancestor: {}",
            raw_path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(anyhow!(
            "workspace target must be an existing directory: {}",
            raw_path.display()
        ));
    }

    let canon = fs::canonicalize(raw_path)
        .with_context(|| format!("resolving workspace path {}", raw_path.display()))?;

    if canon.parent().is_none() {
        return Err(anyhow!(
            "refusing to register filesystem root `{}` as a workspace; pick a specific repository directory",
            clean_display_path(&canon)
        ));
    }
    if path_has_symlink_or_reparse_ancestor(&canon)? {
        return Err(anyhow!(
            "refusing canonical workspace path containing symlink or junction component: `{}`",
            clean_display_path(&canon)
        ));
    }

    if is_path_denied(&canon, denied_roots) {
        return Err(anyhow!(
            "workspace path `{}` is blocked by denied_roots policy",
            clean_display_path(&canon)
        ));
    }

    let key = norm_path_key(&canon);
    let key_fwd = key.replace('\\', "/");

    // Block exact user home / profile roots
    for env_var in ["USERPROFILE", "HOME"] {
        if let Some(home) = std::env::var_os(env_var) {
            let home_p = PathBuf::from(home);
            if norm_path_key(&home_p) == key || canonical_or_raw_key(&home_p) == key {
                return Err(anyhow!(
                    "refusing to register entire user home directory `{}`; select a specific repository folder instead",
                    clean_display_path(&canon)
                ));
            }
        }
    }

    // Block sensitive credential/config directories anywhere in the path
    // (including /.cargo, /.azure, /appdata, /.config/gh, /.npm)
    if path_has_blocked_credential_segment(&canon) {
        return Err(anyhow!(
            "refusing to register sensitive credential/config directory `{}`",
            clean_display_path(&canon)
        ));
    }

    // Block OS / system directories
    #[cfg(windows)]
    {
        let blocked_win = [
            "c:/windows",
            "c:/program files",
            "c:/program files (x86)",
            "c:/programdata",
            "c:/system volume information",
            "c:/$recycle.bin",
            "c:/users",
        ];
        for b in blocked_win {
            if key_fwd == b || (b != "c:/users" && key_fwd.starts_with(&format!("{b}/"))) {
                return Err(anyhow!(
                    "refusing to register OS/system directory `{}`",
                    clean_display_path(&canon)
                ));
            }
        }
    }
    #[cfg(not(windows))]
    {
        let blocked_unix = [
            "/etc", "/proc", "/sys", "/dev", "/var", "/usr", "/bin", "/sbin", "/boot", "/root",
            "/system", "/library", "/home", "/users",
        ];
        for b in blocked_unix {
            if key_fwd == b
                || (!matches!(b, "/home" | "/users") && key_fwd.starts_with(&format!("{b}/")))
            {
                return Err(anyhow!(
                    "refusing to register OS/system directory `{}`",
                    clean_display_path(&canon)
                ));
            }
        }
    }

    Ok(canon)
}

/// Opens a native OS folder selection dialog on the local desktop so the user explicitly grants
/// directory access through a real OS consent gesture (no shell string interpolation).
pub fn pick_folder_native() -> Result<Option<PathBuf>> {
    #[cfg(windows)]
    {
        let script = r#"
Add-Type -AssemblyName System.Windows.Forms | Out-Null
$owner = New-Object System.Windows.Forms.Form
$owner.TopMost = $true
$owner.StartPosition = 'CenterScreen'
$owner.Opacity = 0
$owner.ShowInTaskbar = $false
$owner.Show()
$dlg = New-Object System.Windows.Forms.FolderBrowserDialog
$dlg.Description = 'Select a local repository folder to add to Custodian Seal'
$dlg.ShowNewFolderButton = $false
$res = $dlg.ShowDialog($owner)
$owner.Close()
$owner.Dispose()
if ($res -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dlg.SelectedPath)
}
"#;
        run_picker_cmd(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-STA", "-Command", script],
            Duration::from_secs(90),
        )
    }

    #[cfg(target_os = "macos")]
    {
        run_picker_cmd(
            "osascript",
            &[
                "-e",
                "POSIX path of (choose folder with prompt \"Select a local repository folder for Custodian Seal\")",
            ],
            Duration::from_secs(90),
        )
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(sel) = run_picker_cmd(
            "zenity",
            &[
                "--file-selection",
                "--directory",
                "--title=Select repository folder for Custodian Seal",
            ],
            Duration::from_secs(90),
        ) {
            return Ok(sel);
        }
        run_picker_cmd(
            "kdialog",
            &["--getexistingdirectory", "."],
            Duration::from_secs(90),
        )
    }
}

fn kill_picker_process_tree(child: &mut std::process::Child) {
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

fn spawn_bounded_pipe_reader<R: Read + Send + 'static>(
    mut reader: R,
    max_bytes: usize,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut captured = Vec::with_capacity(1024);
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let rem = max_bytes.saturating_sub(captured.len());
                    if rem > 0 {
                        captured.extend_from_slice(&buf[..n.min(rem)]);
                    }
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&captured).into_owned()
    })
}

fn join_reader_bounded(handle: Option<std::thread::JoinHandle<String>>, budget: Duration) -> String {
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

fn run_picker_cmd(program: &str, args: &[&str], timeout: Duration) -> Result<Option<PathBuf>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("launching native folder picker `{program}`"))?;

    let out_handle = child
        .stdout
        .take()
        .map(|r| spawn_bounded_pipe_reader(r, 16 * 1024));
    let err_handle = child
        .stderr
        .take()
        .map(|r| spawn_bounded_pipe_reader(r, 16 * 1024));

    let start = Instant::now();
    loop {
        if let Some(_status) = child.try_wait()? {
            let stdout_txt = join_reader_bounded(out_handle, Duration::from_millis(500));
            let _ = join_reader_bounded(err_handle, Duration::from_millis(200));
            let text = stdout_txt.trim().to_string();
            if text.is_empty() {
                return Ok(None);
            }
            return Ok(Some(PathBuf::from(text)));
        }
        if start.elapsed() >= timeout {
            kill_picker_process_tree(&mut child);
            let _ = join_reader_bounded(out_handle, Duration::from_millis(200));
            let _ = join_reader_bounded(err_handle, Duration::from_millis(200));
            return Err(anyhow!("native folder picker timed out"));
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_registry_adds_removes_and_enforces_denied_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let reg_path = tmp.path().join("workspaces.json");
        let repo_a = tmp.path().join("repo-alpha");
        let secret_dir = tmp.path().join("private-vault");
        let ssh_dir = tmp.path().join(".ssh");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&secret_dir).unwrap();
        fs::create_dir_all(&ssh_dir).unwrap();

        let reg = WorkspaceRegistry::new(reg_path);
        reg.add_denied_root(&secret_dir).unwrap();

        // 1. Valid project directory registers cleanly
        let added = reg.add_workspace(&repo_a, &[]).unwrap();
        assert_eq!(added.label, "repo-alpha");

        // 2. Denied root MUST fail closed
        assert!(reg.add_workspace(&secret_dir, &[]).is_err());

        // 3. Credential folder (.ssh) MUST fail closed
        assert!(reg.add_workspace(&ssh_dir, &[]).is_err());

        // 4. Resolution merges CLI + registry while stripping denied roots
        let (roots, items) = reg.resolve_effective(std::slice::from_ref(&secret_dir), &[], true);
        assert_eq!(roots.len(), 1);
        assert_eq!(items[0].label, "repo-alpha");
        assert!(items[0].removable);

        // 5. Removal persists cleanly
        assert!(reg.remove_workspace(&repo_a).unwrap());
        let (after, _) = reg.resolve_effective(&[], &[], true);
        assert!(after.is_empty());
    }

    #[test]
    fn rejects_new_blocked_segments_and_post_registration_junctions() {
        use verigate_core::walker::canonicalize_within_root;

        let tmp = tempfile::tempdir().unwrap();
        let reg = WorkspaceRegistry::new(tmp.path().join("workspaces.json"));

        for seg in [".cargo", ".azure", "AppData", ".config/gh", ".npm"] {
            let p = tmp.path().join(seg);
            fs::create_dir_all(&p).unwrap();
            assert!(
                reg.add_workspace(&p, &[]).is_err(),
                "expected blocked segment `{seg}` to fail closed"
            );
        }

        // Register a legitimate workspace, then swap it for a directory junction / symlink!
        let legit = tmp.path().join("legit-repo");
        let outside = tmp.path().join("outside-target");
        fs::create_dir_all(&legit).unwrap();
        fs::create_dir_all(&outside).unwrap();
        reg.add_workspace(&legit, &[]).unwrap();
        assert_eq!(reg.resolve_effective(&[], &[], true).0.len(), 1);

        fs::remove_dir_all(&legit).unwrap();
        #[cfg(windows)]
        {
            let status = Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &legit.display().to_string(),
                    &outside.display().to_string(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "mklink /J must succeed");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, &legit).unwrap();
        }

        // Post-registration junction MUST be stripped by resolve_effective AND rejected by canonicalize_within_root!
        let (roots_after, _) = reg.resolve_effective(&[], &[], true);
        assert!(
            roots_after.is_empty(),
            "post-registration junction must fail closed in resolve_effective"
        );
        assert!(
            canonicalize_within_root(&legit, std::slice::from_ref(&legit)).is_err(),
            "post-registration junction must fail closed in canonicalize_within_root"
        );

        #[cfg(windows)]
        let _ = fs::remove_dir(&legit);
        #[cfg(unix)]
        let _ = fs::remove_file(&legit);
    }
}
