//! Shared JSONL Run Ledger (`verigate-server::ledger`).
//!
//! Persists every Custodian Seal verification run across CLI, Antigravity MCP, and the
//! Swiss-watch Web Cockpit so live MCP runs appear immediately in the GUI.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use verigate_core::SignedVerificationCertificate;

const MAX_LEDGER_LINES_RETURNED: usize = 100;
const MAX_LEDGER_LINE_BYTES: usize = 512 * 1024;
const MAX_LEDGER_STORED_ENTRIES: usize = 250;
const MAX_LEDGER_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub source: String, // "cli" | "mcp" | "gui" | "incident_lab"
    pub recorded_at_utc: String,
    pub certificate: SignedVerificationCertificate,
}

#[derive(Debug, Clone)]
pub struct RunLedger {
    path: PathBuf,
    write_lock: Arc<Mutex<()>>,
}

impl RunLedger {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn default_path() -> PathBuf {
        if let Ok(custom) = std::env::var("CUSTODIAN_LEDGER_PATH") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        let base = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join(".custodian-seal").join("ledger.jsonl")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, source: &str, cert: &SignedVerificationCertificate) -> Result<()> {
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow!("run ledger mutex poisoned"))?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating ledger dir {}", parent.display()))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() {
                return Err(anyhow!(
                    "refusing to write ledger through symlink {}",
                    self.path.display()
                ));
            }
        }
        let entry = LedgerEntry {
            source: source.to_string(),
            recorded_at_utc: chrono::Utc::now().to_rfc3339(),
            certificate: cert.clone(),
        };
        let line = serde_json::to_string(&entry)?;
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&self.path)
            .with_context(|| format!("opening ledger {}", self.path.display()))?;
        writeln!(file, "{line}")?;
        file.flush()?;
        drop(file);

        // Bounded rotation (HIGH-08): cap disk growth to MAX_LEDGER_STORED_ENTRIES / 8 MiB
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.len() > MAX_LEDGER_FILE_BYTES {
                let _ = self.rotate_locked();
            }
        }
        Ok(())
    }

    fn rotate_locked(&self) -> Result<()> {
        let file = fs::File::open(&self.path)?;
        let reader = BufReader::new(file);
        let mut lines: Vec<String> = reader
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty() && l.len() <= MAX_LEDGER_LINE_BYTES)
            .collect();
        if lines.len() > MAX_LEDGER_STORED_ENTRIES {
            let keep_from = lines.len() - MAX_LEDGER_STORED_ENTRIES;
            lines = lines.split_off(keep_from);
        }
        let parent = self
            .path
            .parent()
            .ok_or_else(|| anyhow!("ledger path has no parent directory"))?;
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        for l in &lines {
            writeln!(tmp, "{l}")?;
        }
        tmp.as_file().flush()?;
        tmp.persist(&self.path)
            .map_err(|e| anyhow!("atomic ledger rotation failed: {}", e.error))?;
        Ok(())
    }

    pub fn list_recent(&self, limit: usize) -> Vec<LedgerEntry> {
        let cap = limit.clamp(1, MAX_LEDGER_LINES_RETURNED);
        let Ok(file) = fs::File::open(&self.path) else {
            return Vec::new();
        };
        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            if line.len() > MAX_LEDGER_LINE_BYTES || line.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = serde_json::from_str::<LedgerEntry>(&line) {
                entries.push(parsed);
            }
        }
        entries.reverse();
        entries.truncate(cap);
        entries
    }
}
