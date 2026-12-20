#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

fn main() {
    let git_head = Path::new("../../.git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed=../../.git/HEAD");
    }
    let git_refs = Path::new("../../.git/refs");
    if git_refs.exists() {
        println!("cargo:rerun-if-changed=../../.git/refs");
    }

    let commit = std::env::var("CUSTODIAN_GIT_COMMIT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let out = Command::new("git")
                .args(["rev-parse", "HEAD"])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let s = String::from_utf8(out.stdout).ok()?;
            let trimmed = s.trim();
            if trimmed.len() >= 7 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                Some(trimmed.to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| "unknown".to_string());

    println!("cargo:rustc-env=CUSTODIAN_GIT_COMMIT={commit}");
}
