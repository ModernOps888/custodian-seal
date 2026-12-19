//! Hardened Unified `git diff` Parser (fixes HIGH-03 / H10).
//!
//! Tracks exact old/new hunk line counts (`@@ -a,b +c,d @@`) so added lines starting with
//! `++ /dev/null` or removed lines starting with `-- ` inside a hunk can NEVER spoof file headers.

use std::collections::{HashMap, HashSet};

fn parse_hunk_count(part: &str) -> (usize, usize) {
    let token = part.split(' ').next().unwrap_or("1");
    let mut split = token.split(',');
    let start = split
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);
    let count = split
        .next()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);
    (start, count)
}

fn clean_diff_path(raw: &str) -> Option<String> {
    // Strip optional `diff -u` tab timestamp (`b/file.py\t2026-...`)
    let without_ts = raw.split('\t').next().unwrap_or(raw).trim();
    if without_ts == "/dev/null" {
        return None;
    }
    // Strip optional git C-style quoting (`"b/my file.py"`)
    let unquoted =
        if without_ts.starts_with('"') && without_ts.ends_with('"') && without_ts.len() >= 2 {
            &without_ts[1..without_ts.len() - 1]
        } else {
            without_ts
        };
    let path = unquoted
        .strip_prefix("b/")
        .unwrap_or(unquoted)
        .strip_prefix("./")
        .unwrap_or(unquoted.strip_prefix("b/").unwrap_or(unquoted))
        .replace('\\', "/");
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

/// Parses unified diff text into `relative_path -> set of 1-based added/modified line numbers`.
pub fn parse_unified_diff(diff_text: &str) -> HashMap<String, HashSet<usize>> {
    let mut changed: HashMap<String, HashSet<usize>> = HashMap::new();
    let mut current_file: Option<String> = None;
    let mut new_line: usize = 0;
    let mut old_remaining: usize = 0;
    let mut new_remaining: usize = 0;

    for line in diff_text.lines() {
        let in_hunk = old_remaining > 0 || new_remaining > 0;

        if !in_hunk {
            if let Some(rest) = line.strip_prefix("+++ ") {
                current_file = clean_diff_path(rest);
                continue;
            }
            if line.starts_with("--- ") {
                continue;
            }
            if line.starts_with("@@ ") {
                let old_part = line.split('-').nth(1).unwrap_or("1,0");
                let new_part = line.split('+').nth(1).unwrap_or("1,0");
                let (_, old_cnt) = parse_hunk_count(old_part);
                let (new_start, new_cnt) = parse_hunk_count(new_part);
                new_line = new_start;
                old_remaining = old_cnt;
                new_remaining = new_cnt;
                continue;
            }
            continue;
        }

        // Inside an active hunk: never interpret body lines as file headers!
        if line.starts_with("\\ No newline at end of file") {
            continue;
        }
        if line.starts_with('+') {
            if let Some(ref file) = current_file {
                changed.entry(file.clone()).or_default().insert(new_line);
            }
            new_line += 1;
            new_remaining = new_remaining.saturating_sub(1);
        } else if line.starts_with('-') {
            old_remaining = old_remaining.saturating_sub(1);
        } else {
            // Context line (starts with ' ' or empty line)
            new_line += 1;
            old_remaining = old_remaining.saturating_sub(1);
            new_remaining = new_remaining.saturating_sub(1);
        }
    }

    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resists_hunk_header_spoofing_and_parses_quoted_timestamped_paths() {
        let diff = "\
diff --git a/src/auth.py b/src/auth.py
--- a/src/auth.py\t2026-12-19
+++ \"b/src/auth.py\"\t2026-12-19
@@ -10,2 +10,4 @@ def check(u, res):
     if not u:
+++ /dev/null
+    if u.tenant_id != res.tenant_id:
         return False
";
        let map = parse_unified_diff(diff);
        let lines = map.get("src/auth.py").expect("src/auth.py parsed");
        assert!(lines.contains(&11));
        assert!(lines.contains(&12));
    }
}
