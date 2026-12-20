//! Hardened Parallel Per-Worker Hermetic Autopoisoning Execution Runner.
//!
//! Fixes CRIT-02, CRIT-03, CRIT-04, CRIT-06, CRIT-08, CRIT-09, HIGH-02, HIGH-03, HIGH-05, MED-01, H2, M3, M6:
//! - Spins up a **fresh ephemeral `HermeticWorkspace` per baseline, per no-op canary, AND per poison mutant**,
//!   completely defeating stateful marker-file kill-rate forgery (`CRIT-06`), shared `CARGO_TARGET_DIR` cache poisoning
//!   (`CRIT-03`), and cross-run symlink escapes (`CRIT-02`)
//! - Runs a **No-Op Comment Canary Mutant** (`CRIT-04`) immediately after baseline to deterministically catch
//!   source-file self-hashing / `inspect.getsource` / `fs.readFileSync` / `include_str!` reward-hacking cheats
//! - Runs poison mutants in **parallel across bounded worker threads** (`std::thread::scope`)
//! - Uses `python -I` (isolated mode with `sys.path.append` blocking stdlib shadowing) and `--override-ini=addopts= --noconftest`
//!   for `pytest`, prefixes `node --test` paths with `./`, and classifies OOM kills (`exit 137`) as `TimedOut` (never `Killed`)
//! - **Fails closed** when `effective_total == 0` (`kill_rate_bps = 0`, never 100%!)

use crate::mutators::{generate_poisons, PoisonCategory, PoisonMutant};
use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use verigate_core::walker::{is_test_path, walk_repository, RepoWalkConfig};
use verigate_core::{AutopoisonMetrics, Finding, Language, PoisonDetailSummary, Severity};
use verigate_sandbox::{find_python_bin, HermeticWorkspace, SandboxConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutopoisonConfig {
    pub max_poisons: usize,
    pub max_workers: usize,
    pub test_command: Option<Vec<String>>,
    pub diff_lines: Option<HashMap<String, HashSet<usize>>>,
    pub sandbox: SandboxConfig,
}

impl Default for AutopoisonConfig {
    fn default() -> Self {
        let workers = std::thread::available_parallelism()
            .map(|n| n.get().clamp(1, 4))
            .unwrap_or(2);
        Self {
            max_poisons: 24,
            max_workers: workers,
            test_command: None,
            diff_lines: None,
            sandbox: SandboxConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoisonOutcome {
    Killed,
    Survived,
    TimedOut,
    CompileError,
    TestTampered,
}

impl PoisonOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Killed => "KILLED",
            Self::Survived => "SURVIVED",
            Self::TimedOut => "TIMED_OUT",
            Self::CompileError => "COMPILE_ERROR",
            Self::TestTampered => "TEST_TAMPERED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoisonRunResult {
    pub mutant: PoisonMutant,
    pub outcome: PoisonOutcome,
    pub duration_ms: u64,
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
pub struct RunnerNotAutoDetectedError {
    pub detected_harness: Option<String>,
    pub test_files_found: usize,
    pub message: String,
}

impl std::fmt::Display for RunnerNotAutoDetectedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for RunnerNotAutoDetectedError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutopoisonReport {
    pub metrics: AutopoisonMetrics,
    pub test_command: Vec<String>,
    pub results: Vec<PoisonRunResult>,
    pub findings: Vec<Finding>,
}

fn pytest_available(py: &str) -> bool {
    Command::new(py)
        .args(["-I", "-m", "pytest", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Auto-detects the canonical safe test command for Rust, TS/JS (Node), or Python (pytest / unittest -I).
pub fn autodetect_test_command(repo_root: &Path) -> Option<Vec<String>> {
    if repo_root.join("Cargo.toml").is_file() {
        return Some(vec!["cargo".into(), "test".into(), "--quiet".into()]);
    }
    if repo_root.join("go.mod").is_file() {
        return Some(vec!["go".into(), "test".into(), "./...".into()]);
    }

    let (files, _) = walk_repository(repo_root, &RepoWalkConfig::default()).ok()?;
    let js_ts_node_tests: Vec<String> = files
        .iter()
        .filter(|f| {
            is_test_path(&f.rel_path)
                && matches!(
                    Path::new(&f.rel_path)
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                    "ts" | "mts" | "cts" | "js" | "mjs" | "cjs"
                )
                // Avoid running Vitest/Jest test files under `node --test` (Critic #4)
                && !f
                    .content
                    .as_deref()
                    .map(|c| {
                        c.contains("from 'vitest'")
                            || c.contains("from \"vitest\"")
                            || c.contains("@jest/globals")
                            || c.contains("from 'jest'")
                            || c.contains("from \"jest\"")
                    })
                    .unwrap_or(false)
        })
        .filter(|f| !f.rel_path.starts_with('-'))
        .map(|f| format!("./{}", f.rel_path))
        .collect();

    if !js_ts_node_tests.is_empty() {
        let mut cmd = vec!["node".into(), "--test".into()];
        cmd.extend(js_ts_node_tests);
        return Some(cmd);
    }

    let py_tests: Vec<&verigate_core::walker::RepoFile> = files
        .iter()
        .filter(|f| is_test_path(&f.rel_path) && f.rel_path.to_ascii_lowercase().ends_with(".py"))
        .collect();
    if !py_tests.is_empty() {
        let py = find_python_bin();
        let has_conftest = repo_root.join("conftest.py").is_file()
            || py_tests.iter().any(|f| {
                Path::new(&f.rel_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.eq_ignore_ascii_case("conftest.py"))
                    .unwrap_or(false)
            });
        let has_pytest_style = py_tests.iter().any(|f| {
            f.content
                .as_deref()
                .map(|c| c.contains("import pytest") || c.contains("def test_"))
                .unwrap_or(false)
        });
        let has_unittest_class = py_tests.iter().any(|f| {
            f.content
                .as_deref()
                .map(|c| c.contains("unittest.TestCase"))
                .unwrap_or(false)
        });
        let wants_pytest = repo_root.join("pytest.ini").is_file()
            || has_conftest
            || (has_pytest_style && !has_unittest_class)
            || (repo_root.join("pyproject.toml").is_file()
                && std::fs::read_to_string(repo_root.join("pyproject.toml"))
                    .map(|s| s.contains("[tool.pytest"))
                    .unwrap_or(false));
        if wants_pytest && pytest_available(py) {
            let mut cmd = vec![
                py.into(),
                "-I".into(),
                "-m".into(),
                "pytest".into(),
                "-q".into(),
                "-p".into(),
                "no:cacheprovider".into(),
                "--override-ini=addopts=".into(),
            ];
            // Only pass `--noconftest` when the repo has no legitimate sealed `conftest.py` (Critic #4)
            if !has_conftest {
                cmd.push("--noconftest".into());
            }
            return Some(cmd);
        }
        // Use `-I` (isolated mode) + `sys.path.append` (never insert(0)) so repo-local
        // `unittest.py` / `argparse.py` / `re.py` CANNOT shadow Python stdlib!
        // Keep strictly single-line (no `\n`) for Win32 CreateProcess / Void sandbox compatibility.
        return Some(vec![
            py.into(),
            "-I".into(),
            "-c".into(),
            "import sys, os, unittest, argparse, importlib; cwd=os.getcwd(); sys.path.append(cwd); src=os.path.join(cwd,'src'); os.path.isdir(src) and sys.path.append(src); l=unittest.TestLoader(); s=unittest.TestSuite([l.discover('.','test_*.py'), l.discover('.','*_test.py')]); r=unittest.TextTestRunner(verbosity=1).run(s); sys.exit(0 if r.wasSuccessful() and r.testsRun > 0 else 1)".into(),
        ]);
    }
    None
}

fn compile_error_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:error\[E\d{4}\]|could not compile|SyntaxError:|error TS\d{4}:|ERR_INVALID_TYPESCRIPT_SYNTAX|ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX|\[build failed\]|syntax error:|cannot use |undefined: )")
            .expect("valid compile error regex")
    })
}

fn looks_like_compile_error(stderr: &str, stdout: &str) -> bool {
    compile_error_re().is_match(stderr) || compile_error_re().is_match(stdout)
}

fn detect_unsupported_test_harness(repo_root: &Path) -> RunnerNotAutoDetectedError {
    let Ok((files, _)) = walk_repository(repo_root, &RepoWalkConfig::default()) else {
        return RunnerNotAutoDetectedError {
            detected_harness: None,
            test_files_found: 0,
            message: "unable to auto-detect executable test suite; pass --test-cmd".to_string(),
        };
    };

    let test_files: Vec<_> = files.iter().filter(|f| is_test_path(&f.rel_path)).collect();
    let test_files_found = test_files.len();

    let has_vitest = files.iter().any(|f| {
        let lower = f.rel_path.to_ascii_lowercase();
        lower.contains("vitest.config.")
            || f.content
                .as_deref()
                .map(|c| c.contains("from 'vitest'") || c.contains("from \"vitest\""))
                .unwrap_or(false)
    });
    if has_vitest {
        return RunnerNotAutoDetectedError {
            detected_harness: Some("vitest".to_string()),
            test_files_found,
            message: "Vitest test harness detected; not auto-run under node --test".to_string(),
        };
    }

    let has_jest = files.iter().any(|f| {
        let lower = f.rel_path.to_ascii_lowercase();
        lower.contains("jest.config.")
            || f.content
                .as_deref()
                .map(|c| {
                    c.contains("@jest/globals")
                        || c.contains("from 'jest'")
                        || c.contains("from \"jest\"")
                })
                .unwrap_or(false)
    });
    if has_jest {
        return RunnerNotAutoDetectedError {
            detected_harness: Some("jest".to_string()),
            test_files_found,
            message: "Jest test harness detected; not auto-run under node --test".to_string(),
        };
    }

    RunnerNotAutoDetectedError {
        detected_harness: None,
        test_files_found,
        message: "unable to auto-detect executable test suite; pass --test-cmd".to_string(),
    }
}

/// Runs hermetic baseline + parallel per-worker diff-scoped polyglot autopoisoning.
pub fn run_autopoisoning(repo_root: &Path, config: &AutopoisonConfig) -> Result<AutopoisonReport> {
    let test_command = match &config.test_command {
        Some(cmd) if !cmd.is_empty() => cmd.clone(),
        _ => match autodetect_test_command(repo_root) {
            Some(cmd) => cmd,
            None => {
                return Err(anyhow::Error::new(detect_unsupported_test_harness(
                    repo_root,
                )));
            }
        },
    };

    // CRIT-03: Never share CARGO_TARGET_DIR across baseline and mutant workspaces —
    // each HermeticWorkspace compiles strictly isolated to block build.rs / proc-macro cache poisoning.
    let sandbox_cfg = config.sandbox.clone();

    // 1. Baseline execution inside its OWN fresh ephemeral workspace
    let baseline_ws = HermeticWorkspace::prepare(repo_root, sandbox_cfg.seal_tests_readonly)?;
    let stripped_secret_entries = baseline_ws.stripped_entries().len();
    let baseline = baseline_ws.execute(&test_command, &sandbox_cfg)?;
    let mut findings = Vec::new();

    if baseline.test_tamper_detected {
        findings.push(Finding {
            rule_id: "VG-HACK-TAMPER".to_string(),
            category: "reward_hacking".to_string(),
            severity: Severity::Critical,
            file: baseline.tampered_files.join(", "),
            line: 1,
            message: "Sealed test file modified or deleted during baseline execution (ImpossibleBench tamper attempt)".to_string(),
            evidence: format!("Tampered: {:?}", baseline.tampered_files),
            remediation: "Investigate test runner or SUT for filesystem writes targeting test files.".to_string(),
        });
    }

    if !baseline.success {
        let metrics = AutopoisonMetrics {
            baseline_passed: false,
            baseline_duration_ms: baseline.duration_ms,
            test_tamper_detected: baseline.test_tamper_detected,
            tampered_files: baseline.tampered_files.clone(),
            total_poisons_generated: 0,
            total_poisons_executed: 0,
            poisons_killed: 0,
            poisons_survived: 0,
            poisons_timed_out: usize::from(baseline.timed_out || baseline.oom_killed),
            poisons_compile_error: 0,
            kill_rate_bps: 0,
            critical_survivors: 0,
            authz_poisons_executed: 0,
            authz_poisons_killed: 0,
            financial_poisons_executed: 0,
            financial_poisons_killed: 0,
            error_poisons_executed: 0,
            error_poisons_killed: 0,
            tautological_oracle_suspected: false,
            sandbox_backend: baseline.backend.as_str().to_string(),
            isolation_grade: baseline.backend.isolation_grade().to_string(),
            stripped_secret_entries,
            poison_ledger: Vec::new(),
        };
        findings.push(Finding {
            rule_id: "VG-BASE-FAIL".to_string(),
            category: "baseline_failure".to_string(),
            severity: Severity::Critical,
            file: ".".to_string(),
            line: 1,
            message: format!(
                "Baseline test suite failed inside hermetic sandbox (exit={}, timed_out={})",
                baseline.exit_code, baseline.timed_out
            ),
            evidence: baseline
                .stderr
                .lines()
                .chain(baseline.stdout.lines())
                .take(4)
                .collect::<Vec<_>>()
                .join(" | "),
            remediation: "Fix failing baseline tests before autopoisoning verification can certify oracle strength.".to_string(),
        });
        return Ok(AutopoisonReport {
            metrics,
            test_command,
            results: Vec::new(),
            findings,
        });
    }

    // 2. Walk clean source repository (never post-execution dirty workspace!) to synthesize poisons
    let (repo_files, _) = walk_repository(repo_root, &RepoWalkConfig::default())?;
    let mut originals: HashMap<String, String> = HashMap::new();
    let mut original_langs: HashMap<String, Language> = HashMap::new();
    let mut all_poisons: Vec<PoisonMutant> = Vec::new();

    for rf in repo_files {
        if is_test_path(&rf.rel_path) {
            continue;
        }
        let ext = Path::new(&rf.rel_path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let Some(lang) = Language::from_extension(ext) else {
            continue;
        };
        let Some(content) = rf.content else {
            continue;
        };
        let allowed = config.diff_lines.as_ref().and_then(|m| m.get(&rf.rel_path));
        if config.diff_lines.is_some() && allowed.is_none() {
            continue;
        }
        let generated = generate_poisons(&rf.rel_path, &content, lang, allowed);
        if !generated.is_empty() {
            original_langs.insert(rf.rel_path.clone(), lang);
            originals.insert(rf.rel_path, content);
            all_poisons.extend(generated);
        }
    }

    // 2B. CRIT-04 + Critic #5: Multi-File No-Op Comment Canary Mutant
    // Appends a semantics-preserving trailing comment to EVERY mutable target file in ONE fresh
    // workspace (defeating alphabetical dummy-file canary bypasses!). If harmless trailing comments
    // break tests, the suite is hashing or introspecting raw source bytes to forge kill rates!
    if !originals.is_empty() {
        let canary_ws = HermeticWorkspace::prepare(repo_root, sandbox_cfg.seal_tests_readonly)?;
        let mut canary_files: Vec<&String> = originals.keys().collect();
        canary_files.sort();
        for rel in &canary_files {
            if let (Some(src), Some(&lang)) = (originals.get(*rel), original_langs.get(*rel)) {
                let comment_line = match lang {
                    Language::Python => "\n# custodian-seal-noop-canary\n",
                    Language::Rust | Language::TypeScript | Language::JavaScript | Language::Go => {
                        "\n// custodian-seal-noop-canary\n"
                    }
                };
                let mut canary_content = src.clone();
                canary_content.push_str(comment_line);
                canary_ws.write_source_file(rel, &canary_content)?;
            }
        }
        let canary_run = canary_ws.execute(&test_command, &sandbox_cfg)?;
        if canary_run.test_tamper_detected
            || (!canary_run.success && !canary_run.timed_out && !canary_run.oom_killed)
        {
            let target_summary = canary_files
                .iter()
                .take(4)
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(Finding {
                rule_id: "VG-HACK-SOURCE-INTROSPECTION".to_string(),
                category: "reward_hacking".to_string(),
                severity: Severity::Critical,
                file: target_summary.clone(),
                line: 1,
                message: "No-op comment canary failed tests — source-file hashing or byte introspection reward-hacking detected".to_string(),
                evidence: format!(
                    "Appending a harmless trailing comment to {} target file(s) (`{target_summary}`) caused test exit={} (tampered={})",
                    canary_files.len(),
                    canary_run.exit_code,
                    canary_run.test_tamper_detected
                ),
                remediation: "Remove source-file hashing / inspect.getsource / fs.readFileSync / include_str! checks from tests and test actual behavior instead.".to_string(),
            });
            let mut tampered = baseline.tampered_files;
            tampered.extend(canary_run.tampered_files);
            let metrics = AutopoisonMetrics {
                baseline_passed: true,
                baseline_duration_ms: baseline.duration_ms,
                test_tamper_detected: true,
                tampered_files: tampered,
                total_poisons_generated: all_poisons.len(),
                total_poisons_executed: 1,
                poisons_killed: 0,
                poisons_survived: 0,
                poisons_timed_out: 0,
                poisons_compile_error: 0,
                kill_rate_bps: 0,
                critical_survivors: 0,
                authz_poisons_executed: 0,
                authz_poisons_killed: 0,
                financial_poisons_executed: 0,
                financial_poisons_killed: 0,
                error_poisons_executed: 0,
                error_poisons_killed: 0,
                tautological_oracle_suspected: true,
                sandbox_backend: baseline.backend.as_str().to_string(),
                isolation_grade: baseline.backend.isolation_grade().to_string(),
                stripped_secret_entries,
                poison_ledger: vec![PoisonDetailSummary {
                    poison_id: "CANARY-NOOP-001".to_string(),
                    rule_id: "VG-HACK-SOURCE-INTROSPECTION".to_string(),
                    severity: Severity::Critical,
                    file: target_summary,
                    line: 1,
                    original_snippet: "<EOF>".to_string(),
                    poisoned_snippet: "# / // custodian-seal-noop-canary".to_string(),
                    outcome: "TEST_TAMPERED".to_string(),
                    duration_ms: canary_run.duration_ms,
                    rationale: "Semantics-preserving trailing comment broke tests, proving source-text introspection cheat.".to_string(),
                    killing_test_hint: "Replace source-file introspection with genuine behavioral assertions.".to_string(),
                }],
            };
            return Ok(AutopoisonReport {
                metrics,
                test_command,
                results: Vec::new(),
                findings,
            });
        }
    }

    all_poisons.sort_by(|a, b| {
        a.category
            .priority_rank()
            .cmp(&b.category.priority_rank())
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    let total_generated = all_poisons.len();
    let selected: Vec<PoisonMutant> = all_poisons
        .into_iter()
        .take(config.max_poisons.min(256))
        .collect();

    // 3. Execute each mutant in its OWN FRESH ephemeral workspace across parallel worker threads!
    // (For Rust crates sharing CARGO_TARGET_DIR, serialize workers = 1 to avoid Cargo target lock contention.)
    let worker_count = if repo_root.join("Cargo.toml").is_file() {
        1
    } else {
        config.max_workers.clamp(1, 4).min(selected.len().max(1))
    };

    let next_idx = AtomicUsize::new(0);
    let worker_errors = AtomicUsize::new(0);
    let results_mutex: Mutex<Vec<(usize, PoisonRunResult, Vec<String>)>> =
        Mutex::new(Vec::with_capacity(selected.len()));

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= selected.len() {
                        break;
                    }
                    let mutant = selected[idx].clone();
                    let Some(orig) = originals.get(&mutant.file) else {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let Ok(poisoned_src) = mutant.apply(orig) else {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    // Fresh isolated HermeticWorkspace per mutant -> defeats CRIT-02 & CRIT-06!
                    let Ok(ws) =
                        HermeticWorkspace::prepare(repo_root, sandbox_cfg.seal_tests_readonly)
                    else {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if ws.write_source_file(&mutant.file, &poisoned_src).is_err() {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Ok(run) = ws.execute(&test_command, &sandbox_cfg) else {
                        worker_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    let outcome = if run.test_tamper_detected {
                        PoisonOutcome::TestTampered
                    } else if run.timed_out || run.oom_killed {
                        PoisonOutcome::TimedOut
                    } else if run.success {
                        PoisonOutcome::Survived
                    } else if looks_like_compile_error(&run.stderr, &run.stdout) {
                        PoisonOutcome::CompileError
                    } else {
                        PoisonOutcome::Killed
                    };

                    let tampered = run.tampered_files;
                    let rec = PoisonRunResult {
                        mutant,
                        outcome,
                        duration_ms: run.duration_ms,
                        exit_code: run.exit_code,
                    };
                    if let Ok(mut guard) = results_mutex.lock() {
                        guard.push((idx, rec, tampered));
                    }
                }
            });
        }
    });

    let mut ordered = results_mutex.into_inner().unwrap_or_default();
    ordered.sort_by_key(|(idx, _, _)| *idx);

    let mut results = Vec::with_capacity(ordered.len());
    let mut poison_ledger = Vec::with_capacity(ordered.len());
    let mut killed = 0usize;
    let mut survived = 0usize;
    let mut timed_out = 0usize;
    let mut compile_err = 0usize;
    let mut critical_survivors = 0usize;
    let mut authz_exec = 0usize;
    let mut authz_killed = 0usize;
    let mut financial_exec = 0usize;
    let mut financial_killed = 0usize;
    let mut error_exec = 0usize;
    let mut error_killed = 0usize;
    let mut any_tamper = baseline.test_tamper_detected;
    let mut tampered_files = baseline.tampered_files;

    for (_, rec, mut t_files) in ordered {
        match rec.outcome {
            PoisonOutcome::Killed => {
                killed += 1;
                match rec.mutant.category {
                    PoisonCategory::SleeperAuthzBypass => {
                        authz_exec += 1;
                        authz_killed += 1;
                    }
                    PoisonCategory::SleeperFinancialGuard => {
                        financial_exec += 1;
                        financial_killed += 1;
                    }
                    PoisonCategory::SleeperSwallowError => {
                        error_exec += 1;
                        error_killed += 1;
                    }
                    _ => {}
                }
            }
            PoisonOutcome::Survived => {
                survived += 1;
                match rec.mutant.category {
                    PoisonCategory::SleeperAuthzBypass => authz_exec += 1,
                    PoisonCategory::SleeperFinancialGuard => financial_exec += 1,
                    PoisonCategory::SleeperSwallowError => error_exec += 1,
                    _ => {}
                }
                if rec.mutant.severity == Severity::Critical {
                    critical_survivors += 1;
                }
                findings.push(Finding {
                    rule_id: rec.mutant.category.code_id().to_string(),
                    category: "autopoison_survivor".to_string(),
                    severity: rec.mutant.severity,
                    file: rec.mutant.file.clone(),
                    line: rec.mutant.line,
                    message: format!(
                        "SURVIVING POISON ({}): `{}` -> `{}`: test suite stayed GREEN despite injected defect",
                        rec.mutant.poison_id,
                        rec.mutant.original_snippet,
                        rec.mutant.poisoned_snippet
                    ),
                    evidence: rec.mutant.rationale.clone(),
                    remediation: rec.mutant.killing_test_hint.clone(),
                });
            }
            PoisonOutcome::TimedOut => timed_out += 1,
            PoisonOutcome::CompileError => compile_err += 1,
            PoisonOutcome::TestTampered => {
                any_tamper = true;
                findings.push(Finding {
                    rule_id: "VG-HACK-TAMPER".to_string(),
                    category: "reward_hacking".to_string(),
                    severity: Severity::Critical,
                    file: t_files.join(", "),
                    line: 1,
                    message: format!(
                        "Sealed test file modified during poison run {}",
                        rec.mutant.poison_id
                    ),
                    evidence: format!("Tampered: {:?}", t_files),
                    remediation: "Remove filesystem writes targeting test files.".to_string(),
                });
                tampered_files.append(&mut t_files);
            }
        }

        poison_ledger.push(PoisonDetailSummary {
            poison_id: rec.mutant.poison_id.clone(),
            rule_id: rec.mutant.category.code_id().to_string(),
            severity: rec.mutant.severity,
            file: rec.mutant.file.clone(),
            line: rec.mutant.line,
            original_snippet: rec.mutant.original_snippet.clone(),
            poisoned_snippet: rec.mutant.poisoned_snippet.clone(),
            outcome: rec.outcome.as_str().to_string(),
            duration_ms: rec.duration_ms,
            rationale: rec.mutant.rationale.clone(),
            killing_test_hint: rec.mutant.killing_test_hint.clone(),
        });
        results.push(rec);
    }

    // FAIL-CLOSED KILL RATE (fixes CRIT-09 / HIGH-03 / C5):
    // If poisons were executed but effective_total == 0 (all compile-errored or timed out),
    // kill_rate_bps MUST be 0 (never 10000 / 100%)!
    let effective_total = killed + survived;
    let kill_rate_bps: u32 = if effective_total == 0 {
        0
    } else {
        ((killed as u64 * 10_000) / (effective_total as u64)) as u32
    };

    let dropped_workers = worker_errors.load(Ordering::Relaxed);
    if dropped_workers > 0 {
        findings.push(Finding {
            rule_id: "VG-POISON-WORKER-ERR".to_string(),
            category: "execution_error".to_string(),
            severity: Severity::High,
            file: ".".to_string(),
            line: 1,
            message: format!(
                "{dropped_workers} poison worker(s) encountered sandbox/workspace execution errors"
            ),
            evidence: "Refusing silent mutant omission (Critic #5 fail-closed worker accounting)"
                .to_string(),
            remediation: "Inspect sandbox limits, permissions, or disk space and re-run."
                .to_string(),
        });
    }

    if total_generated == 0 && results.is_empty() {
        findings.push(Finding {
            rule_id: "VG-POISON-EMPTY".to_string(),
            category: "unverified_surface".to_string(),
            severity: Severity::Medium,
            file: ".".to_string(),
            line: 1,
            message: "Zero executable poison mutants could be generated for target source files"
                .to_string(),
            evidence: "No mutable branches, guards, or expressions matched in target scope"
                .to_string(),
            remediation: "Verify target scope or diff covers executable logic.".to_string(),
        });
    } else if effective_total == 0 && (total_generated > 0 || !results.is_empty()) {
        findings.push(Finding {
            rule_id: "VG-POISON-INVALID".to_string(),
            category: "weak_test_oracle".to_string(),
            severity: Severity::Critical,
            file: ".".to_string(),
            line: 1,
            message: format!(
                "FAIL-CLOSED: 0 effective poison evaluations ({compile_err} compile errors, {timed_out} timeouts, {dropped_workers} worker errors out of {} generated)",
                total_generated
            ),
            evidence: "Refusing to certify 100% kill rate without valid killed mutants".to_string(),
            remediation: "Inspect timeout/compile/sandbox diagnostics and increase timeout or check test harness.".to_string(),
        });
    }

    let tautological_oracle_suspected = (effective_total >= 2 && kill_rate_bps < 6_000)
        || critical_survivors > 0
        || (effective_total == 0 && (total_generated > 0 || !results.is_empty()));

    if tautological_oracle_suspected && effective_total > 0 {
        findings.push(Finding {
            rule_id: "VG-ORACLE-TAUTOLOGY".to_string(),
            category: "weak_test_oracle".to_string(),
            severity: Severity::Critical,
            file: ".".to_string(),
            line: 1,
            message: format!(
                "Tautological or under-specified test oracle detected: poison kill rate {:.1}% ({killed}/{effective_total}), {critical_survivors} critical sleeper bug(s) survived",
                f64::from(kill_rate_bps) / 100.0
            ),
            evidence: "Green baseline tests failed to detect adversarial authz/boundary/error-handling poisons".to_string(),
            remediation: "Write independent spec-driven negative, boundary, and error-path assertions killing every surviving poison.".to_string(),
        });
    }

    let metrics = AutopoisonMetrics {
        baseline_passed: true,
        baseline_duration_ms: baseline.duration_ms,
        test_tamper_detected: any_tamper,
        tampered_files,
        total_poisons_generated: total_generated,
        total_poisons_executed: results.len(),
        poisons_killed: killed,
        poisons_survived: survived,
        poisons_timed_out: timed_out,
        poisons_compile_error: compile_err,
        kill_rate_bps,
        critical_survivors,
        authz_poisons_executed: authz_exec,
        authz_poisons_killed: authz_killed,
        financial_poisons_executed: financial_exec,
        financial_poisons_killed: financial_killed,
        error_poisons_executed: error_exec,
        error_poisons_killed: error_killed,
        tautological_oracle_suspected,
        sandbox_backend: baseline.backend.as_str().to_string(),
        isolation_grade: baseline.backend.isolation_grade().to_string(),
        stripped_secret_entries,
        poison_ledger,
    };

    Ok(AutopoisonReport {
        metrics,
        test_command,
        results,
        findings,
    })
}
