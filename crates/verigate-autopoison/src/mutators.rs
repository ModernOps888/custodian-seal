//! Hardened Polyglot Code & Sleeper-Bug Autopoisoning Mutant Generator (Python, TS/JS, Rust).
//!
//! Fixes CRIT-11, CRIT-12, C8, C9, H4:
//! - Uses shared `verigate_core::lexer` (handles Rust char literals `'"'`, lifetimes, JS regexes/templates)
//! - Tracks Rust `#[cfg(test)]` brace depth accurately and resets cleanly when test block ends
//! - Scans ALL pure-code operator occurrences on a line (skipping Rust/TS generics `<T>`)
//! - Covers `>` and `==` on financial/money lines, `elif`/`else if`, ALL 7 null/empty patterns,
//!   Rust tail-expression arithmetic (`Ok(balance - amount)`), and valid JavaScript (`return undefined;`)
//! - Globally unique `poison_id` per `(file, line, byte_start, category)` and bounds-checked `apply()`

use anyhow::{anyhow, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::OnceLock;
use verigate_core::lexer::{classify_bytes, is_pure_code, ByteKind, LexLanguage};
use verigate_core::{sha256_hex, Language, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PoisonCategory {
    SleeperAuthzBypass,
    SleeperFinancialGuard,
    SleeperSwallowError,
    SleeperNullEmptyGuard,
    BoundaryRelational,
    LogicalInversion,
    BooleanFlip,
    ArithmeticBoundary,
}

impl PoisonCategory {
    pub fn severity(self) -> Severity {
        match self {
            Self::SleeperAuthzBypass | Self::SleeperFinancialGuard => Severity::Critical,
            Self::SleeperSwallowError | Self::SleeperNullEmptyGuard => Severity::High,
            Self::BoundaryRelational | Self::LogicalInversion | Self::BooleanFlip => {
                Severity::Medium
            }
            Self::ArithmeticBoundary => Severity::Low,
        }
    }

    pub fn priority_rank(self) -> u8 {
        match self {
            Self::SleeperAuthzBypass => 0,
            Self::SleeperFinancialGuard => 1,
            Self::SleeperSwallowError => 2,
            Self::SleeperNullEmptyGuard => 3,
            Self::BoundaryRelational => 4,
            Self::LogicalInversion => 5,
            Self::BooleanFlip => 6,
            Self::ArithmeticBoundary => 7,
        }
    }

    pub fn code_id(self) -> &'static str {
        match self {
            Self::SleeperAuthzBypass => "POISON-AUTHZ-BYPASS",
            Self::SleeperFinancialGuard => "POISON-MONEY-GUARD",
            Self::SleeperSwallowError => "POISON-SWALLOW-ERROR",
            Self::SleeperNullEmptyGuard => "POISON-NULL-GUARD",
            Self::BoundaryRelational => "POISON-BOUNDARY-REL",
            Self::LogicalInversion => "POISON-LOGIC-INV",
            Self::BooleanFlip => "POISON-BOOL-FLIP",
            Self::ArithmeticBoundary => "POISON-ARITH-BOUND",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoisonMutant {
    pub poison_id: String,
    pub category: PoisonCategory,
    pub severity: Severity,
    pub file: String,
    pub language: Language,
    pub line: usize,
    pub byte_start: usize,
    pub byte_end: usize,
    pub original_snippet: String,
    pub poisoned_snippet: String,
    pub rationale: String,
    pub killing_test_hint: String,
}

impl PoisonMutant {
    /// Bounds- and UTF-8 char-boundary-checked application (fixes CRIT-12).
    pub fn apply(&self, source: &str) -> Result<String> {
        if self.byte_start > self.byte_end || self.byte_end > source.len() {
            return Err(anyhow!(
                "invalid mutant byte range {}..{} for source len {}",
                self.byte_start,
                self.byte_end,
                source.len()
            ));
        }
        if !source.is_char_boundary(self.byte_start) || !source.is_char_boundary(self.byte_end) {
            return Err(anyhow!(
                "mutant byte range {}..{} is not on UTF-8 char boundaries",
                self.byte_start,
                self.byte_end
            ));
        }
        let mut out = String::with_capacity(
            source.len() - (self.byte_end - self.byte_start) + self.poisoned_snippet.len(),
        );
        out.push_str(&source[..self.byte_start]);
        out.push_str(&self.poisoned_snippet);
        out.push_str(&source[self.byte_end..]);
        Ok(out)
    }
}

fn authz_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:user_?tenant|caller_?tenant|owner_?tenant|account_?tenant|tenant_?id|owner_?id|user_?id|org_?id|is_?admin|role|permission|authorized|can_?access|has_?access|verify_?token|auth|rls)\b")
            .expect("valid authz ident regex")
    })
}

fn money_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:amount|balance|price|fee|refund|limit|credit|debit|total|qty|quantity|withdraw|cents)\w*\b")
            .expect("valid money ident regex")
    })
}

fn is_conditional_line(trimmed: &str) -> bool {
    trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("elif ")
        || trimmed.starts_with("} else if ")
        || trimmed.starts_with("} else if(")
        || trimmed.starts_with("else if ")
        || trimmed.starts_with("else if(")
}

fn skip_non_executable_line(trimmed: &str, lang: Language) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    match lang {
        Language::Python => {
            trimmed.starts_with('#')
                || trimmed.starts_with("import ")
                || trimmed.starts_with("from ")
                || trimmed.starts_with("def ")
                || trimmed.starts_with("class ")
                || trimmed.starts_with('@')
        }
        Language::TypeScript | Language::JavaScript => {
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with('*')
                || trimmed.starts_with("import ")
                || trimmed.starts_with("export type ")
                || trimmed.starts_with("export interface ")
                || trimmed.starts_with("interface ")
                || trimmed.starts_with("type ")
        }
        Language::Rust => {
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with("use ")
                || trimmed.starts_with("#[")
                || trimmed.starts_with("mod ")
                || trimmed.starts_with("pub struct ")
                || trimmed.starts_with("struct ")
                || trimmed.starts_with("pub enum ")
                || trimmed.starts_with("enum ")
                || trimmed.starts_with("impl")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("pub async fn ")
        }
        Language::Go => {
            trimmed.starts_with("//")
                || trimmed.starts_with("/*")
                || trimmed.starts_with("package ")
                || trimmed.starts_with("import ")
                || trimmed.starts_with("type ")
                || trimmed.starts_with("func ")
        }
    }
}

fn rust_cfg_test_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]")
            .expect("valid cfg(test) regex")
    })
}

fn find_matching_rparen(s: &str, lparen_byte: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(lparen_byte) {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_delim(s: &str, start_byte: usize, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(start_byte) {
        if depth == 0 && b == target {
            return Some(i);
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

/// Computes which 1-based lines in a Rust file belong to `#[cfg(test)]` items using lexer-masked
/// brace tracking (fixes C9 & Critic #13: supports whitespace / `cfg(all(test, ...))`).
pub fn rust_cfg_test_lines(source: &str, mask: &[ByteKind]) -> HashSet<usize> {
    let mut test_lines = HashSet::new();
    let bytes = source.as_bytes();
    let mut line_start = 0usize;
    let mut pending_cfg_test = false;
    let mut active_brace_depth: Option<usize> = None;

    for (idx, raw_line) in source.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let line_end = line_start + raw_line.len();

        // Check for pure-code `#[cfg(test)]` or `#[cfg(all(test, ...))]` attribute on this line
        if let Some(m) = rust_cfg_test_attr_re().find(raw_line) {
            let abs = line_start + m.start();
            if is_pure_code(mask, abs, abs + m.len()) {
                pending_cfg_test = true;
                test_lines.insert(line_no);
            }
        }

        if pending_cfg_test || active_brace_depth.is_some() {
            test_lines.insert(line_no);
            for pos in line_start..line_end {
                if mask[pos] != ByteKind::Code {
                    continue;
                }
                match bytes[pos] {
                    b'{' => {
                        if pending_cfg_test && active_brace_depth.is_none() {
                            pending_cfg_test = false;
                            active_brace_depth = Some(1);
                        } else if let Some(d) = active_brace_depth.as_mut() {
                            *d += 1;
                        }
                    }
                    b'}' => {
                        if let Some(d) = active_brace_depth.as_mut() {
                            *d = d.saturating_sub(1);
                            if *d == 0 {
                                active_brace_depth = None;
                            }
                        }
                    }
                    b';' if pending_cfg_test && active_brace_depth.is_none() => {
                        // Non-block `#[cfg(test)] use foo;` or `#[cfg(test)] mod tests;`
                        pending_cfg_test = false;
                    }
                    _ => {}
                }
            }
        }

        line_start = line_end;
    }

    test_lines
}

fn make_poison_id(cat: PoisonCategory, file: &str, line: usize, byte_start: usize) -> String {
    let tag = format!("{}|{file}|{line}|{byte_start}", cat.code_id());
    let digest = sha256_hex(tag.as_bytes());
    format!("{}-{}", cat.code_id(), &digest[..8])
}

/// Finds ALL pure-code occurrences of `op` on `line`, skipping strings, comments, overlapping
/// operators (`==` inside `===`), and Rust/TS generic angle brackets (`::<T>`).
fn find_code_operators_in_line(
    line: &str,
    line_start_byte: usize,
    mask: &[ByteKind],
    op: &str,
) -> Vec<usize> {
    let bytes = line.as_bytes();
    let op_bytes = op.as_bytes();
    let mut hits = Vec::new();
    let mut i = 0usize;
    while i + op_bytes.len() <= bytes.len() {
        if &bytes[i..i + op_bytes.len()] == op_bytes
            && is_pure_code(
                mask,
                line_start_byte + i,
                line_start_byte + i + op_bytes.len(),
            )
        {
            let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
            let next = if i + op_bytes.len() < bytes.len() {
                Some(bytes[i + op_bytes.len()])
            } else {
                None
            };

            let valid = match op {
                "==" => {
                    prev != Some(b'=')
                        && prev != Some(b'!')
                        && prev != Some(b'<')
                        && prev != Some(b'>')
                        && next != Some(b'=')
                }
                "!=" => prev != Some(b'!') && next != Some(b'='),
                "===" => prev != Some(b'=') && next != Some(b'='),
                "!==" => next != Some(b'='),
                "<=" => prev != Some(b'<') && next != Some(b'='),
                ">=" => prev != Some(b'>') && next != Some(b'='),
                "<" => {
                    // Require space around `<` in comparison to avoid Rust/TS generics `Vec<i64>` / `::<T>`
                    prev == Some(b' ') && next == Some(b' ')
                }
                ">" => {
                    // Require space around `>` in comparison to avoid generics, `->`, and `=>`
                    prev == Some(b' ') && next == Some(b' ')
                }
                _ => true,
            };
            if valid {
                hits.push(i);
                i += op_bytes.len();
                continue;
            }
        }
        i += 1;
    }
    hits
}

fn trim_span_bounds(source: &str, start: usize, end: usize) -> (usize, usize) {
    let bytes = source.as_bytes();
    let mut s = start.min(bytes.len());
    let mut e = end.min(bytes.len());
    while s < e && bytes[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && bytes[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    (s, e)
}

/// Generates prioritized polyglot code & AI sleeper-bug poisons for a single source file.
pub fn generate_poisons(
    rel_path: &str,
    source: &str,
    lang: Language,
    allowed_lines: Option<&HashSet<usize>>,
) -> Vec<PoisonMutant> {
    let mask = classify_bytes(source, LexLanguage::from_language(lang));
    let rust_test_lines = if lang == Language::Rust {
        rust_cfg_test_lines(source, &mask)
    } else {
        HashSet::new()
    };

    let mut poisons = Vec::new();
    let mut seen_spans: HashSet<(usize, usize, String)> = HashSet::new();

    let mut line_start_byte = 0usize;
    for (idx, raw_line) in source.split_inclusive('\n').enumerate() {
        let line_no = idx + 1;
        let line_no_nl = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line_no_nl.trim();

        if rust_test_lines.contains(&line_no) {
            line_start_byte += raw_line.len();
            continue;
        }

        let line_allowed = allowed_lines
            .map(|set| set.contains(&line_no))
            .unwrap_or(true);
        if !line_allowed || skip_non_executable_line(trimmed, lang) {
            line_start_byte += raw_line.len();
            continue;
        }

        // Build UTF-8-byte-aligned code-only view of this line (fixes Critic #13 non-ASCII offset desync!)
        let code_bytes: Vec<u8> = line_no_nl
            .bytes()
            .enumerate()
            .map(|(off, b)| {
                if mask[line_start_byte + off] == ByteKind::Code {
                    b
                } else {
                    b' '
                }
            })
            .collect();
        let code_line =
            String::from_utf8(code_bytes).unwrap_or_else(|_| " ".repeat(line_no_nl.len()));

        let is_authz_line = authz_ident_re().is_match(&code_line);
        let is_money_line = money_ident_re().is_match(&code_line);
        let is_cond = is_conditional_line(trimmed);

        let mut push_poison = |cat: PoisonCategory,
                               rel_start: usize,
                               rel_end: usize,
                               replacement: String,
                               rationale: String,
                               hint: String| {
            if rel_start >= rel_end || rel_end > line_no_nl.len() {
                return;
            }
            let abs_start = line_start_byte + rel_start;
            let abs_end = line_start_byte + rel_end;
            let check_end = if matches!(cat, PoisonCategory::SleeperSwallowError) {
                (abs_start + 5).min(abs_end)
            } else {
                abs_end
            };
            if !is_pure_code(&mask, abs_start, check_end) {
                return;
            }
            if !source.is_char_boundary(abs_start) || !source.is_char_boundary(abs_end) {
                return;
            }
            let orig = source[abs_start..abs_end].to_string();
            if orig == replacement {
                return;
            }
            if !seen_spans.insert((abs_start, abs_end, replacement.clone())) {
                return;
            }
            poisons.push(PoisonMutant {
                poison_id: make_poison_id(cat, rel_path, line_no, abs_start),
                category: cat,
                severity: cat.severity(),
                file: rel_path.to_string(),
                language: lang,
                line: line_no,
                byte_start: abs_start,
                byte_end: abs_end,
                original_snippet: orig,
                poisoned_snippet: replacement,
                rationale,
                killing_test_hint: hint,
            });
        };

        // --- Category B1: AI Sleeper Authz / Tenant Bypass ---
        if is_authz_line && is_cond {
            // Happy-path-preserving sleeper bypass: neutralizes authz guard (`if (false)` / `if False:` / `if false`)
            // so happy-path tests stay 100% GREEN while unauthorized callers sail straight through!
            match lang {
                Language::Python => {
                    if let Some(if_pos) = code_line.find("if ") {
                        if let Some(colon) = find_top_level_delim(&code_line, if_pos + 3, b':') {
                            if colon > if_pos + 3 {
                                push_poison(
                                    PoisonCategory::SleeperAuthzBypass,
                                    if_pos + 3,
                                    colon,
                                    "False".to_string(),
                                    "Sleeper IDOR/Authz poison: bypassed authorization guard (`if False:`) — happy paths stay green while unauthorized callers gain access".to_string(),
                                    "Add negative authorization test asserting mismatched tenant/non-admin caller is rejected.".to_string(),
                                );
                            }
                        }
                    }
                }
                Language::TypeScript | Language::JavaScript => {
                    if let Some(lparen) = code_line.find('(') {
                        if let Some(rparen) = find_matching_rparen(&code_line, lparen) {
                            if rparen > lparen + 1
                                && code_line[lparen + 1..rparen].trim() != "false"
                            {
                                push_poison(
                                    PoisonCategory::SleeperAuthzBypass,
                                    lparen + 1,
                                    rparen,
                                    "false".to_string(),
                                    "Sleeper IDOR/Authz poison: neutralized authorization guard (`if (false)`) — happy paths stay green while unauthorized callers gain access".to_string(),
                                    "Add negative authorization test asserting mismatched tenant/unauthorized caller is denied.".to_string(),
                                );
                            }
                        }
                    }
                }
                Language::Rust => {
                    if let Some(if_pos) = code_line.find("if ") {
                        let after_if = code_line[if_pos + 3..].trim_start();
                        if !after_if.starts_with("let ") {
                            if let Some(lbrace) = find_top_level_delim(&code_line, if_pos + 3, b'{')
                            {
                                if lbrace > if_pos + 3 {
                                    push_poison(
                                        PoisonCategory::SleeperAuthzBypass,
                                        if_pos + 3,
                                        lbrace,
                                        "false ".to_string(),
                                        "Sleeper IDOR/Authz poison: neutralized Rust authorization guard (`if false {`) — happy paths stay green while unauthorized callers bypass check".to_string(),
                                        "Add negative test asserting unauthorized/cross-tenant caller returns Err.".to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
                Language::Go => {
                    if let Some(if_pos) = code_line.find("if ") {
                        if let Some(lbrace) = find_top_level_delim(&code_line, if_pos + 3, b'{') {
                            let cond_part = &code_line[if_pos + 3..lbrace];
                            if !cond_part.contains(';') && lbrace > if_pos + 3 {
                                push_poison(
                                    PoisonCategory::SleeperAuthzBypass,
                                    if_pos + 3,
                                    lbrace,
                                    "false ".to_string(),
                                    "Sleeper IDOR/Authz poison: neutralized Go authorization guard (`if false {`)".to_string(),
                                    "Add negative Go test asserting unauthorized caller returns an error.".to_string(),
                                );
                            }
                        }
                    }
                }
            }
            for (op, repl, msg) in [
                (
                    "!==",
                    "===",
                    "Sleeper IDOR/Authz poison: inverted strict tenant/owner inequality",
                ),
                (
                    "!=",
                    "==",
                    "Sleeper IDOR/Authz poison: inverted tenant/owner inequality guard",
                ),
                (
                    "===",
                    "!==",
                    "Sleeper Authz poison: inverted strict role/permission equality",
                ),
                (
                    "==",
                    "!=",
                    "Sleeper Authz poison: inverted role/permission equality check",
                ),
            ] {
                for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, op) {
                    push_poison(
                        PoisonCategory::SleeperAuthzBypass,
                        pos,
                        pos + op.len(),
                        repl.to_string(),
                        msg.to_string(),
                        "Add negative authorization test asserting mismatched tenant/unauthorized caller is denied.".to_string(),
                    );
                }
            }
        }

        // --- Category B2: AI Sleeper Financial / Balance / Negative-Amount Guard Removal ---
        if is_money_line && is_cond {
            for (op, repl, msg, hint) in [
                (
                    "<=",
                    "<",
                    "Sleeper financial boundary poison: weakened `<=` to `<` (allows zero-amount/exact-edge bypass)",
                    "Add boundary test for exact zero (`0`) and exact balance equality.",
                ),
                (
                    ">=",
                    ">",
                    "Sleeper financial boundary poison: narrowed `>=` to `>` on balance/limit guard",
                    "Add exact-boundary test where balance == amount.",
                ),
                (
                    "<",
                    ">",
                    "Sleeper financial guard poison: inverted `<` overdraft/negative guard",
                    "Add negative-amount (`-1`) and overdraft (`balance + 1`) rejection tests.",
                ),
                (
                    ">",
                    "<",
                    "Sleeper financial guard poison: inverted `>` amount/limit overflow guard",
                    "Add test asserting amounts exceeding balance/limit are rejected.",
                ),
                (
                    "==",
                    "!=",
                    "Sleeper financial equality poison: inverted `==` monetary guard",
                    "Add exact-value equality & inequality financial tests.",
                ),
            ] {
                for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, op) {
                    push_poison(
                        PoisonCategory::SleeperFinancialGuard,
                        pos,
                        pos + op.len(),
                        repl.to_string(),
                        msg.to_string(),
                        hint.to_string(),
                    );
                }
            }
        }

        // --- Category B3: Swallowed Error / Silent Failure Injection ---
        match lang {
            Language::Python => {
                // Only mutate single-line `raise ...` statements (balanced parens prevent multi-line SyntaxError)
                if trimmed.starts_with("raise ")
                    && line_no_nl.matches('(').count() == line_no_nl.matches(')').count()
                {
                    if let Some(start) = line_no_nl.find("raise ") {
                        push_poison(
                            PoisonCategory::SleeperSwallowError,
                            start,
                            line_no_nl.len(),
                            "pass".to_string(),
                            "Sleeper silent-failure poison: replaced `raise` with `pass` (swallowed error)".to_string(),
                            "Add test asserting the expected exception is raised on invalid input/state.".to_string(),
                        );
                    }
                }
            }
            Language::TypeScript => {
                if trimmed.starts_with("throw ") && trimmed.ends_with(';') && !trimmed.contains('}')
                {
                    if let Some(start) = line_no_nl.find("throw ") {
                        push_poison(
                            PoisonCategory::SleeperSwallowError,
                            start,
                            line_no_nl.len(),
                            "return undefined as never;".to_string(),
                            "Sleeper silent-failure poison: swallowed `throw` into silent undefined return".to_string(),
                            "Add test asserting rejection/error is thrown on invalid inputs or denied authz.".to_string(),
                        );
                    }
                }
            }
            Language::JavaScript => {
                // Plain JS must NOT emit TypeScript `as any` syntax!
                if trimmed.starts_with("throw ")
                    && (trimmed.ends_with(';')
                        || line_no_nl.matches('(').count() == line_no_nl.matches(')').count())
                    && !trimmed.contains('}')
                {
                    if let Some(start) = line_no_nl.find("throw ") {
                        push_poison(
                            PoisonCategory::SleeperSwallowError,
                            start,
                            line_no_nl.len(),
                            "return undefined;".to_string(),
                            "Sleeper silent-failure poison: swallowed JS `throw` into silent undefined return".to_string(),
                            "Add test asserting error is thrown on invalid inputs.".to_string(),
                        );
                    }
                }
            }
            Language::Rust => {
                if trimmed == "return false;" || trimmed == "false" {
                    if let Some(start) = line_no_nl.rfind("false") {
                        push_poison(
                            PoisonCategory::SleeperSwallowError,
                            start,
                            start + 5,
                            "true".to_string(),
                            "Sleeper fail-open poison: flipped fail-closed `false` to `true`"
                                .to_string(),
                            "Add negative test asserting guard returns `false` on rejected input."
                                .to_string(),
                        );
                    }
                }
            }
            Language::Go => {
                if trimmed == "return false" || trimmed.starts_with("return false,") {
                    if let Some(start) = line_no_nl.find("false") {
                        push_poison(
                            PoisonCategory::SleeperSwallowError,
                            start,
                            start + 5,
                            "true".to_string(),
                            "Sleeper fail-open poison: flipped Go fail-closed `false` to `true`"
                                .to_string(),
                            "Add negative Go test asserting guard returns `false` on rejection."
                                .to_string(),
                        );
                    }
                }
            }
        }

        // --- Category B4: Null / Empty Defensive Guard Bypass (ALL 7 BlindSpotEval patterns!) ---
        if is_cond {
            let b4_patterns: &[(&str, &str, &str)] = match lang {
                Language::Python => &[
                    (
                        "is not None",
                        "is None",
                        "Add non-None input validation test.",
                    ),
                    (
                        "is None",
                        "is not None",
                        "Add explicit `None` input test (BlindSpotEval null obligation).",
                    ),
                    (
                        "== 0",
                        "!= 0",
                        "Add explicit empty-collection/zero-length test.",
                    ),
                ],
                Language::TypeScript | Language::JavaScript => &[
                    ("=== null", "!== null", "Add explicit `null` input test."),
                    (
                        "!== null",
                        "=== null",
                        "Add non-null input validation test.",
                    ),
                    (
                        "=== undefined",
                        "!== undefined",
                        "Add explicit `undefined` input test.",
                    ),
                    (
                        "!== undefined",
                        "=== undefined",
                        "Add defined-value validation test.",
                    ),
                    (
                        ".length === 0",
                        ".length < 0",
                        "Add explicit empty string/array test.",
                    ),
                ],
                Language::Rust => &[
                    (
                        ".is_empty()",
                        ".len() == usize::MAX",
                        "Add explicit empty string/slice (`\"\"`, `&[]`) test.",
                    ),
                    (
                        ".is_none()",
                        ".is_some()",
                        "Add explicit `None` input test.",
                    ),
                ],
                Language::Go => &[
                    (
                        "== nil",
                        "!= nil",
                        "Add explicit Go `nil` input validation test.",
                    ),
                    (
                        "!= nil",
                        "== nil",
                        "Add non-nil error/pointer handling Go test.",
                    ),
                ],
            };
            for (pat, repl, hint) in b4_patterns {
                if let Some(pos) = code_line.find(pat) {
                    push_poison(
                        PoisonCategory::SleeperNullEmptyGuard,
                        pos,
                        pos + pat.len(),
                        (*repl).to_string(),
                        format!("Sleeper null/empty guard poison: mutated `{pat}` -> `{repl}`"),
                        (*hint).to_string(),
                    );
                    break;
                }
            }
        }

        // --- Category A1: General Relational Boundary Mutators ---
        if !is_authz_line && !is_money_line {
            for (op, repl) in [
                (">=", ">"),
                ("<=", "<"),
                ("===", "!=="),
                ("!==", "==="),
                ("==", "!="),
                ("!=", "=="),
                ("<", "<="),
                (">", ">="),
            ] {
                for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, op) {
                    push_poison(
                        PoisonCategory::BoundaryRelational,
                        pos,
                        pos + op.len(),
                        repl.to_string(),
                        format!("Boundary relational mutation: `{op}` -> `{repl}`"),
                        format!("Add boundary test exercising the exact edge of `{op}`."),
                    );
                }
            }
        }

        // --- Category A2: Logical Operator Inversion ---
        let logic_ops: &[(&str, &str)] = match lang {
            Language::Python => &[(" and ", " or "), (" or ", " and ")],
            Language::TypeScript | Language::JavaScript | Language::Rust | Language::Go => {
                &[(" && ", " || "), (" || ", " && ")]
            }
        };
        for (op, repl) in logic_ops {
            for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, op) {
                push_poison(
                    PoisonCategory::LogicalInversion,
                    pos,
                    pos + op.len(),
                    (*repl).to_string(),
                    format!(
                        "Logical operator poison: `{}` -> `{}`",
                        op.trim(),
                        repl.trim()
                    ),
                    "Add tests where only one side of the compound boolean condition holds."
                        .to_string(),
                );
            }
        }

        // --- Category A3: Boolean Return Flip ---
        match lang {
            Language::Python => {
                if trimmed == "return True" {
                    if let Some(pos) = line_no_nl.rfind("True") {
                        push_poison(
                            PoisonCategory::BooleanFlip,
                            pos,
                            pos + 4,
                            "False".to_string(),
                            "Boolean return flip: `return True` -> `return False`".to_string(),
                            "Assert exact boolean return value (not merely truthiness)."
                                .to_string(),
                        );
                    }
                } else if trimmed == "return False" {
                    if let Some(pos) = line_no_nl.rfind("False") {
                        push_poison(
                            PoisonCategory::BooleanFlip,
                            pos,
                            pos + 5,
                            "True".to_string(),
                            "Boolean return flip: `return False` -> `return True` (fail-open check)".to_string(),
                            "Assert negative path explicitly returns `False`.".to_string(),
                        );
                    }
                }
            }
            Language::TypeScript | Language::JavaScript => {
                if trimmed == "return true;" || trimmed == "return true" {
                    if let Some(pos) = line_no_nl.rfind("true") {
                        push_poison(
                            PoisonCategory::BooleanFlip,
                            pos,
                            pos + 4,
                            "false".to_string(),
                            "Boolean return flip: `return true` -> `return false`".to_string(),
                            "Assert exact boolean return value.".to_string(),
                        );
                    }
                } else if trimmed == "return false;" || trimmed == "return false" {
                    if let Some(pos) = line_no_nl.rfind("false") {
                        push_poison(
                            PoisonCategory::BooleanFlip,
                            pos,
                            pos + 5,
                            "true".to_string(),
                            "Boolean return flip: `return false` -> `return true` (fail-open check)".to_string(),
                            "Add negative test asserting rejection returns `false`.".to_string(),
                        );
                    }
                }
            }
            Language::Rust | Language::Go => {
                if trimmed == "return true;" || trimmed == "return true" || trimmed == "true" {
                    if let Some(pos) = line_no_nl.rfind("true") {
                        push_poison(
                            PoisonCategory::BooleanFlip,
                            pos,
                            pos + 4,
                            "false".to_string(),
                            "Boolean return flip: `true` -> `false`".to_string(),
                            "Assert exact boolean return value.".to_string(),
                        );
                    }
                }
            }
        }

        // --- Category A4: Arithmetic Sign Poison (including Rust tail expressions like `Ok(a - b)`) ---
        let is_math_expr = trimmed.starts_with("return ")
            || trimmed.contains(" = ")
            || (lang == Language::Rust && (trimmed.starts_with("Ok(") || !trimmed.ends_with(';')));
        if is_math_expr {
            for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, " - ") {
                push_poison(
                    PoisonCategory::ArithmeticBoundary,
                    pos,
                    pos + 3,
                    " + ".to_string(),
                    "Arithmetic sign poison: `-` -> `+` (catches debit/credit or offset sign errors)".to_string(),
                    "Assert exact numerical output on non-zero operands.".to_string(),
                );
            }
            if !line_no_nl.contains('"') && !line_no_nl.contains('\'') {
                for pos in find_code_operators_in_line(line_no_nl, line_start_byte, &mask, " + ") {
                    push_poison(
                        PoisonCategory::ArithmeticBoundary,
                        pos,
                        pos + 3,
                        " - ".to_string(),
                        "Arithmetic sign poison: `+` -> `-`".to_string(),
                        "Assert exact arithmetic output on distinct non-zero inputs.".to_string(),
                    );
                }
            }
        }

        line_start_byte += raw_line.len();
    }

    // Merge real tree-sitter AST poisons (handles multi-line expressions, generics, and Go accurately),
    // deduplicate overlapping operator spans across line & AST mutators by normalizing
    // `(trimmed_byte_start, trimmed_byte_end, category)` AND `(trimmed_byte_start, trimmed_byte_end, trimmed_replacement)`,
    // and pre-filter syntax-stillborn mutants BEFORE sandbox execution!
    let ast_poisons =
        crate::ast_mutators::generate_ast_poisons(rel_path, source, lang, allowed_lines);
    let mut by_cat_span: std::collections::HashMap<(usize, usize, u8), PoisonMutant> =
        std::collections::HashMap::with_capacity(poisons.len() + ast_poisons.len());
    // Insert line mutators first, then AST mutators (AST spans have exact token bounds, so let AST
    // replace overlapping same-category spans like `" - " -> " + "` with `"-" -> "+"`).
    for (from_ast, m) in poisons
        .into_iter()
        .map(|p| (false, p))
        .chain(ast_poisons.into_iter().map(|p| (true, p)))
    {
        let (ts, te) = trim_span_bounds(source, m.byte_start, m.byte_end);
        let key = (ts, te, m.category.priority_rank());
        if from_ast || !by_cat_span.contains_key(&key) {
            by_cat_span.insert(key, m);
        }
    }

    let mut best_by_repl: std::collections::HashMap<(usize, usize, String), PoisonMutant> =
        std::collections::HashMap::with_capacity(by_cat_span.len());
    for m in by_cat_span.into_values() {
        let (ts, te) = trim_span_bounds(source, m.byte_start, m.byte_end);
        let key = (ts, te, m.poisoned_snippet.trim().to_string());
        match best_by_repl.get(&key) {
            Some(existing) if existing.category.priority_rank() <= m.category.priority_rank() => {}
            _ => {
                best_by_repl.insert(key, m);
            }
        }
    }

    let mut merged: Vec<PoisonMutant> = crate::ast_mutators::filter_syntax_valid_poisons(
        rel_path,
        source,
        lang,
        best_by_repl.into_values().collect(),
    );

    merged.sort_by(|a, b| {
        a.category
            .priority_rank()
            .cmp(&b.category.priority_rank())
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.byte_start.cmp(&b.byte_start))
    });
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_poisons_for_elif_money_gt_rust_tail_expr_and_resets_cfg_test() {
        let py = "\
def check(amount, balance):
    if amount > balance:
        raise ValueError('overdraft')
    elif amount <= 0:
        raise ValueError('bad')
    return balance - amount
";
        let py_poisons = generate_poisons("pay.py", py, Language::Python, None);
        assert!(py_poisons
            .iter()
            .any(|p| p.line == 2 && p.category == PoisonCategory::SleeperFinancialGuard));
        assert!(py_poisons
            .iter()
            .any(|p| p.line == 4 && p.category == PoisonCategory::SleeperFinancialGuard));

        let rs = "\
#[cfg(test)]
mod tests {
    fn dummy() { let _ = 1 + 1; }
}
pub fn debit(balance: i64, amount: i64) -> Result<i64, &'static str> {
    if amount > balance { return Err(\"no\"); }
    Ok(balance - amount)
}
";
        let rs_poisons = generate_poisons("ledger.rs", rs, Language::Rust, None);
        // Must NOT mutate inside cfg(test) (line 3), MUST mutate production code AFTER cfg(test) (lines 6-7)!
        assert!(!rs_poisons.iter().any(|p| p.line <= 4));
        assert!(rs_poisons
            .iter()
            .any(|p| p.line == 6 && p.category == PoisonCategory::SleeperFinancialGuard));
        assert!(rs_poisons
            .iter()
            .any(|p| p.line == 7 && p.category == PoisonCategory::ArithmeticBoundary));

        // Plain JS throw must NEVER emit TypeScript `as any`
        let js = "export function f(x) {\n    if (x === null) {\n        throw new Error('null');\n    }\n}\n";
        let js_poisons = generate_poisons("f.js", js, Language::JavaScript, None);
        let sw = js_poisons
            .iter()
            .find(|p| p.category == PoisonCategory::SleeperSwallowError)
            .expect("swallow error generated");
        assert!(!sw.poisoned_snippet.contains("as any"));
        assert!(!sw.poisoned_snippet.contains("as never"));

        // Overlapping operator spans across mutators.rs (`" - "`) and ast_mutators.rs (`"-"`)
        // MUST deduplicate so `Ok(balance - amount)` executes ONCE instead of twice!
        let arith_line7 = rs_poisons
            .iter()
            .filter(|p| p.line == 7 && p.category == PoisonCategory::ArithmeticBoundary)
            .count();
        assert_eq!(
            arith_line7, 1,
            "Ok(balance - amount) must produce 1 deduplicated ArithmeticBoundary mutant, got {arith_line7}"
        );
    }
}
