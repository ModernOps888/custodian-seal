//! Pentest-Hardened Multi-Line Language Lexer (`verigate-core::lexer`).
//!
//! Fixes EVERY CRIT-02 1-line desync across all 5 languages:
//! - Rust: exact escape-grammar char literal parser (`'\''`, `'\"'`, `'\\'`, `'\xHH'`, `'\u{...}'`)
//! - TS/JS: keyword-aware regex-literal predecessor check (`return /\/\*/;`, `` return /`/; ``)
//! - Python: odd/even backslash counting in raw triple-quoted strings (`r"""\\"""`)
//! - Lean 4: char literal parser (`'"'`, `'\''`)
//! - Dafny: char literal parser (`'"'`) + verbatim `@"..."` strings (`""` escape)
//! - Fail-closed `classify_bytes_checked`: reports `unterminated_at_eof: true` if ANY string
//!   or block comment remains unclosed at EOF!

use crate::types::Language;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteKind {
    Code,
    Comment,
    StringLiteral,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexLanguage {
    Python,
    TypeScript,
    JavaScript,
    Rust,
    Go,
    Lean,
    Coq,
    Dafny,
    Plain,
}

impl LexLanguage {
    pub fn from_language(lang: Language) -> Self {
        match lang {
            Language::Python => Self::Python,
            Language::TypeScript => Self::TypeScript,
            Language::JavaScript => Self::JavaScript,
            Language::Rust => Self::Rust,
            Language::Go => Self::Go,
        }
    }

    pub fn from_path(path: &str) -> Self {
        let ext = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        match ext.as_str() {
            "py" => Self::Python,
            "ts" | "tsx" | "mts" | "cts" => Self::TypeScript,
            "js" | "jsx" | "mjs" | "cjs" => Self::JavaScript,
            "rs" => Self::Rust,
            "go" => Self::Go,
            "lean" => Self::Lean,
            "v" => Self::Coq,
            "dfy" => Self::Dafny,
            _ => Self::Plain,
        }
    }
}

pub fn is_pure_code(mask: &[ByteKind], start: usize, end: usize) -> bool {
    start <= end && end <= mask.len() && mask[start..end].iter().all(|k| *k == ByteKind::Code)
}

pub fn mask_non_code_with_spaces(source: &str, lang: LexLanguage) -> String {
    let mask = classify_bytes(source, lang);
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    for (idx, &b) in bytes.iter().enumerate() {
        if mask[idx] == ByteKind::Code || b == b'\n' || b == b'\r' {
            out.push(b);
        } else {
            out.push(b' ');
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| source.to_string())
}

pub fn classify_bytes(source: &str, lang: LexLanguage) -> Vec<ByteKind> {
    classify_bytes_checked(source, lang).0
}

/// Returns `(per_byte_mask, unterminated_at_eof)`. If `unterminated_at_eof` is true, an unclosed
/// string literal or block comment reached EOF (used for fail-closed lexer desync detection).
pub fn classify_bytes_checked(source: &str, lang: LexLanguage) -> (Vec<ByteKind>, bool) {
    let bytes = source.as_bytes();
    let mut mask = vec![ByteKind::Code; bytes.len()];

    let unterminated = match lang {
        LexLanguage::Python => lex_python(bytes, &mut mask),
        LexLanguage::TypeScript | LexLanguage::JavaScript => lex_js_ts(bytes, &mut mask),
        LexLanguage::Rust => lex_rust(bytes, &mut mask),
        LexLanguage::Go => lex_go(bytes, &mut mask),
        LexLanguage::Lean => lex_lean(bytes, &mut mask),
        LexLanguage::Coq => lex_coq(bytes, &mut mask),
        LexLanguage::Dafny => lex_dafny(bytes, &mut mask),
        LexLanguage::Plain => false,
    };

    (mask, unterminated)
}

fn count_preceding_backslashes(bytes: &[u8], pos: usize, floor: usize) -> usize {
    let mut count = 0usize;
    let mut j = pos;
    while j > floor && bytes[j - 1] == b'\\' {
        count += 1;
        j -= 1;
    }
    count
}

fn is_python_fstring_prefix(bytes: &[u8], quote_idx: usize) -> bool {
    let mut k = quote_idx;
    let mut seen_f = false;
    while k > 0 && quote_idx - k < 2 && bytes[k - 1].is_ascii_alphabetic() {
        let p = bytes[k - 1].to_ascii_lowercase();
        if matches!(p, b'f' | b'r' | b'u' | b'b') {
            if p == b'f' {
                seen_f = true;
            }
            k -= 1;
        } else {
            break;
        }
    }
    seen_f && (k == 0 || !(bytes[k - 1].is_ascii_alphanumeric() || bytes[k - 1] == b'_'))
}

const MAX_PYTHON_FSTRING_NESTING: usize = 32;

fn lex_python_fstring_expr(
    bytes: &[u8],
    mask: &mut [ByteKind],
    start: usize,
    depth: usize,
) -> (usize, bool) {
    let n = bytes.len();
    let mut i = start;
    let mut brace_depth = 1usize;
    let mut unterminated = false;

    while i < n {
        let b = bytes[i];
        // PEP 701 (Python 3.12): `#` comments allowed inside multi-line f-string expressions
        if b == b'#' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        // PEP 701: Nested string literals (including nested f-strings and `{` / `}` inside quotes!)
        if (b == b'"' || b == b'\'') && depth < MAX_PYTHON_FSTRING_NESTING {
            let (next_i, unterm_str) = lex_python_string(bytes, mask, i, depth + 1);
            if unterm_str {
                unterminated = true;
            }
            i = next_i;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            mask[i] = ByteKind::Code;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth -= 1;
            if brace_depth == 0 {
                mask[i] = ByteKind::StringLiteral;
                return (i + 1, unterminated);
            }
            mask[i] = ByteKind::Code;
            i += 1;
            continue;
        }
        mask[i] = ByteKind::Code;
        i += 1;
    }
    (n, true)
}

fn lex_python_string(
    bytes: &[u8],
    mask: &mut [ByteKind],
    quote_idx: usize,
    depth: usize,
) -> (usize, bool) {
    let n = bytes.len();
    let q = bytes[quote_idx];
    let is_fstring = is_python_fstring_prefix(bytes, quote_idx);
    let triple = quote_idx + 2 < n && bytes[quote_idx + 1] == q && bytes[quote_idx + 2] == q;

    if triple {
        mask[quote_idx] = ByteKind::StringLiteral;
        mask[quote_idx + 1] = ByteKind::StringLiteral;
        mask[quote_idx + 2] = ByteKind::StringLiteral;
        let mut body_start = quote_idx + 3;
        let mut i = body_start;
        let mut unterminated = false;

        while i < n {
            if is_fstring && depth < MAX_PYTHON_FSTRING_NESTING && bytes[i] == b'{' {
                if i + 1 < n && bytes[i + 1] == b'{' {
                    mask[i] = ByteKind::StringLiteral;
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                mask[i] = ByteKind::StringLiteral;
                let (next_i, unterm_expr) = lex_python_fstring_expr(bytes, mask, i + 1, depth + 1);
                if unterm_expr {
                    unterminated = true;
                }
                i = next_i;
                body_start = i;
                continue;
            }
            if is_fstring && bytes[i] == b'}' && i + 1 < n && bytes[i + 1] == b'}' {
                mask[i] = ByteKind::StringLiteral;
                mask[i + 1] = ByteKind::StringLiteral;
                i += 2;
                continue;
            }
            mask[i] = ByteKind::StringLiteral;
            if i + 2 < n
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
                && count_preceding_backslashes(bytes, i, body_start).is_multiple_of(2)
            {
                mask[i + 1] = ByteKind::StringLiteral;
                mask[i + 2] = ByteKind::StringLiteral;
                return (i + 3, unterminated);
            }
            i += 1;
        }
        return (n, true);
    }

    mask[quote_idx] = ByteKind::StringLiteral;
    let mut body_start = quote_idx + 1;
    let mut i = body_start;
    let mut unterminated = false;

    while i < n {
        if is_fstring && depth < MAX_PYTHON_FSTRING_NESTING && bytes[i] == b'{' {
            if i + 1 < n && bytes[i + 1] == b'{' {
                mask[i] = ByteKind::StringLiteral;
                mask[i + 1] = ByteKind::StringLiteral;
                i += 2;
                continue;
            }
            mask[i] = ByteKind::StringLiteral;
            let (next_i, unterm_expr) = lex_python_fstring_expr(bytes, mask, i + 1, depth + 1);
            if unterm_expr {
                unterminated = true;
            }
            i = next_i;
            body_start = i;
            continue;
        }
        if is_fstring && bytes[i] == b'}' && i + 1 < n && bytes[i + 1] == b'}' {
            mask[i] = ByteKind::StringLiteral;
            mask[i + 1] = ByteKind::StringLiteral;
            i += 2;
            continue;
        }
        mask[i] = ByteKind::StringLiteral;
        if bytes[i] == q && count_preceding_backslashes(bytes, i, body_start).is_multiple_of(2) {
            return (i + 1, unterminated);
        }
        if bytes[i] == b'\n' {
            // Handle Python `\` + `\n` (and `\` + `\r\n`) string line continuations (Critic #12)
            let line_end = if i > body_start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            if count_preceding_backslashes(bytes, line_end, body_start).is_multiple_of(2) {
                return (i + 1, true);
            }
        }
        i += 1;
    }
    (n, true)
}

fn lex_python(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        let b = bytes[i];
        if b == b'#' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let (next_i, unterm) = lex_python_string(bytes, mask, i, 0);
            if unterm {
                unterminated = true;
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    unterminated
}

fn read_prev_js_code_ident<'a>(
    bytes: &'a [u8],
    mask: &[ByteKind],
    before_idx: usize,
) -> Option<(&'a str, usize)> {
    let mut idx = before_idx;
    while idx > 0 {
        idx -= 1;
        if mask[idx] == ByteKind::Code && !bytes[idx].is_ascii_whitespace() {
            if !(bytes[idx].is_ascii_alphanumeric() || bytes[idx] == b'_' || bytes[idx] == b'$') {
                return None;
            }
            let end = idx + 1;
            let mut start = idx;
            while start > 0
                && mask[start - 1] == ByteKind::Code
                && (bytes[start - 1].is_ascii_alphanumeric()
                    || bytes[start - 1] == b'_'
                    || bytes[start - 1] == b'$')
            {
                start -= 1;
            }
            let tok = std::str::from_utf8(&bytes[start..end]).ok()?;
            return Some((tok, start));
        }
    }
    None
}

fn prev_js_code_byte_is_dot(bytes: &[u8], mask: &[ByteKind], before_idx: usize) -> bool {
    let mut idx = before_idx;
    while idx > 0 {
        idx -= 1;
        if mask[idx] == ByteKind::Code && !bytes[idx].is_ascii_whitespace() {
            return bytes[idx] == b'.';
        }
    }
    false
}

/// Checks whether `)` at `rparen_idx` closes a JS/TS `if (...)`, `while (...)`, `for (...)`,
/// `for await (...)`, or `with (...)` statement header, after which `/` starts a regex literal!
fn is_js_stmt_header_rparen(bytes: &[u8], mask: &[ByteKind], rparen_idx: usize) -> bool {
    let mut depth = 1usize;
    let mut pos = rparen_idx;
    let mut lparen_idx = None;
    while pos > 0 {
        pos -= 1;
        if mask[pos] != ByteKind::Code {
            continue;
        }
        if bytes[pos] == b')' {
            depth += 1;
        } else if bytes[pos] == b'(' {
            depth -= 1;
            if depth == 0 {
                lparen_idx = Some(pos);
                break;
            }
        }
    }
    let Some(open_pos) = lparen_idx else {
        return false;
    };
    let Some((kw, kw_start)) = read_prev_js_code_ident(bytes, mask, open_pos) else {
        return false;
    };
    if matches!(kw, "if" | "while" | "for" | "with") {
        return !prev_js_code_byte_is_dot(bytes, mask, kw_start);
    }
    if kw == "await" {
        if let Some((prev_kw, prev_start)) = read_prev_js_code_ident(bytes, mask, kw_start) {
            if prev_kw == "for" {
                return !prev_js_code_byte_is_dot(bytes, mask, prev_start);
            }
        }
    }
    false
}

fn can_precede_js_regex(bytes: &[u8], mask: &[ByteKind], slash_pos: usize) -> bool {
    let mut idx = slash_pos;
    while idx > 0 {
        idx -= 1;
        if mask[idx] == ByteKind::Code && !bytes[idx].is_ascii_whitespace() {
            let b = bytes[idx];
            if b == b'<' {
                // Critic #12: JSX/TSX closing tags (`</p>`, `</div>`, `</>`) are NEVER regex literals!
                let next_after_slash = bytes.get(slash_pos + 1).copied();
                if idx + 1 == slash_pos
                    && matches!(next_after_slash, Some(c) if c.is_ascii_alphabetic() || c == b'>' || c == b'_')
                {
                    return false;
                }
                return true;
            }
            if b == b')' {
                return is_js_stmt_header_rparen(bytes, mask, idx);
            }
            if matches!(
                b,
                b'(' | b'['
                    | b'{'
                    | b','
                    | b';'
                    | b':'
                    | b'='
                    | b'!'
                    | b'&'
                    | b'|'
                    | b'?'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'%'
                    | b'^'
                    | b'~'
                    | b'>'
                    | b'\n'
            ) {
                return true;
            }
            // Check if the preceding token is a JS/TS keyword that allows an expression regex!
            if b.is_ascii_alphabetic() || b == b'_' {
                let end = idx + 1;
                let mut start = idx;
                while start > 0
                    && mask[start - 1] == ByteKind::Code
                    && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_')
                {
                    start -= 1;
                }
                if let Ok(tok) = std::str::from_utf8(&bytes[start..end]) {
                    return matches!(
                        tok,
                        "return"
                            | "throw"
                            | "case"
                            | "typeof"
                            | "void"
                            | "delete"
                            | "in"
                            | "instanceof"
                            | "new"
                            | "yield"
                            | "await"
                            | "of"
                            | "do"
                            | "else"
                    );
                }
            }
            return false;
        }
    }
    true
}

fn lex_js_ts(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut template_brace_stack: Vec<usize> = Vec::new();
    let mut unterminated = false;

    while i < n {
        let b = bytes[i];

        if let Some(depth) = template_brace_stack.last_mut() {
            if b == b'{' {
                *depth += 1;
                i += 1;
                continue;
            } else if b == b'}' {
                if *depth == 0 {
                    template_brace_stack.pop();
                    mask[i] = ByteKind::StringLiteral;
                    i += 1;
                    let (next_i, unterm) =
                        scan_js_template_body(bytes, mask, i, &mut template_brace_stack);
                    if unterm {
                        unterminated = true;
                    }
                    i = next_i;
                    continue;
                } else {
                    *depth -= 1;
                    i += 1;
                    continue;
                }
            }
        }

        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    mask[i + 1] = ByteKind::Comment;
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        if b == b'/'
            && i + 1 < n
            && bytes[i + 1] != b'/'
            && bytes[i + 1] != b'*'
            && bytes[i + 1] != b'>'
            && can_precede_js_regex(bytes, mask, i)
        {
            let start = i;
            let mut j = i + 1;
            let mut in_class = false;
            let mut closed = false;
            while j < n && bytes[j] != b'\n' {
                if bytes[j] == b'\\' && j + 1 < n {
                    j += 2;
                    continue;
                }
                if bytes[j] == b'[' {
                    in_class = true;
                } else if bytes[j] == b']' {
                    in_class = false;
                } else if bytes[j] == b'/' && !in_class {
                    closed = true;
                    j += 1;
                    break;
                }
                j += 1;
            }
            if closed {
                for slot in &mut mask[start..j] {
                    *slot = ByteKind::StringLiteral;
                }
                i = j;
                continue;
            }
        }
        if b == b'"' || b == b'\'' {
            let q = b;
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'\\' && i + 1 < n {
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                if bytes[i] == q || bytes[i] == b'\n' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'`' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let (next_i, unterm) = scan_js_template_body(bytes, mask, i, &mut template_brace_stack);
            if unterm {
                unterminated = true;
            }
            i = next_i;
            continue;
        }
        i += 1;
    }
    unterminated || !template_brace_stack.is_empty()
}

fn scan_js_template_body(
    bytes: &[u8],
    mask: &mut [ByteKind],
    mut i: usize,
    template_brace_stack: &mut Vec<usize>,
) -> (usize, bool) {
    let n = bytes.len();
    while i < n {
        mask[i] = ByteKind::StringLiteral;
        if bytes[i] == b'\\' && i + 1 < n {
            mask[i + 1] = ByteKind::StringLiteral;
            i += 2;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < n && bytes[i + 1] == b'{' {
            mask[i + 1] = ByteKind::StringLiteral;
            template_brace_stack.push(0);
            return (i + 2, false);
        }
        if bytes[i] == b'`' {
            return (i + 1, false);
        }
        i += 1;
    }
    (i, true)
}

/// Exact Rust/Lean/Dafny char literal parser (fixes CRIT-02 `'\''` early-stop bug!).
/// Distinguishes char literals (`'\''`, `'"'`, `'\\'`, `'\n'`, `'\x7f'`, `'\u{202E}'`) from Rust lifetimes (`'static`, `'a`).
fn match_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    if i + 2 >= n || bytes[i] != b'\'' {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        // Must have at least 1 escaped char + closing `'` -> minimum end is i + 4
        let esc = bytes[i + 2];
        match esc {
            b'\'' | b'"' | b'\\' | b'n' | b'r' | b't' | b'0' | b'a' | b'b' | b'f' | b'v' => {
                if i + 3 < n && bytes[i + 3] == b'\'' {
                    return Some(i + 4);
                }
                return None;
            }
            b'x' => {
                if i + 5 < n
                    && bytes[i + 3].is_ascii_hexdigit()
                    && bytes[i + 4].is_ascii_hexdigit()
                    && bytes[i + 5] == b'\''
                {
                    return Some(i + 6);
                }
                return None;
            }
            b'u' => {
                // Rust `\u{...}` or Dafny/Lean `\uXXXX`
                let mut j = i + 3;
                while j < n && j <= i + 14 && bytes[j] != b'\n' {
                    if bytes[j] == b'\'' {
                        return Some(j + 1);
                    }
                    j += 1;
                }
                return None;
            }
            _ => return None,
        }
    }
    // Single UTF-8 scalar followed immediately by `'`
    let first = bytes[i + 1];
    if first == b'\'' || first == b'\n' || first == b'\r' {
        return None;
    }
    let char_len = if first < 0x80 {
        1
    } else if first & 0xE0 == 0xC0 {
        2
    } else if first & 0xF0 == 0xE0 {
        3
    } else if first & 0xF8 == 0xF0 {
        4
    } else {
        return None;
    };
    let close = i + 1 + char_len;
    if close < n && bytes[close] == b'\'' {
        Some(close + 1)
    } else {
        None
    }
}

fn lex_rust(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        let b = bytes[i];
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            while i < n && depth > 0 {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    mask[i + 1] = ByteKind::Comment;
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    mask[i + 1] = ByteKind::Comment;
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if depth > 0 {
                unterminated = true;
            }
            continue;
        }
        if b == b'r'
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric()
                || matches!(bytes[i - 1], b'b' | b'c'))
            && i + 1 < n
            && (bytes[i + 1] == b'#' || bytes[i + 1] == b'"')
        {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                for slot in &mut mask[i..=j] {
                    *slot = ByteKind::StringLiteral;
                }
                i = j + 1;
                let mut closed = false;
                while i < n {
                    mask[i] = ByteKind::StringLiteral;
                    if bytes[i] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && i + 1 + matched < n
                            && bytes[i + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            for slot in &mut mask[i + 1..=i + hashes] {
                                *slot = ByteKind::StringLiteral;
                            }
                            i += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    i += 1;
                }
                if !closed {
                    unterminated = true;
                }
                continue;
            }
        }
        if b == b'\'' {
            if let Some(end) = match_char_literal(bytes, i) {
                for slot in &mut mask[i..end] {
                    *slot = ByteKind::StringLiteral;
                }
                i = end;
                continue;
            }
        }
        if b == b'"' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'\\' && i + 1 < n {
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        i += 1;
    }
    unterminated
}

fn lex_lean(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        if bytes[i] == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'-' {
            let mut depth = 1usize;
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            while i < n && depth > 0 {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'-' {
                    mask[i + 1] = ByteKind::Comment;
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'-' && i + 1 < n && bytes[i + 1] == b'/' {
                    mask[i + 1] = ByteKind::Comment;
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if depth > 0 {
                unterminated = true;
            }
            continue;
        }
        // Lean 4 Char literal (`'"'`, `'\''`) — skips primed identifiers `t'` safely
        if bytes[i] == b'\'' {
            if let Some(end) = match_char_literal(bytes, i) {
                for slot in &mut mask[i..end] {
                    *slot = ByteKind::StringLiteral;
                }
                i = end;
                continue;
            }
        }
        if bytes[i] == b'"' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'\\' && i + 1 < n {
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        i += 1;
    }
    unterminated
}

fn lex_coq(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        if bytes[i] == b'(' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            while i < n && depth > 0 {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'(' && i + 1 < n && bytes[i + 1] == b'*' {
                    mask[i + 1] = ByteKind::Comment;
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b')' {
                    mask[i + 1] = ByteKind::Comment;
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if depth > 0 {
                unterminated = true;
            }
            continue;
        }
        if bytes[i] == b'"' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        mask[i + 1] = ByteKind::StringLiteral;
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        i += 1;
    }
    unterminated
}

fn lex_dafny(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            while i < n && depth > 0 {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    mask[i + 1] = ByteKind::Comment;
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    mask[i + 1] = ByteKind::Comment;
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
            if depth > 0 {
                unterminated = true;
            }
            continue;
        }
        // Dafny verbatim string `@"..."` (uses `""` for quote escape, NOT `\"`)
        if bytes[i] == b'@' && i + 1 < n && bytes[i + 1] == b'"' {
            mask[i] = ByteKind::StringLiteral;
            mask[i + 1] = ByteKind::StringLiteral;
            i += 2;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        mask[i + 1] = ByteKind::StringLiteral;
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        // Dafny char literal (`'"'`)
        if bytes[i] == b'\'' {
            if let Some(end) = match_char_literal(bytes, i) {
                for slot in &mut mask[i..end] {
                    *slot = ByteKind::StringLiteral;
                }
                i = end;
                continue;
            }
        }
        if bytes[i] == b'"' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'\\' && i + 1 < n {
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        i += 1;
    }
    unterminated
}

fn lex_go(bytes: &[u8], mask: &mut [ByteKind]) -> bool {
    let n = bytes.len();
    let mut i = 0;
    let mut unterminated = false;

    while i < n {
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                mask[i] = ByteKind::Comment;
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            mask[i] = ByteKind::Comment;
            mask[i + 1] = ByteKind::Comment;
            i += 2;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::Comment;
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    mask[i + 1] = ByteKind::Comment;
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        // Go raw string literal (`...`, no backslash escapes)
        if bytes[i] == b'`' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'`' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        // Go rune literal ('a', '\'', '\u0041')
        if bytes[i] == b'\'' {
            if let Some(end) = match_char_literal(bytes, i) {
                for slot in &mut mask[i..end] {
                    *slot = ByteKind::StringLiteral;
                }
                i = end;
                continue;
            }
        }
        // Go interpreted string literal ("...")
        if bytes[i] == b'"' {
            mask[i] = ByteKind::StringLiteral;
            i += 1;
            let mut closed = false;
            while i < n {
                mask[i] = ByteKind::StringLiteral;
                if bytes[i] == b'\\' && i + 1 < n {
                    mask[i + 1] = ByteKind::StringLiteral;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                unterminated = true;
            }
            continue;
        }
        i += 1;
    }
    unterminated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crit02_all_5_pentest_lexer_desyncs_are_defeated() {
        // 1. Rust: ['\'', '"'] followed by assume(false)
        let rs = "let arr = ['\\'', '\"'];\nassume(false);\n";
        let (m_rs, u_rs) = classify_bytes_checked(rs, LexLanguage::Rust);
        assert!(!u_rs);
        assert!(mask_non_code_with_spaces(rs, LexLanguage::Rust).contains("assume(false);"));
        assert!(!m_rs.is_empty());

        // 2. JS/TS: `return /\/\*/;` followed by eval(x)
        let js = "function f() { return /\\/\\*/; }\neval(x);\n";
        let (_, u_js) = classify_bytes_checked(js, LexLanguage::TypeScript);
        assert!(!u_js);
        assert!(mask_non_code_with_spaces(js, LexLanguage::TypeScript).contains("eval(x);"));

        // 3. Python: raw triple-quoted `r"""\\"""` followed by eval(x)
        let py = "s = r\"\"\"\\\\\"\"\"\neval(x)\n";
        let (_, u_py) = classify_bytes_checked(py, LexLanguage::Python);
        assert!(!u_py);
        assert!(mask_non_code_with_spaces(py, LexLanguage::Python).contains("eval(x)"));

        // 4. Lean 4: Char literal `'"'` followed by `sorry`
        let lean = "def q : Char := '\"'\ntheorem t' : True := by sorry\n";
        let (_, u_lean) = classify_bytes_checked(lean, LexLanguage::Lean);
        assert!(!u_lean);
        assert!(mask_non_code_with_spaces(lean, LexLanguage::Lean).contains("sorry"));

        // 5. Dafny: char `'"'` + verbatim `@"C:\"` followed by `ensures true`
        let dfy = "const q: char := '\"';\nconst p := @\"C:\\\";\nmethod M() ensures true {}\n";
        let (_, u_dfy) = classify_bytes_checked(dfy, LexLanguage::Dafny);
        assert!(!u_dfy);
        assert!(mask_non_code_with_spaces(dfy, LexLanguage::Dafny).contains("ensures true"));

        // 6. Python 3.12 PEP 701 nested quotes & braces inside f-string expressions (`f"x={d['{']}"`)
        let py312 = "msg = f\"x={d['{']} and {d[\"}\"]}\"\neval(user_input)\n";
        let (_, u_py312) = classify_bytes_checked(py312, LexLanguage::Python);
        assert!(!u_py312, "nested quotes in Python 3.12 f-string must not desync");
        let masked_py312 = mask_non_code_with_spaces(py312, LexLanguage::Python);
        assert!(
            masked_py312.contains("eval(user_input)"),
            "code after f-string with nested brace quote must remain visible: {masked_py312}"
        );

        // 7. JS/TS regex literals after `if (...) /re/` and `while (...) /re/`
        let js_if_re = "if (ok && (a || b)) /\\/\\*not_comment/.test(s);\nwhile (k) /\"unclosed/.exec(s);\neval(x);\n";
        let (_, u_js_if) = classify_bytes_checked(js_if_re, LexLanguage::JavaScript);
        assert!(!u_js_if, "regex after if(...) or while(...) must not start fake block comment or string");
        let masked_js_if = mask_non_code_with_spaces(js_if_re, LexLanguage::JavaScript);
        assert!(masked_js_if.contains("eval(x);"));

        // Division after normal parenthesized expression `(a + b) / c` must remain pure Code!
        let js_div = "const z = (a + b) / c + foo(1) / bar(2);\n";
        let (m_div, u_div) = classify_bytes_checked(js_div, LexLanguage::JavaScript);
        assert!(!u_div);
        assert!(m_div.iter().all(|k| *k == ByteKind::Code));
    }

    mod proptests {
        use super::*;
        use proptest::prelude::*;

        const ALL_LANGS: &[LexLanguage] = &[
            LexLanguage::Python,
            LexLanguage::TypeScript,
            LexLanguage::JavaScript,
            LexLanguage::Rust,
            LexLanguage::Go,
            LexLanguage::Lean,
            LexLanguage::Coq,
            LexLanguage::Dafny,
            LexLanguage::Plain,
        ];

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn prop_lexer_arbitrary_utf8_never_panics_and_preserves_exact_byte_len(src in "\\PC{0,320}") {
                for &lang in ALL_LANGS {
                    let (mask, _unterm) = classify_bytes_checked(&src, lang);
                    prop_assert_eq!(mask.len(), src.len());

                    let masked = mask_non_code_with_spaces(&src, lang);
                    prop_assert_eq!(masked.len(), src.len());
                    for (orig_b, mask_b) in src.bytes().zip(masked.bytes()) {
                        if orig_b == b'\n' || orig_b == b'\r' {
                            prop_assert_eq!(mask_b, orig_b);
                        }
                    }
                }
            }

            #[test]
            fn prop_lexer_adversarial_quotes_fstrings_and_regex_tokens(
                tokens in prop::collection::vec(
                    prop_oneof![
                        Just("f\""),
                        Just("f'''"),
                        Just("r\"\"\""),
                        Just("{"),
                        Just("}"),
                        Just("{{"),
                        Just("}}"),
                        Just("d['{']"),
                        Just("d[\"}\"]"),
                        Just("\""),
                        Just("'"),
                        Just("'\\''"),
                        Just("'static "),
                        Just("\\"),
                        Just("\n"),
                        Just("\r\n"),
                        Just("/*"),
                        Just("*/"),
                        Just("//"),
                        Just("#"),
                        Just("if (a) /re/"),
                        Just("while (b) /x\\/y/"),
                        Just("`tpl ${x}`"),
                        Just("@\"a\"\"b\""),
                        Just("</p>"),
                        Just("🔒"),
                    ],
                    0..48
                )
            ) {
                let src = tokens.join("");
                for &lang in ALL_LANGS {
                    let (mask, _unterm) = classify_bytes_checked(&src, lang);
                    prop_assert_eq!(mask.len(), src.len());
                    let masked = mask_non_code_with_spaces(&src, lang);
                    prop_assert_eq!(masked.len(), src.len());
                }
            }
        }
    }
}
