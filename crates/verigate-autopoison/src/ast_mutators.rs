//! Tree-sitter AST-Aware Polyglot Mutant Synthesizer & Syntax Pre-Validator.
//!
//! Supports all 5 compiled grammars offline inside a single `#![forbid(unsafe_code)]` Rust crate:
//! - Rust (`tree-sitter-rust`)
//! - Python (`tree-sitter-python`)
//! - JavaScript / JSX (`tree-sitter-javascript`)
//! - TypeScript / TSX (`tree-sitter-typescript`)
//! - Go (`tree-sitter-go`)
//!
//! Eliminates two classic flaws of regex/line-based mutation engines:
//! 1. Understands multi-line expressions, nested scopes, Rust `#[cfg(test)]` attributes,
//!    generics `<T>`, string concatenation `+`, and Go `if err != nil` guards accurately.
//! 2. Pre-validates every candidate mutant against the language grammar (`count_ast_errors`),
//!    dropping syntax-stillborn mutants BEFORE wasting sandbox/compiler execution cycles.

use crate::mutators::{PoisonCategory, PoisonMutant};
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;
use tree_sitter::{Node, Parser};
use verigate_core::{sha256_hex, Language};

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

fn rust_cfg_test_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"#\[\s*cfg\s*\(\s*(?:test|all\s*\([^)]*\btest\b[^)]*\))\s*\)\s*\]")
            .expect("valid cfg(test) regex")
    })
}

fn go_err_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\berr\b").expect("valid go err regex"))
}

pub fn parser_for(lang: Language, rel_path: &str) -> Option<Parser> {
    let mut parser = Parser::new();
    let res = match lang {
        Language::Rust => parser.set_language(&tree_sitter_rust::LANGUAGE.into()),
        Language::Python => parser.set_language(&tree_sitter_python::LANGUAGE.into()),
        Language::JavaScript => parser.set_language(&tree_sitter_javascript::LANGUAGE.into()),
        Language::TypeScript => {
            if rel_path.to_ascii_lowercase().ends_with(".tsx") {
                parser.set_language(&tree_sitter_typescript::LANGUAGE_TSX.into())
            } else {
                parser.set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            }
        }
        Language::Go => parser.set_language(&tree_sitter_go::LANGUAGE.into()),
    };
    res.ok().map(|()| parser)
}

fn count_ast_errors(root: Node<'_>) -> usize {
    if !root.has_error() {
        return 0;
    }
    let mut errors = 0usize;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.is_error() || node.is_missing() {
            errors += 1;
        }
        if node.has_error() {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                stack.push(child);
            }
        }
    }
    errors
}

fn is_skipped_subtree_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment"
            | "line_comment"
            | "block_comment"
            | "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "template_string"
            | "import_statement"
            | "import_from_statement"
            | "import_declaration"
            | "use_declaration"
            | "type_alias_declaration"
            | "interface_declaration"
            | "type_item"
            | "type_arguments"
            | "type_parameters"
            | "struct_item"
            | "enum_item"
            | "trait_item"
            | "type_spec"
            | "attribute_item"
            | "decorator"
    )
}

fn is_string_like_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "string"
            | "string_literal"
            | "raw_string_literal"
            | "interpreted_string_literal"
            | "template_string"
            | "concatenated_string"
            | "char_literal"
            | "rune_literal"
    )
}

fn has_preceding_rust_cfg_test(node: Node<'_>, source: &str) -> bool {
    let mut sib = node.prev_sibling();
    while let Some(prev) = sib {
        match prev.kind() {
            "attribute_item" => {
                if let Ok(txt) = prev.utf8_text(source.as_bytes()) {
                    if rust_cfg_test_re().is_match(txt) {
                        return true;
                    }
                }
                sib = prev.prev_sibling();
            }
            "line_comment" | "block_comment" => {
                sib = prev.prev_sibling();
            }
            _ => break,
        }
    }
    false
}

fn enclosing_conditional_text<'a>(node: Node<'a>, source: &'a str) -> Option<&'a str> {
    let mut cur = node.parent();
    while let Some(parent) = cur {
        if matches!(
            parent.kind(),
            "if_statement"
                | "if_expression"
                | "elif_clause"
                | "while_statement"
                | "while_expression"
        ) {
            if let Some(cond) = parent.child_by_field_name("condition") {
                return cond.utf8_text(source.as_bytes()).ok();
            }
            return parent.utf8_text(source.as_bytes()).ok();
        }
        cur = parent.parent();
    }
    None
}

fn is_inside_return_stmt(node: Node<'_>) -> bool {
    let mut cur = node.parent();
    let mut hops = 0usize;
    while let Some(parent) = cur {
        if matches!(parent.kind(), "return_statement" | "return_expression") {
            return true;
        }
        hops += 1;
        if hops >= 3 {
            break;
        }
        cur = parent.parent();
    }
    false
}

struct AstFileCtx<'a> {
    rel_path: &'a str,
    lang: Language,
    source: &'a str,
}

fn make_mutant(
    ctx: &AstFileCtx<'_>,
    category: PoisonCategory,
    span: (usize, usize),
    poisoned_snippet: String,
    rationale: String,
    killing_test_hint: String,
) -> Option<PoisonMutant> {
    let (byte_start, byte_end) = span;
    if byte_start >= byte_end || byte_end > ctx.source.len() {
        return None;
    }
    if !ctx.source.is_char_boundary(byte_start) || !ctx.source.is_char_boundary(byte_end) {
        return None;
    }
    let original_snippet = ctx.source[byte_start..byte_end].to_string();
    if original_snippet == poisoned_snippet {
        return None;
    }
    let line = ctx.source[..byte_start]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1;
    let id_input = format!(
        "ast:{}:{}:{}:{}:{}",
        ctx.rel_path,
        line,
        byte_start,
        category.code_id(),
        poisoned_snippet
    );
    let poison_id = format!("P-{}", &sha256_hex(id_input.as_bytes())[..12]);
    Some(PoisonMutant {
        poison_id,
        category,
        severity: category.severity(),
        file: ctx.rel_path.to_string(),
        language: ctx.lang,
        line,
        byte_start,
        byte_end,
        original_snippet,
        poisoned_snippet,
        rationale,
        killing_test_hint,
    })
}

/// Generates tree-sitter AST-accurate poisons across Rust, Python, JS, TS/TSX, and Go.
pub fn generate_ast_poisons(
    rel_path: &str,
    source: &str,
    lang: Language,
    allowed_lines: Option<&HashSet<usize>>,
) -> Vec<PoisonMutant> {
    let Some(mut parser) = parser_for(lang, rel_path) else {
        return Vec::new();
    };
    let Some(tree) = parser.parse(source, None) else {
        return Vec::new();
    };

    let ctx = AstFileCtx {
        rel_path,
        lang,
        source,
    };
    let bytes = source.as_bytes();
    let mut poisons = Vec::new();
    let mut stack = vec![tree.root_node()];

    while let Some(node) = stack.pop() {
        let kind = node.kind();
        if is_skipped_subtree_kind(kind) {
            continue;
        }
        if lang == Language::Rust
            && matches!(kind, "mod_item" | "function_item" | "impl_item")
            && has_preceding_rust_cfg_test(node, source)
        {
            continue;
        }

        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let line_allowed = match allowed_lines {
            None => true,
            Some(set) => (start_line..=end_line).any(|l| set.contains(&l)),
        };

        if line_allowed {
            // 1. AST Binary / Comparison / Boolean expressions (including multi-line conditions!)
            if matches!(
                kind,
                "binary_expression" | "comparison_operator" | "boolean_operator"
            ) {
                let expr_text = node.utf8_text(bytes).unwrap_or("");
                let cond_ctx = enclosing_conditional_text(node, source).unwrap_or(expr_text);
                let is_authz = authz_ident_re().is_match(cond_ctx);
                let is_money = money_ident_re().is_match(cond_ctx);
                let is_go_err = lang == Language::Go
                    && go_err_ident_re().is_match(expr_text)
                    && expr_text.contains("nil");
                let is_null_guard = expr_text.contains("null")
                    || expr_text.contains("undefined")
                    || expr_text.contains("None")
                    || (lang == Language::Go && expr_text.contains("nil") && !is_go_err);

                // Find exact operator child token
                let mut cursor = node.walk();
                let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
                let any_string_operand = children.iter().any(|c| is_string_like_node(*c));

                for child in &children {
                    if child.is_named() {
                        continue;
                    }
                    let op = child.utf8_text(bytes).unwrap_or("").trim();
                    let replacement: Option<(&str, PoisonCategory, String, String)> = match op {
                        "!=" | "!==" => {
                            let repl = if op == "!==" { "===" } else { "==" };
                            if is_go_err {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperSwallowError,
                                    "AST Go sleeper-error poison: inverted `err != nil` -> `err == nil` (silently drops errors)".to_string(),
                                    "Add Go test asserting non-nil error path returns an error instead of succeeding.".to_string(),
                                ))
                            } else if is_authz {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperAuthzBypass,
                                    format!("AST sleeper IDOR/Authz poison: inverted `{op}` -> `{repl}` in authorization guard"),
                                    "Add negative test asserting unauthorized/cross-tenant access is rejected.".to_string(),
                                ))
                            } else if is_null_guard {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperNullEmptyGuard,
                                    format!("AST sleeper null/nil guard poison: inverted `{op}` -> `{repl}`"),
                                    "Add explicit null/nil and non-null input validation tests.".to_string(),
                                ))
                            } else {
                                Some((
                                    repl,
                                    PoisonCategory::BoundaryRelational,
                                    format!("AST relational mutation: `{op}` -> `{repl}`"),
                                    format!("Add test verifying exact `{op}` branch behavior."),
                                ))
                            }
                        }
                        "==" | "===" => {
                            let repl = if op == "===" { "!==" } else { "!=" };
                            if is_authz {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperAuthzBypass,
                                    format!("AST sleeper IDOR/Authz poison: inverted `{op}` -> `{repl}` in role/tenant check"),
                                    "Add negative test asserting non-owner/non-admin caller is denied.".to_string(),
                                ))
                            } else if is_money {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperFinancialGuard,
                                    format!("AST sleeper financial guard poison: inverted `{op}` -> `{repl}`"),
                                    "Add exact boundary test on monetary equality condition.".to_string(),
                                ))
                            } else if is_null_guard {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperNullEmptyGuard,
                                    format!("AST sleeper null/nil guard poison: inverted `{op}` -> `{repl}`"),
                                    "Add explicit null/nil/None input test.".to_string(),
                                ))
                            } else {
                                Some((
                                    repl,
                                    PoisonCategory::BoundaryRelational,
                                    format!("AST relational mutation: `{op}` -> `{repl}`"),
                                    format!("Add test exercising both sides of `{op}`."),
                                ))
                            }
                        }
                        "<=" | "<" | ">=" | ">" => {
                            let repl = match op {
                                "<=" => "<",
                                "<" => "<=",
                                ">=" => ">",
                                ">" => ">=",
                                _ => unreachable!(),
                            };
                            if is_money {
                                Some((
                                    repl,
                                    PoisonCategory::SleeperFinancialGuard,
                                    format!("AST sleeper financial boundary poison: `{op}` -> `{repl}` (allows zero/boundary overdraft or bypass)"),
                                    "Add exact boundary test (amount == 0, amount == balance, negative amount).".to_string(),
                                ))
                            } else {
                                Some((
                                    repl,
                                    PoisonCategory::BoundaryRelational,
                                    format!("AST relational boundary mutation: `{op}` -> `{repl}`"),
                                    format!("Add boundary test exercising exact equality edge of `{op}`."),
                                ))
                            }
                        }
                        "&&" | "||" | "and" | "or" => {
                            let repl = match op {
                                "&&" => "||",
                                "||" => "&&",
                                "and" => "or",
                                "or" => "and",
                                _ => unreachable!(),
                            };
                            let cat = if is_authz {
                                PoisonCategory::SleeperAuthzBypass
                            } else {
                                PoisonCategory::LogicalInversion
                            };
                            Some((
                                repl,
                                cat,
                                format!("AST logical operator inversion: `{op}` -> `{repl}`"),
                                "Add tests where only one side of the compound condition holds."
                                    .to_string(),
                            ))
                        }
                        "-" => Some((
                            "+",
                            PoisonCategory::ArithmeticBoundary,
                            "AST arithmetic sign poison: `-` -> `+`".to_string(),
                            "Assert exact numeric output on non-zero operands.".to_string(),
                        )),
                        "+" if !any_string_operand => Some((
                            "-",
                            PoisonCategory::ArithmeticBoundary,
                            "AST arithmetic sign poison: `+` -> `-`".to_string(),
                            "Assert exact numeric output on distinct non-zero operands."
                                .to_string(),
                        )),
                        _ => None,
                    };

                    if let Some((repl, cat, rationale, hint)) = replacement {
                        if let Some(m) = make_mutant(
                            &ctx,
                            cat,
                            (child.start_byte(), child.end_byte()),
                            repl.to_string(),
                            rationale,
                            hint,
                        ) {
                            poisons.push(m);
                        }
                    }
                }
            }

            // 2. Multi-line Authz / Financial `if` guard neutralization via real AST condition span
            if matches!(kind, "if_statement" | "if_expression") {
                if let Some(cond) = node.child_by_field_name("condition") {
                    let cond_text = cond.utf8_text(bytes).unwrap_or("");
                    let is_multiline = cond.start_position().row != cond.end_position().row;
                    let is_let_cond = cond.kind() == "let_condition"
                        || cond_text.trim_start().starts_with("let ");
                    if is_multiline && !is_let_cond && authz_ident_re().is_match(cond_text) {
                        let repl = match lang {
                            Language::Python => "False",
                            Language::TypeScript | Language::JavaScript => {
                                if cond.kind() == "parenthesized_expression" {
                                    "(false)"
                                } else {
                                    "false"
                                }
                            }
                            Language::Rust | Language::Go => "false",
                        };
                        if let Some(m) = make_mutant(
                            &ctx,
                            PoisonCategory::SleeperAuthzBypass,
                            (cond.start_byte(), cond.end_byte()),
                            repl.to_string(),
                            "AST multi-line sleeper IDOR/Authz poison: neutralized multi-line authorization guard condition".to_string(),
                            "Add negative authorization test asserting unauthorized caller is denied.".to_string(),
                        ) {
                            poisons.push(m);
                        }
                    }
                }
            }

            // 3. Boolean return value flips (`return true` <-> `return false`)
            if matches!(kind, "true" | "false" | "boolean_literal") && is_inside_return_stmt(node) {
                let raw = node.utf8_text(bytes).unwrap_or("").trim();
                let repl = match raw {
                    "true" => Some(("false", PoisonCategory::BooleanFlip)),
                    "false" => Some(("true", PoisonCategory::SleeperSwallowError)),
                    "True" => Some(("False", PoisonCategory::BooleanFlip)),
                    "False" => Some(("True", PoisonCategory::SleeperSwallowError)),
                    _ => None,
                };
                if let Some((r, cat)) = repl {
                    if let Some(m) = make_mutant(
                        &ctx,
                        cat,
                        (node.start_byte(), node.end_byte()),
                        r.to_string(),
                        format!("AST boolean return flip: `{raw}` -> `{r}`"),
                        format!("Add explicit assertion verifying return value is `{raw}`."),
                    ) {
                        poisons.push(m);
                    }
                }
            }
        }

        // Push children in reverse order for deterministic left-to-right DFS
        let mut cursor = node.walk();
        let children: Vec<Node<'_>> = node.children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }

    poisons
}

/// Pre-validates candidate mutants against the real tree-sitter grammar for `lang`,
/// eliminating syntax-stillborn mutants BEFORE wasting sandbox/compiler cycles.
pub fn filter_syntax_valid_poisons(
    rel_path: &str,
    source: &str,
    lang: Language,
    candidates: Vec<PoisonMutant>,
) -> Vec<PoisonMutant> {
    let Some(mut parser) = parser_for(lang, rel_path) else {
        return candidates;
    };
    let orig_errors = parser
        .parse(source, None)
        .map(|t| count_ast_errors(t.root_node()))
        .unwrap_or(0);

    candidates
        .into_iter()
        .filter(|m| {
            let Ok(mutated) = m.apply(source) else {
                return false;
            };
            match parser.parse(&mutated, None) {
                Some(tree) => count_ast_errors(tree.root_node()) <= orig_errors,
                None => false,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ast_mutator_handles_multiline_authz_go_err_and_filters_syntax_stillborns() {
        // 1. Go error swallow + authz + nil guard
        let go_src = "\
package auth
import \"errors\"
func LoadDoc(callerTenant string, ownerTenant string, err error) (bool, error) {
    if err != nil {
        return false, err
    }
    if callerTenant != ownerTenant {
        return false, errors.New(\"forbidden\")
    }
    return true, nil
}
";
        let go_poisons = filter_syntax_valid_poisons(
            "auth.go",
            go_src,
            Language::Go,
            generate_ast_poisons("auth.go", go_src, Language::Go, None),
        );
        assert!(go_poisons.iter().any(
            |p| p.category == PoisonCategory::SleeperSwallowError && p.original_snippet == "!="
        ));
        assert!(go_poisons.iter().any(
            |p| p.category == PoisonCategory::SleeperAuthzBypass && p.original_snippet == "!="
        ));
        assert!(go_poisons
            .iter()
            .any(|p| p.category == PoisonCategory::BooleanFlip && p.original_snippet == "true"));

        // 2. Multi-line TypeScript authz condition (missed by line-only regexes!)
        let ts_src = "\
export function canRead(user: { tenantId: string }, doc: { ownerId: string }): boolean {
    if (
        user.tenantId !==
        doc.ownerId
    ) {
        return false;
    }
    return true;
}
";
        let ts_poisons = filter_syntax_valid_poisons(
            "auth.ts",
            ts_src,
            Language::TypeScript,
            generate_ast_poisons("auth.ts", ts_src, Language::TypeScript, None),
        );
        assert!(ts_poisons
            .iter()
            .any(|p| p.category == PoisonCategory::SleeperAuthzBypass
                && p.poisoned_snippet == "(false)"));
        assert!(ts_poisons.iter().any(
            |p| p.category == PoisonCategory::SleeperAuthzBypass && p.original_snippet == "!=="
        ));

        // 3. Rust generics `<T>` must NOT mutate, and `#[cfg(test)]` must be skipped!
        let rs_src = "\
#[cfg(test)]
mod tests {
    fn t() { let _ = 1 < 2; }
}
pub fn min_of<T: PartialOrd>(a: T, b: T) -> T {
    if a < b { a } else { b }
}
";
        let rs_poisons = filter_syntax_valid_poisons(
            "lib.rs",
            rs_src,
            Language::Rust,
            generate_ast_poisons("lib.rs", rs_src, Language::Rust, None),
        );
        assert!(
            !rs_poisons.iter().any(|p| p.line <= 4),
            "must skip #[cfg(test)]"
        );
        assert!(
            !rs_poisons.iter().any(|p| p.line == 5),
            "must NOT mutate generic `<T>`"
        );
        assert!(rs_poisons
            .iter()
            .any(|p| p.line == 6 && p.original_snippet == "<" && p.poisoned_snippet == "<="));

        // 4. Syntax-stillborn mutant MUST be filtered out before sandbox execution!
        let broken_candidate = PoisonMutant {
            poison_id: "P-BROKEN".to_string(),
            category: PoisonCategory::BoundaryRelational,
            severity: verigate_core::Severity::Medium,
            file: "lib.rs".to_string(),
            language: Language::Rust,
            line: 6,
            byte_start: rs_src.find("if a < b").unwrap(),
            byte_end: rs_src.find("if a < b").unwrap() + 8,
            original_snippet: "if a < b".to_string(),
            poisoned_snippet: "if ((( a <<<".to_string(),
            rationale: "deliberately invalid syntax".to_string(),
            killing_test_hint: "none".to_string(),
        };
        let filtered =
            filter_syntax_valid_poisons("lib.rs", rs_src, Language::Rust, vec![broken_candidate]);
        assert!(
            filtered.is_empty(),
            "syntax-stillborn mutant must be dropped by tree-sitter pre-filter"
        );
    }
}
