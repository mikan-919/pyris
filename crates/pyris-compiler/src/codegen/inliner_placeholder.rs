//! Placeholder encoding/resolution, header coalescing simplification, and AST await inspection
//! helpers shared across the Zero-Context inliner and middleware fusion passes.

use std::collections::HashSet;

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

use crate::trie::TrieParam;

use super::inliner::{InlineResponse, InlinedStep, inline_fast_decode_calls};

const MW_VAR_PLACEHOLDER_PREFIX: &str = "__PYRIS_MW_GET_";
const MW_PARAM_PLACEHOLDER_PREFIX: &str = "__PYRIS_MW_PARAM_";
pub(super) const MW_VALID_PLACEHOLDER_PREFIX: &str = "__PYRIS_MW_VALID_";
pub(super) const MW_VALID_SENTINEL_PREFIX: &str = "\0__pyris_valid_";
pub(super) const MW_ALL_PARAMS_PLACEHOLDER: &str = "__PYRIS_MW_ALL_PARAMS__";
pub(super) const MW_ROUTE_INDEX_PLACEHOLDER: &str = "__PYRIS_MW_ROUTE_IDX__";
pub(super) const MW_ROUTE_INDEX_SENTINEL: &str = "\0__pyris_route_idx";
pub(super) const MW_ROUTE_PATH_PLACEHOLDER: &str = "__PYRIS_MW_ROUTE_PATH__";
pub(super) const MW_ROUTE_PATH_SENTINEL: &str = "\0__pyris_route_path";
pub(super) const MW_BASE_ROUTE_PATH_PLACEHOLDER: &str = "__PYRIS_MW_BASE_ROUTE_PATH__";
pub(super) const MW_BASE_ROUTE_PATH_SENTINEL: &str = "\0__pyris_base_route_path";
pub(super) const MW_BASE_PATH_PLACEHOLDER: &str = "__PYRIS_MW_BASE_PATH__";
pub(super) const MW_BASE_PATH_SENTINEL: &str = "\0__pyris_base_path";
const MW_VAR_PLACEHOLDER_SUFFIX: &str = "__";

pub(super) fn contains_unresolved_mw_route_placeholder(s: &str) -> bool {
    s.contains(MW_ROUTE_PATH_PLACEHOLDER)
        || s.contains(MW_BASE_ROUTE_PATH_PLACEHOLDER)
        || s.contains(MW_BASE_PATH_PLACEHOLDER)
        || s.contains(MW_VALID_PLACEHOLDER_PREFIX)
}

pub(super) fn inline_response_has_unresolved_mw_route_placeholder(res: &InlineResponse) -> bool {
    inline_response_contains_token(res, MW_ROUTE_PATH_PLACEHOLDER)
        || inline_response_contains_token(res, MW_BASE_ROUTE_PATH_PLACEHOLDER)
        || inline_response_contains_token(res, MW_BASE_PATH_PLACEHOLDER)
        || inline_response_contains_token(res, MW_VALID_PLACEHOLDER_PREFIX)
}

pub(super) fn push_mw_route_meta_sentinels(
    promoted_vars: &mut Vec<(String, String)>,
    meta: Option<&(String, String, String)>,
) {
    if let Some((path, _, bp)) = meta {
        promoted_vars.push((MW_ROUTE_PATH_SENTINEL.to_string(), format!("{path:?}")));
        promoted_vars.push((MW_BASE_ROUTE_PATH_SENTINEL.to_string(), format!("{bp:?}")));
        if !bp.contains(':') && !bp.contains('*') {
            promoted_vars.push((MW_BASE_PATH_SENTINEL.to_string(), format!("{bp:?}")));
        }
    }
}

pub(super) fn pop_mw_route_sentinels(promoted_vars: &mut Vec<(String, String)>) {
    promoted_vars.retain(|(k, _)| {
        k != MW_ROUTE_INDEX_SENTINEL
            && k != MW_ROUTE_PATH_SENTINEL
            && k != MW_BASE_ROUTE_PATH_SENTINEL
            && k != MW_BASE_PATH_SENTINEL
    });
}

fn encode_hex_placeholder(prefix: &str, key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(
        prefix.len() + key.len() * 2 + MW_VAR_PLACEHOLDER_SUFFIX.len(),
    );
    out.push_str(prefix);
    for &b in key.as_bytes() {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out.push_str(MW_VAR_PLACEHOLDER_SUFFIX);
    out
}

pub(super) fn encode_mw_var_placeholder(key: &str) -> String {
    encode_hex_placeholder(MW_VAR_PLACEHOLDER_PREFIX, key)
}

pub(super) fn encode_mw_param_placeholder(key: &str) -> String {
    encode_hex_placeholder(MW_PARAM_PLACEHOLDER_PREFIX, key)
}

pub(super) fn encode_mw_valid_placeholder(target: &str) -> String {
    encode_hex_placeholder(MW_VALID_PLACEHOLDER_PREFIX, target)
}

fn decode_hex_key(hex: &str) -> Option<String> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    String::from_utf8(out).ok()
}

pub(super) fn resolve_mw_var_placeholders(
    code: &str,
    promoted_vars: &[(String, String)],
    params: &[TrieParam],
) -> String {
    let mut stage = if !code.contains(MW_VAR_PLACEHOLDER_PREFIX) {
        code.to_string()
    } else {
        let mut out = String::with_capacity(code.len());
        let mut rest = code;
        while let Some(pos) = rest.find(MW_VAR_PLACEHOLDER_PREFIX) {
            out.push_str(&rest[..pos]);
            let after_prefix = &rest[pos + MW_VAR_PLACEHOLDER_PREFIX.len()..];
            if let Some(end) = after_prefix.find(MW_VAR_PLACEHOLDER_SUFFIX) {
                let hex = &after_prefix[..end];
                if let Some(key) = decode_hex_key(hex) {
                    if let Some((_, var_expr)) = promoted_vars.iter().rev().find(|(k, _)| k == &key) {
                        out.push_str(var_expr);
                    } else {
                        out.push_str("undefined");
                    }
                    rest = &after_prefix[end + MW_VAR_PLACEHOLDER_SUFFIX.len()..];
                    continue;
                }
            }
            out.push_str(MW_VAR_PLACEHOLDER_PREFIX);
            rest = after_prefix;
        }
        out.push_str(rest);
        out
    };

    if stage.contains(MW_ALL_PARAMS_PLACEHOLDER) {
        let mut seen = HashSet::<&str>::new();
        let mut fields: Vec<String> = Vec::new();
        for p in params.iter().rev() {
            if seen.insert(p.name.as_str()) {
                let val = if p.safe_raw {
                    p.expr.clone()
                } else {
                    inline_fast_decode_calls(&format!("__pyris_decode({})", p.expr))
                };
                fields.push(format!("{:?}: {val}", p.name));
            }
        }
        fields.reverse();
        let all_obj = format!("({{ {} }})", fields.join(", "));
        stage = stage.replace(MW_ALL_PARAMS_PLACEHOLDER, &all_obj);
    }

    for (ph, sentinel) in [
        (MW_ROUTE_INDEX_PLACEHOLDER, MW_ROUTE_INDEX_SENTINEL),
        (MW_ROUTE_PATH_PLACEHOLDER, MW_ROUTE_PATH_SENTINEL),
        (MW_BASE_ROUTE_PATH_PLACEHOLDER, MW_BASE_ROUTE_PATH_SENTINEL),
        (MW_BASE_PATH_PLACEHOLDER, MW_BASE_PATH_SENTINEL),
    ] {
        if stage.contains(ph) {
            if let Some((_, val_str)) = promoted_vars.iter().rev().find(|(k, _)| k == sentinel) {
                stage = stage.replace(ph, val_str);
            }
        }
    }

    if stage.contains(MW_VALID_PLACEHOLDER_PREFIX) {
        let mut out = String::with_capacity(stage.len());
        let mut rest = stage.as_str();
        while let Some(pos) = rest.find(MW_VALID_PLACEHOLDER_PREFIX) {
            out.push_str(&rest[..pos]);
            let after_prefix = &rest[pos + MW_VALID_PLACEHOLDER_PREFIX.len()..];
            if let Some(end) = after_prefix.find(MW_VAR_PLACEHOLDER_SUFFIX) {
                let hex = &after_prefix[..end];
                if let Some(target) = decode_hex_key(hex) {
                    let sentinel = format!("{MW_VALID_SENTINEL_PREFIX}{target}");
                    if let Some((_, val_expr)) =
                        promoted_vars.iter().rev().find(|(k, _)| k == &sentinel)
                    {
                        out.push_str(val_expr);
                    } else {
                        // Leave unresolved so caller safely falls back to __PyrisContext.
                        out.push_str(MW_VALID_PLACEHOLDER_PREFIX);
                        out.push_str(hex);
                        out.push_str(MW_VAR_PLACEHOLDER_SUFFIX);
                    }
                    rest = &after_prefix[end + MW_VAR_PLACEHOLDER_SUFFIX.len()..];
                    continue;
                }
            }
            out.push_str(MW_VALID_PLACEHOLDER_PREFIX);
            rest = after_prefix;
        }
        out.push_str(rest);
        stage = out;
    }

    if !stage.contains(MW_PARAM_PLACEHOLDER_PREFIX) {
        return stage;
    }
    let mut out = String::with_capacity(stage.len());
    let mut rest = stage.as_str();
    while let Some(pos) = rest.find(MW_PARAM_PLACEHOLDER_PREFIX) {
        out.push_str(&rest[..pos]);
        let after_prefix = &rest[pos + MW_PARAM_PLACEHOLDER_PREFIX.len()..];
        if let Some(end) = after_prefix.find(MW_VAR_PLACEHOLDER_SUFFIX) {
            let hex = &after_prefix[..end];
            if let Some(key) = decode_hex_key(hex) {
                if let Some(p) = params.iter().rev().find(|p| p.name == key) {
                    let val = if p.safe_raw {
                        p.expr.clone()
                    } else {
                        inline_fast_decode_calls(&format!("__pyris_decode({})", p.expr))
                    };
                    out.push_str(&val);
                } else {
                    out.push_str("undefined");
                }
                rest = &after_prefix[end + MW_VAR_PLACEHOLDER_SUFFIX.len()..];
                continue;
            }
        }
        out.push_str(MW_PARAM_PLACEHOLDER_PREFIX);
        rest = after_prefix;
    }
    out.push_str(rest);
    out
}

pub(super) fn resolve_mw_var_placeholders_in_response(
    res: &mut InlineResponse,
    promoted_vars: &[(String, String)],
    params: &[TrieParam],
) {
    res.body_expr = resolve_mw_var_placeholders(&res.body_expr, promoted_vars, params);
    if let Some(se) = &mut res.status_expr {
        *se = resolve_mw_var_placeholders(se, promoted_vars, params);
    }
    for dh in &mut res.dyn_headers {
        dh.0 = resolve_mw_var_placeholders(&dh.0, promoted_vars, params);
        dh.1 = resolve_mw_var_placeholders(&dh.1, promoted_vars, params);
    }
    for p in &mut res.preamble {
        *p = resolve_mw_var_placeholders(p, promoted_vars, params);
    }
    resolve_mw_var_placeholders_in_steps(&mut res.steps, promoted_vars, params);
}

fn resolve_mw_var_placeholders_in_steps(
    steps: &mut [InlinedStep],
    promoted_vars: &[(String, String)],
    params: &[TrieParam],
) {
    for st in steps {
        match st {
            InlinedStep::Stmt(s) => *s = resolve_mw_var_placeholders(s, promoted_vars, params),
            InlinedStep::EarlyReturn(er) => {
                er.cond = resolve_mw_var_placeholders(&er.cond, promoted_vars, params);
                for ps in &mut er.stmts {
                    *ps = resolve_mw_var_placeholders(ps, promoted_vars, params);
                }
                resolve_mw_var_placeholders_in_response(&mut er.res, promoted_vars, params);
            }
            InlinedStep::TryReturn { stmts, res, .. } => {
                for ps in stmts {
                    *ps = resolve_mw_var_placeholders(ps, promoted_vars, params);
                }
                resolve_mw_var_placeholders_in_response(res, promoted_vars, params);
            }
            InlinedStep::TryCatchReturn {
                stmts,
                catch_stmts,
                res,
                ..
            } => {
                for ps in stmts {
                    *ps = resolve_mw_var_placeholders(ps, promoted_vars, params);
                }
                for ps in catch_stmts {
                    *ps = resolve_mw_var_placeholders(ps, promoted_vars, params);
                }
                resolve_mw_var_placeholders_in_response(res, promoted_vars, params);
            }
            InlinedStep::Loop {
                header,
                do_cond,
                body,
            } => {
                *header = resolve_mw_var_placeholders(header, promoted_vars, params);
                if let Some(dc) = do_cond {
                    *dc = resolve_mw_var_placeholders(dc, promoted_vars, params);
                }
                resolve_mw_var_placeholders_in_steps(body, promoted_vars, params);
            }
            InlinedStep::Switch {
                discriminant,
                cases,
            } => {
                *discriminant = resolve_mw_var_placeholders(discriminant, promoted_vars, params);
                for (test, _, body) in cases {
                    if let Some(t) = test {
                        *t = resolve_mw_var_placeholders(t, promoted_vars, params);
                    }
                    resolve_mw_var_placeholders_in_steps(body, promoted_vars, params);
                }
            }
            InlinedStep::IfBranch {
                test,
                consequent,
                alternate,
            } => {
                *test = resolve_mw_var_placeholders(test, promoted_vars, params);
                resolve_mw_var_placeholders_in_steps(consequent, promoted_vars, params);
                if let Some(alt) = alternate {
                    resolve_mw_var_placeholders_in_steps(alt, promoted_vars, params);
                }
            }
            InlinedStep::TryBlock {
                try_body,
                catch,
                finally_body,
            } => {
                resolve_mw_var_placeholders_in_steps(try_body, promoted_vars, params);
                if let Some((_, cb)) = catch {
                    resolve_mw_var_placeholders_in_steps(cb, promoted_vars, params);
                }
                if let Some(fb) = finally_body {
                    resolve_mw_var_placeholders_in_steps(fb, promoted_vars, params);
                }
            }
            InlinedStep::Block(body) => {
                resolve_mw_var_placeholders_in_steps(body, promoted_vars, params);
            }
            InlinedStep::Labeled { body, .. } => {
                resolve_mw_var_placeholders_in_steps(
                    std::slice::from_mut(body.as_mut()),
                    promoted_vars,
                    params,
                );
            }
        }
    }
}

pub(super) fn inline_response_contains_token(res: &InlineResponse, token: &str) -> bool {
    if res.body_expr.contains(token)
        || res.status_expr.as_deref().is_some_and(|s| s.contains(token))
        || res
            .dyn_headers
            .iter()
            .any(|dh| dh.0.contains(token) || dh.1.contains(token))
        || res.preamble.iter().any(|p| p.contains(token))
    {
        return true;
    }
    steps_contain_token(&res.steps, token)
}

fn steps_contain_token(steps: &[InlinedStep], token: &str) -> bool {
    steps.iter().any(|st| match st {
        InlinedStep::Stmt(s) => s.contains(token),
        InlinedStep::EarlyReturn(er) => {
            er.cond.contains(token)
                || er.stmts.iter().any(|s| s.contains(token))
                || inline_response_contains_token(&er.res, token)
        }
        InlinedStep::TryReturn { stmts, res, .. } => {
            stmts.iter().any(|s| s.contains(token)) || inline_response_contains_token(res, token)
        }
        InlinedStep::TryCatchReturn {
            stmts,
            catch_stmts,
            res,
            ..
        } => {
            stmts.iter().any(|s| s.contains(token))
                || catch_stmts.iter().any(|s| s.contains(token))
                || inline_response_contains_token(res, token)
        }
        InlinedStep::Loop {
            header,
            do_cond,
            body,
        } => {
            header.contains(token)
                || do_cond.as_deref().is_some_and(|c| c.contains(token))
                || steps_contain_token(body, token)
        }
        InlinedStep::Switch {
            discriminant,
            cases,
        } => {
            discriminant.contains(token)
                || cases.iter().any(|(test, _, body)| {
                    test.as_deref().is_some_and(|t| t.contains(token))
                        || steps_contain_token(body, token)
                })
        }
        InlinedStep::IfBranch {
            test,
            consequent,
            alternate,
        } => {
            test.contains(token)
                || steps_contain_token(consequent, token)
                || alternate
                    .as_deref()
                    .is_some_and(|alt| steps_contain_token(alt, token))
        }
        InlinedStep::TryBlock {
            try_body,
            catch,
            finally_body,
        } => {
            steps_contain_token(try_body, token)
                || catch
                    .as_ref()
                    .is_some_and(|(_, cb)| steps_contain_token(cb, token))
                || finally_body
                    .as_deref()
                    .is_some_and(|fb| steps_contain_token(fb, token))
        }
        InlinedStep::Block(body) => steps_contain_token(body, token),
        InlinedStep::Labeled { body, .. } => {
            steps_contain_token(std::slice::from_ref(body.as_ref()), token)
        }
    })
}

/// Returns `true` if `s` begins with a non-nullish JS literal (`"..."`, `'...'`, `` `...` ``,
/// numeric literal, `true`, or `false`), so `null` and `undefined` behave identically under `===`/`!==`.
fn starts_with_non_nullish_literal(s: &str) -> bool {
    let t = s.trim_start();
    let Some(first) = t.as_bytes().first().copied() else {
        return false;
    };
    if matches!(first, b'"' | b'\'' | b'`' | b'0'..=b'9') {
        return true;
    }
    for kw in ["true", "false"] {
        if let Some(rest) = t.strip_prefix(kw) {
            let next_is_ident = rest
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$');
            if !next_is_ident {
                return true;
            }
        }
    }
    false
}

/// Simplifies redundant `?? undefined` on `(request.headers.get("...") ?? undefined)` in
/// null-insensitive contexts:
/// - `(request.headers.get(k) ?? undefined) ?? fallback` -> `request.headers.get(k) ?? fallback`
/// - `(request.headers.get(k) ?? undefined) === <non-nullish lit>` -> `request.headers.get(k) === <lit>`
/// - `(request.headers.get(k) ?? undefined) !== <non-nullish lit>` -> `request.headers.get(k) !== <lit>`
/// - `!(request.headers.get(k) ?? undefined)` -> `!request.headers.get(k)`
pub(super) fn simplify_header_coalesce(s: &str) -> String {
    const PREFIX: &str = "(request.headers.get(";
    const END_UNDEF: &str = ") ?? undefined)";
    if !s.contains(END_UNDEF) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find(PREFIX) {
        let before = &rest[..start];
        out.push_str(before);
        let after_prefix = &rest[start + PREFIX.len()..];
        if let Some(end) = after_prefix.find(END_UNDEF) {
            let arg = &after_prefix[..end];
            if !arg.contains('(') && !arg.contains(')') {
                let after_end = &after_prefix[end + END_UNDEF.len()..];
                let trimmed_after = after_end.trim_start();
                let is_coalesce = trimmed_after.starts_with("??");
                let is_strict_lit_cmp = trimmed_after
                    .strip_prefix("===")
                    .or_else(|| trimmed_after.strip_prefix("!=="))
                    .is_some_and(starts_with_non_nullish_literal);
                let is_unary_not = {
                    let prev_trim = out.trim_end();
                    prev_trim.ends_with('!')
                        && !prev_trim.ends_with("!=")
                        && !trimmed_after.starts_with('.')
                        && !trimmed_after.starts_with("?.")
                        && !trimmed_after.starts_with('[')
                };
                if is_coalesce || is_strict_lit_cmp || is_unary_not {
                    out.push_str("request.headers.get(");
                    out.push_str(arg);
                    out.push(')');
                    rest = after_end;
                    continue;
                }
                // Round 57: Strip redundant outer parens when `(request.headers.get(k) ?? undefined)`
                // stands alone as a call argument or RHS of `= ...;`.
                let prev_trim = out.trim_end();
                let is_standalone_arg = (prev_trim.ends_with(',') || prev_trim.ends_with('('))
                    && (trimmed_after.starts_with(',') || trimmed_after.starts_with(')'));
                let is_assign_rhs = prev_trim.ends_with('=')
                    && !prev_trim.ends_with("==")
                    && !prev_trim.ends_with("!=")
                    && !prev_trim.ends_with("<=")
                    && !prev_trim.ends_with(">=")
                    && trimmed_after.starts_with(';');
                if is_standalone_arg || is_assign_rhs {
                    out.push_str("request.headers.get(");
                    out.push_str(arg);
                    out.push_str(") ?? undefined");
                    rest = after_end;
                    continue;
                }
            }
        }
        out.push_str(PREFIX);
        rest = after_prefix;
    }
    out.push_str(rest);
    out
}

/// Folds a standalone template literal whose `${...}` interpolations are all string or boolean
/// literals (e.g. `` `fall:${"yes"}` `` -> `"fall:yes"`).
pub(super) fn try_fold_const_template_literal(s: &str) -> Option<String> {
    let t = s.trim();
    if !(t.starts_with('`') && t.ends_with('`') && t.contains("${")) {
        return None;
    }
    let wrapped = format!("({t})");
    let alloc = Allocator::default();
    let parsed = Parser::new(&alloc, &wrapped, SourceType::mjs())
        .parse_expression()
        .ok()?;
    let oxc_ast::ast::Expression::ParenthesizedExpression(p) = parsed else {
        return None;
    };
    let oxc_ast::ast::Expression::TemplateLiteral(tpl) = &p.expression else {
        return None;
    };
    let mut out = String::new();
    for (i, q) in tpl.quasis.iter().enumerate() {
        out.push_str(q.value.cooked.as_ref()?.as_str()?);
        if let Some(expr) = tpl.expressions.get(i) {
            match expr {
                oxc_ast::ast::Expression::StringLiteral(sl) => out.push_str(sl.value.as_str()?),
                oxc_ast::ast::Expression::BooleanLiteral(bl) => {
                    out.push_str(if bl.value { "true" } else { "false" });
                }
                _ => return None,
            }
        }
    }
    Some(format!("{out:?}"))
}

pub(super) fn expr_has_await(expr: &oxc_ast::ast::Expression<'_>) -> bool {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind};
    match expr {
        Expression::AwaitExpression(_) => true,
        Expression::ParenthesizedExpression(p) => expr_has_await(&p.expression),
        Expression::UnaryExpression(u) => expr_has_await(&u.argument),
        Expression::BinaryExpression(b) => expr_has_await(&b.left) || expr_has_await(&b.right),
        Expression::LogicalExpression(l) => expr_has_await(&l.left) || expr_has_await(&l.right),
        Expression::ConditionalExpression(c) => {
            expr_has_await(&c.test) || expr_has_await(&c.consequent) || expr_has_await(&c.alternate)
        }
        Expression::TemplateLiteral(t) => t.expressions.iter().any(expr_has_await),
        Expression::ArrayExpression(a) => a.elements.iter().any(|el| match el {
            ArrayExpressionElement::SpreadElement(sp) => expr_has_await(&sp.argument),
            other => other.as_expression().is_some_and(expr_has_await),
        }),
        Expression::ObjectExpression(o) => o.properties.iter().any(|p| match p {
            ObjectPropertyKind::ObjectProperty(prop) => expr_has_await(&prop.value),
            ObjectPropertyKind::SpreadProperty(sp) => expr_has_await(&sp.argument),
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::StaticMemberExpression(m) => expr_has_await(&m.object),
        Expression::ComputedMemberExpression(m) => {
            expr_has_await(&m.object) || expr_has_await(&m.expression)
        }
        Expression::CallExpression(c) => {
            expr_has_await(&c.callee)
                || c.arguments
                    .iter()
                    .any(|a| a.as_expression().is_some_and(expr_has_await))
        }
        Expression::ChainExpression(ch) => {
            use oxc_ast::ast::ChainElement;
            match &ch.expression {
                ChainElement::CallExpression(c) => {
                    expr_has_await(&c.callee)
                        || c.arguments
                            .iter()
                            .any(|a| a.as_expression().is_some_and(expr_has_await))
                }
                ChainElement::StaticMemberExpression(m) => expr_has_await(&m.object),
                ChainElement::ComputedMemberExpression(m) => {
                    expr_has_await(&m.object) || expr_has_await(&m.expression)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Allocator, Parser, SourceType, expr_has_await, resolve_mw_var_placeholders, simplify_header_coalesce};

    #[test]
    fn placeholder_and_header_coalesce_edge_guards() {
        let trailing_eq = "(request.headers.get(\"x\") ?? undefined) ===";
        assert_eq!(simplify_header_coalesce(trailing_eq), trailing_eq);

        assert_eq!(
            simplify_header_coalesce("(request.headers.get(\"x\") ?? undefined) === true;"),
            "request.headers.get(\"x\") === true;"
        );

        let malformed_hex = "__PYRIS_MW_GET_0__+__PYRIS_MW_GET___";
        assert_eq!(
            resolve_mw_var_placeholders(malformed_hex, &[], &[]),
            malformed_hex
        );

        let alloc = Allocator::default();
        let parsed = Parser::new(&alloc, "async function g() { return 1 + (await f()); }", SourceType::mjs()).parse();
        let oxc_ast::ast::Statement::FunctionDeclaration(fd) = &parsed.program.body[0] else {
            panic!("expected function declaration");
        };
        let oxc_ast::ast::Statement::ReturnStatement(rs) = &fd.body.as_ref().unwrap().statements[0] else {
            panic!("expected return statement");
        };
        assert!(expr_has_await(rs.argument.as_ref().unwrap()));
    }
}
