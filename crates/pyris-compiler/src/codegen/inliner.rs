//! Zero-Context sync/async route handler inliner, early-return compiler, and hmap loop unroller.

use std::collections::{BTreeMap, HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::jsx_aot::{self, JsxContext, JsxRendererMw};
use crate::trie::TrieParam;

use super::json_aot::{try_compile_fast_json_template, try_pre_serialize_json_expr};
use super::middleware_fusion::OfficialMwBindings;

#[derive(Clone, Copy)]
struct InlineCtx<'a> {
    c_name: &'a str,
    params: &'a [TrieParam],
    allow_await: bool,
    valid_targets: &'a [&'a str],
    promoted_vars: &'a [(String, String)],
    known_string_vars: &'a [String],
    local_renames: &'a [(String, String)],
    official_mw: Option<&'a OfficialMwBindings>,
    route_path: Option<&'a str>,
    matched_routes: &'a [(String, String, String)],
    allow_mw_var_placeholders: bool,
    inlined_not_found: Option<&'a InlineResponse>,
    post_res_var: Option<&'a str>,
}

const MW_VAR_PLACEHOLDER_PREFIX: &str = "__PYRIS_MW_GET_";
const MW_PARAM_PLACEHOLDER_PREFIX: &str = "__PYRIS_MW_PARAM_";
const MW_ALL_PARAMS_PLACEHOLDER: &str = "__PYRIS_MW_ALL_PARAMS__";
const MW_VAR_PLACEHOLDER_SUFFIX: &str = "__";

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
    for st in &mut res.steps {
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
    res.steps.iter().any(|st| match st {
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
fn try_fold_const_template_literal(s: &str) -> Option<String> {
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

/// Round 23, 24 & 26: Rewrite a safe (sync or async) expression referencing `c.req.*`, `c.env`,
/// `getCookie(c, ...)`, or middleware-local `const` bindings.
/// Returns `(rewritten_js, has_user_call, used_await)`.
pub(super) fn rewrite_safe_ctx_expr<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    allow_await: bool,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(String, bool, bool)> {
    let ctx = InlineCtx {
        c_name,
        params: &[],
        allow_await,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames,
        official_mw,
        route_path: None,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var: None,
    };
    let mut reps = Vec::new();
    let mut has_user_call = false;
    if !collect_ctx_replacements(expr, ctx, &mut reps, &mut has_user_call) {
        return None;
    }
    let used_await = allow_await && expr_has_await(expr);
    let rewritten = simplify_header_coalesce(&inline_fast_decode_calls(&apply_span_replacements(
        wrapped,
        expr.span(),
        reps,
    )?));
    Some((rewritten, has_user_call, used_await))
}

#[derive(Debug, Clone)]
pub(super) struct MwCallbackExpr {
    pub(super) expr_js: String,
    pub(super) is_async: bool,
    pub(super) has_user_call: bool,
}

fn is_provably_sync_callback_expr(
    expr: &oxc_ast::ast::Expression<'_>,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
) -> bool {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, ObjectPropertyKind};
    match expr {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::Identifier(_) => true,
        Expression::ParenthesizedExpression(p) => {
            is_provably_sync_callback_expr(&p.expression, c_name, official_mw)
        }
        Expression::UnaryExpression(u) => {
            is_provably_sync_callback_expr(&u.argument, c_name, official_mw)
        }
        Expression::BinaryExpression(b) => {
            is_provably_sync_callback_expr(&b.left, c_name, official_mw)
                && is_provably_sync_callback_expr(&b.right, c_name, official_mw)
        }
        Expression::LogicalExpression(l) => {
            is_provably_sync_callback_expr(&l.left, c_name, official_mw)
                && is_provably_sync_callback_expr(&l.right, c_name, official_mw)
        }
        Expression::ConditionalExpression(c) => {
            is_provably_sync_callback_expr(&c.test, c_name, official_mw)
                && is_provably_sync_callback_expr(&c.consequent, c_name, official_mw)
                && is_provably_sync_callback_expr(&c.alternate, c_name, official_mw)
        }
        Expression::TemplateLiteral(t) => t
            .expressions
            .iter()
            .all(|e| is_provably_sync_callback_expr(e, c_name, official_mw)),
        Expression::ArrayExpression(a) => a.elements.iter().all(|el| match el {
            ArrayExpressionElement::SpreadElement(sp) => {
                is_provably_sync_callback_expr(&sp.argument, c_name, official_mw)
            }
            ArrayExpressionElement::Elision(_) => true,
            other => other
                .as_expression()
                .is_some_and(|e| is_provably_sync_callback_expr(e, c_name, official_mw)),
        }),
        Expression::ObjectExpression(o) => o.properties.iter().all(|p| match p {
            ObjectPropertyKind::ObjectProperty(prop) => {
                is_provably_sync_callback_expr(&prop.value, c_name, official_mw)
            }
            ObjectPropertyKind::SpreadProperty(sp) => {
                is_provably_sync_callback_expr(&sp.argument, c_name, official_mw)
            }
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::StaticMemberExpression(m) => {
            is_provably_sync_callback_expr(&m.object, c_name, official_mw)
        }
        Expression::ComputedMemberExpression(m) => {
            is_provably_sync_callback_expr(&m.object, c_name, official_mw)
                && is_provably_sync_callback_expr(&m.expression, c_name, official_mw)
        }
        Expression::CallExpression(call) => {
            if !call.arguments.iter().all(|a| {
                a.as_expression()
                    .is_some_and(|e| is_provably_sync_callback_expr(e, c_name, official_mw))
            }) {
                return false;
            }
            match &call.callee {
                Expression::Identifier(id) => {
                    let n = id.name.as_str();
                    matches!(
                        n,
                        "String"
                            | "Number"
                            | "Boolean"
                            | "parseInt"
                            | "parseFloat"
                            | "encodeURIComponent"
                            | "decodeURIComponent"
                    ) || official_mw.is_some_and(|m| {
                        m.cookie_get.contains(n)
                            || m.adapter_env_fn.contains(n)
                            || m.adapter_runtime_key_fn.contains(n)
                            || m.route_path_fn.contains(n)
                            || m.base_route_path_fn.contains(n)
                            || m.base_path_fn.contains(n)
                            || m.matched_routes_fn.contains(n)
                    })
                }
                Expression::StaticMemberExpression(mem) => {
                    let prop = mem.property.name.as_str();
                    if matches!(&mem.object, Expression::Identifier(id) if !c_name.is_empty() && id.name.as_str() == c_name)
                    {
                        return matches!(prop, "get" | "param");
                    }
                    if let Expression::StaticMemberExpression(inner) = &mem.object {
                        if inner.property.name.as_str() == "req"
                            && matches!(&inner.object, Expression::Identifier(id) if !c_name.is_empty() && id.name.as_str() == c_name)
                        {
                            return matches!(prop, "header" | "query" | "queries" | "param");
                        }
                    }
                    is_provably_sync_callback_expr(&mem.object, c_name, official_mw)
                        && matches!(
                            prop,
                            "endsWith"
                                | "startsWith"
                                | "includes"
                                | "trim"
                                | "trimStart"
                                | "trimEnd"
                                | "toLowerCase"
                                | "toUpperCase"
                                | "slice"
                                | "substring"
                                | "split"
                                | "replace"
                                | "replaceAll"
                                | "match"
                                | "test"
                                | "has"
                                | "indexOf"
                                | "lastIndexOf"
                                | "charAt"
                                | "charCodeAt"
                                | "isArray"
                                | "isFinite"
                                | "isInteger"
                                | "isNaN"
                        )
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn stmt_has_await_or_unproven_return(
    stmt: &oxc_ast::ast::Statement<'_>,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
) -> bool {
    use oxc_ast::ast::Statement;
    match stmt {
        Statement::VariableDeclaration(vd) => vd
            .declarations
            .iter()
            .any(|d| d.init.as_ref().is_some_and(expr_has_await)),
        Statement::ExpressionStatement(es) => expr_has_await(&es.expression),
        Statement::ReturnStatement(rs) => rs.argument.as_ref().is_some_and(|e| {
            expr_has_await(e) || !is_provably_sync_callback_expr(e, c_name, official_mw)
        }),
        Statement::ThrowStatement(ts) => expr_has_await(&ts.argument),
        Statement::BlockStatement(b) => b
            .body
            .iter()
            .any(|s| stmt_has_await_or_unproven_return(s, c_name, official_mw)),
        Statement::IfStatement(ifs) => {
            expr_has_await(&ifs.test)
                || stmt_has_await_or_unproven_return(&ifs.consequent, c_name, official_mw)
                || ifs
                    .alternate
                    .as_ref()
                    .is_some_and(|a| stmt_has_await_or_unproven_return(a, c_name, official_mw))
        }
        _ => true,
    }
}

/// Rewrite an official middleware option callback (`cors.origin`, `csrf.origin`,
/// `csrf.secFetchSite`, `bearerAuth.verifyToken`, `basicAuth.verifyUser`) into a Zero-Context
/// expression parameterized by `val_placeholders` (up to `val_placeholders.len()` value params,
/// followed by optional `c` Context parameter).
pub(super) fn rewrite_mw_callback_fn<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<MwCallbackExpr> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression};
    let expr = fn_expr.without_parentheses();
    let (is_async_fn, params, arrow_expr_opt, func_body_opt) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(e) = arrow.body.as_expression() {
                (arrow.r#async, &arrow.params, Some(e), None)
            } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                (arrow.r#async, &arrow.params, None, Some(body.as_ref()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) if !func.generator => {
            let body = func.body.as_ref()?;
            (func.r#async, &func.params, None, Some(body.as_ref()))
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > val_placeholders.len() + 1 {
        return None;
    }
    let c_name = if let Some(ctx_param) = params.items.get(val_placeholders.len()) {
        let BindingPattern::BindingIdentifier(id) = &ctx_param.pattern else {
            return None;
        };
        id.name.as_str()
    } else {
        ""
    };
    let val_param_count = params.items.len().min(val_placeholders.len());
    for item in &params.items[..val_param_count] {
        if !c_name.is_empty() && !is_safe_binding_pattern(&item.pattern, c_name) {
            return None;
        }
    }

    if let Some(body_expr) = arrow_expr_opt {
        let mut local_renames: Vec<(String, String)> = Vec::with_capacity(val_param_count);
        let mut all_ident_params = true;
        for (i, item) in params.items[..val_param_count].iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &item.pattern {
                local_renames.push((id.name.as_str().to_string(), val_placeholders[i].to_string()));
            } else {
                all_ident_params = false;
                break;
            }
        }
        if all_ident_params {
            let (rewritten, has_user_call, used_await) = rewrite_safe_ctx_expr(
                body_expr,
                c_name,
                &local_renames,
                is_async_fn,
                official_mw,
                wrapped,
            )?;
            let needs_await = is_async_fn
                || used_await
                || !is_provably_sync_callback_expr(body_expr, c_name, official_mw);
            let expr_js = if needs_await && !rewritten.trim_start().starts_with("await ") {
                format!("(await ({rewritten}))")
            } else {
                format!("({rewritten})")
            };
            return Some(MwCallbackExpr {
                expr_js,
                is_async: needs_await,
                has_user_call: has_user_call || needs_await,
            });
        }
    }

    let body = func_body_opt?;
    let ctx = InlineCtx {
        c_name,
        params: &[],
        allow_await: is_async_fn,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames: &[],
        official_mw,
        route_path: None,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var: None,
    };
    let mut reps = Vec::new();
    let mut has_user_call = false;
    for item in &params.items[..val_param_count] {
        if let BindingPattern::AssignmentPattern(ap) = &item.pattern {
            if !collect_ctx_replacements(&ap.right, ctx, &mut reps, &mut has_user_call) {
                return None;
            }
        }
    }
    for s in &body.statements {
        if !collect_stmt_ctx_replacements(s, ctx, &mut reps, &mut has_user_call, true) {
            return None;
        }
    }
    let mut param_strs = Vec::with_capacity(val_param_count);
    for item in &params.items[..val_param_count] {
        let p_reps: Vec<_> = reps
            .iter()
            .filter(|(s, e, _)| {
                *s >= item.span.start as usize && *e <= item.span.end as usize
            })
            .cloned()
            .collect();
        param_strs.push(inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            item.span,
            p_reps,
        )?));
    }
    let body_reps: Vec<_> = reps
        .into_iter()
        .filter(|(s, e, _)| *s >= body.span.start as usize && *e <= body.span.end as usize)
        .collect();
    let body_js = simplify_header_coalesce(&inline_fast_decode_calls(&apply_span_replacements(
        wrapped,
        body.span,
        body_reps,
    )?));
    let needs_await = is_async_fn
        || body
            .statements
            .iter()
            .any(|s| stmt_has_await_or_unproven_return(s, c_name, official_mw));
    let call_args = val_placeholders[..val_param_count].join(", ");
    let params_sig = param_strs.join(", ");
    let expr_js = if needs_await {
        format!("(await (async ({params_sig}) => {body_js})({call_args}))")
    } else {
        format!("((({params_sig}) => {body_js})({call_args}))")
    };
    Some(MwCallbackExpr {
        expr_js,
        is_async: needs_await,
        has_user_call: true,
    })
}

/// Rewrite a safe expression appearing AFTER `await next()` in a custom middleware,
/// additionally rewriting `c.res.{status,statusText,ok,redirected,type,url}` and
/// `c.res.headers.{get,has}(...)` against `__PYRIS_POST_RES__`.
pub(super) fn rewrite_safe_post_ctx_expr<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    allow_await: bool,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(String, bool, bool)> {
    let ctx = InlineCtx {
        c_name,
        params: &[],
        allow_await,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames,
        official_mw,
        route_path: None,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var: Some("__PYRIS_POST_RES__"),
    };
    let mut reps = Vec::new();
    let mut has_user_call = false;
    if !collect_ctx_replacements(expr, ctx, &mut reps, &mut has_user_call) {
        return None;
    }
    let used_await = allow_await && expr_has_await(expr);
    let rewritten = simplify_header_coalesce(&inline_fast_decode_calls(&apply_span_replacements(
        wrapped,
        expr.span(),
        reps,
    )?));
    Some((rewritten, has_user_call, used_await))
}

fn collect_proxy_init_replacements(
    arg1: &oxc_ast::ast::Expression<'_>,
    ctx: InlineCtx<'_>,
    out: &mut Vec<(usize, usize, String)>,
    has_user_call: &mut bool,
) -> bool {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let is_c_req = |e: &Expression<'_>| {
        matches!(
            e,
            Expression::StaticMemberExpression(m)
                if matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                    && m.property.name.as_str() == "req"
        )
    };
    if is_c_req(arg1) {
        let sp = arg1.span();
        out.push((sp.start as usize, sp.end as usize, "request".to_string()));
        return true;
    }
    if let Expression::ObjectExpression(obj) = arg1 {
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::SpreadProperty(sp) if is_c_req(&sp.argument) => {
                    let span = sp.span();
                    out.push((span.start as usize, span.end as usize, "raw: request".to_string()));
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    if !collect_ctx_replacements(&sp.argument, ctx, out, has_user_call) {
                        return false;
                    }
                }
                ObjectPropertyKind::ObjectProperty(p) => {
                    let key_ok = match &p.key {
                        PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                        | PropertyKey::NumericLiteral(_) => true,
                        other => other
                            .as_expression()
                            .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call)),
                    };
                    if !key_ok || !collect_ctx_replacements(&p.value, ctx, out, has_user_call) {
                        return false;
                    }
                }
                ObjectPropertyKind::MethodProperty(_) => return false,
            }
        }
        return true;
    }
    collect_ctx_replacements(arg1, ctx, out, has_user_call)
}

fn expr_has_await(expr: &oxc_ast::ast::Expression<'_>) -> bool {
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

/// Round 24: Parse an early-return or `throw new HTTPException(...)` inside a custom middleware guard.
/// Returns `(InlineResponse, has_user_call, is_http_exception_throw)`.
pub(super) fn parse_mw_guard_response<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    pre_headers: Vec<(String, String)>,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(InlineResponse, bool, bool)> {
    use oxc_ast::ast::Statement;
    let ctx = InlineCtx {
        c_name,
        params: &[],
        allow_await: false,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames,
        official_mw,
        route_path: None,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var: None,
    };
    let empty_jsx = JsxContext::default();
    let mut has_user_call = false;
    match stmt {
        Statement::ReturnStatement(rs) => {
            let er_expr = rs.argument.as_ref()?;
            let res = parse_inline_return_expr(
                er_expr,
                ctx,
                wrapped,
                None,
                None,
                pre_headers,
                Vec::new(),
                &mut has_user_call,
                &empty_jsx,
                None,
                false,
            )?;
            if matches!(res.kind, InlineKind::RedirectDynamic) || res.is_async {
                return None;
            }
            Some((res, has_user_call, false))
        }
        Statement::ThrowStatement(ts) => {
            let res = parse_http_exception_throw(&ts.argument, ctx, wrapped, &mut has_user_call)?;
            if res.is_async {
                return None;
            }
            Some((res, has_user_call, true))
        }
        _ => None,
    }
}

fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.as_bytes() {
        let keep = matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'_'
                | b'.'
                | b'!'
                | b'~'
                | b'*'
                | b'\''
                | b'('
                | b')'
        );
        if keep {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-' | b'.' | b'0'..=b'9' | b'A'..=b'Z' | b'^'..=b'z' | b'|' | b'~'
            )
        })
}

/// Compile-time cookie name/prefix/attribute serializer matching Hono v5 `hono/cookie`.
fn serialize_static_cookie_parts(
    name: &str,
    opt_arg: Option<&oxc_ast::ast::Argument<'_>>,
    is_delete: bool,
) -> Option<(String, String)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    if !is_valid_cookie_name(name) {
        return None;
    }
    let mut prefix: Option<String> = None;
    let mut path: Option<String> = Some("/".to_string());
    let mut domain: Option<String> = None;
    let mut max_age: Option<i64> = if is_delete { Some(0) } else { None };
    let mut http_only = false;
    let mut secure = false;
    let mut same_site: Option<&'static str> = None;
    let mut priority: Option<&'static str> = None;
    let mut partitioned = false;

    if let Some(arg) = opt_arg {
        let Expression::ObjectExpression(obj) = arg.as_expression()? else {
            return None;
        };
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            if p.shorthand {
                return None;
            }
            let key = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                    s.value.as_str()?
                }
                _ => return None,
            };
            match key {
                "prefix" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    if v != "secure" && v != "host" {
                        return None;
                    }
                    prefix = Some(v.to_string());
                }
                "path" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    path = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "domain" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    let v = s.value.as_str()?;
                    domain = if v.is_empty() {
                        None
                    } else {
                        Some(v.to_string())
                    };
                }
                "maxAge" => {
                    let Expression::NumericLiteral(n) = &p.value else {
                        return None;
                    };
                    if !n.value.is_finite() || n.value < 0.0 || n.value > 34560000.0 {
                        return None;
                    }
                    if !is_delete {
                        max_age = Some(n.value.floor() as i64);
                    }
                }
                "httpOnly" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    http_only = b.value;
                }
                "secure" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    secure = b.value;
                }
                "sameSite" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    same_site = match s.value.as_str()?.to_ascii_lowercase().as_str() {
                        "strict" => Some("Strict"),
                        "lax" => Some("Lax"),
                        "none" => Some("None"),
                        _ => return None,
                    };
                }
                "priority" => {
                    let Expression::StringLiteral(s) = &p.value else {
                        return None;
                    };
                    priority = match s.value.as_str()?.to_ascii_lowercase().as_str() {
                        "low" => Some("Low"),
                        "medium" => Some("Medium"),
                        "high" => Some("High"),
                        _ => return None,
                    };
                }
                "partitioned" => {
                    let Expression::BooleanLiteral(b) = &p.value else {
                        return None;
                    };
                    partitioned = b.value;
                }
                // Any other option (e.g. `expires: new Date(...)`) bails out safely
                _ => return None,
            }
        }
    }

    let final_name = match prefix.as_deref() {
        Some("secure") => {
            secure = true;
            format!("__Secure-{name}")
        }
        Some("host") => {
            path = Some("/".to_string());
            secure = true;
            domain = None;
            format!("__Host-{name}")
        }
        _ => name.to_string(),
    };
    if final_name.to_ascii_lowercase().starts_with("__secure-") && !secure {
        return None;
    }
    if final_name.to_ascii_lowercase().starts_with("__host-")
        && (!secure || domain.is_some() || path.as_deref() != Some("/"))
    {
        return None;
    }
    if partitioned && !secure {
        return None;
    }

    let mut attrs = String::new();
    if let Some(ma) = max_age {
        attrs.push_str(&format!("; Max-Age={ma}"));
    }
    if let Some(d) = domain {
        attrs.push_str(&format!("; Domain={d}"));
    }
    if let Some(p) = path {
        attrs.push_str(&format!("; Path={p}"));
    }
    if http_only {
        attrs.push_str("; HttpOnly");
    }
    if secure {
        attrs.push_str("; Secure");
    }
    if let Some(ss) = same_site {
        attrs.push_str(&format!("; SameSite={ss}"));
    }
    if let Some(pr) = priority {
        attrs.push_str(&format!("; Priority={pr}"));
    }
    if partitioned {
        attrs.push_str("; Partitioned");
    }
    Some((final_name, attrs))
}

/// Compile-time serializer matching Hono v5 `hono/cookie` (`generateCookie` + `serialize`).
fn serialize_static_cookie(
    name: &str,
    value: &str,
    opt_arg: Option<&oxc_ast::ast::Argument<'_>>,
    is_delete: bool,
) -> Option<String> {
    let (final_name, attrs) = serialize_static_cookie_parts(name, opt_arg, is_delete)?;
    Some(format!("{final_name}={}{attrs}", encode_uri_component(value)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum InlineKind {
    Text,
    Json,
    Html,
    Body,
    RedirectStatic(String),
    RedirectDynamic,
    RawResponse,
    Throw,
}

pub(super) fn contains_throw(res: &InlineResponse) -> bool {
    matches!(res.kind, InlineKind::Throw)
        || res.steps.iter().any(|s| match s {
            InlinedStep::EarlyReturn(er) => contains_throw(&er.res),
            InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } => {
                contains_throw(res)
            }
            InlinedStep::Stmt(_) => false,
        })
}

#[derive(Debug, Clone)]
pub(super) struct EarlyReturn {
    pub(super) cond: String,
    pub(super) stmts: Vec<String>,
    pub(super) res: InlineResponse,
}

#[derive(Debug, Clone)]
pub(super) enum InlinedStep {
    Stmt(String),
    EarlyReturn(EarlyReturn),
    TryReturn {
        stmts: Vec<String>,
        res: Box<InlineResponse>,
        catch_var: Option<String>,
    },
    TryCatchReturn {
        stmts: Vec<String>,
        catch_var: Option<String>,
        catch_stmts: Vec<String>,
        res: Box<InlineResponse>,
    },
}

#[derive(Debug, Clone)]
pub(super) struct InlineResponse {
    pub(super) kind: InlineKind,
    pub(super) body_expr: String,
    pub(super) status: u16,
    pub(super) status_expr: Option<String>,
    pub(super) extra_headers: Vec<(String, String)>,
    pub(super) dyn_headers: Vec<(String, String, bool)>,
    pub(super) preamble: Vec<String>,
    pub(super) steps: Vec<InlinedStep>,
    pub(super) has_user_call: bool,
    pub(super) is_async: bool,
}

fn is_safe_binding_pattern(pat: &oxc_ast::ast::BindingPattern<'_>, c_name: &str) -> bool {
    use oxc_ast::ast::{ArrayPatternElement, BindingPattern, PropertyKey};
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            let name = id.name.as_str();
            name != c_name
                && !name.starts_with("__")
                && !matches!(
                    name,
                    "pathname" | "method" | "request" | "env" | "executionCtx"
                )
        }
        BindingPattern::ObjectPattern(obj) => {
            obj.properties.iter().all(|p| {
                matches!(
                    &p.key,
                    PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                ) && is_safe_binding_pattern(&p.value, c_name)
            }) && obj
                .rest
                .as_ref()
                .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
        }
        BindingPattern::ArrayPattern(arr) => {
            arr.elements.iter().all(|el| match el {
                ArrayPatternElement::Elision(_) => true,
                ArrayPatternElement::BindingIdentifier(id) => {
                    let name = id.name.as_str();
                    name != c_name
                        && !name.starts_with("__")
                        && !matches!(
                            name,
                            "pathname" | "method" | "request" | "env" | "executionCtx"
                        )
                }
                ArrayPatternElement::ObjectPattern(o) => {
                    o.properties.iter().all(|p| {
                        matches!(
                            &p.key,
                            PropertyKey::StaticIdentifier(_)
                                | PropertyKey::StaticStringLiteral(_)
                                | PropertyKey::StringLiteral(_)
                        ) && is_safe_binding_pattern(&p.value, c_name)
                    }) && o
                        .rest
                        .as_ref()
                        .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
                }
                ArrayPatternElement::ArrayPattern(_) | ArrayPatternElement::AssignmentPattern(_) => {
                    false
                }
            }) && arr
                .rest
                .as_ref()
                .is_none_or(|r| is_safe_binding_pattern(&r.argument, c_name))
        }
        BindingPattern::AssignmentPattern(ap) => {
            is_safe_binding_pattern(&ap.left, c_name)
                && matches!(
                    &ap.right,
                    oxc_ast::ast::Expression::StringLiteral(_)
                        | oxc_ast::ast::Expression::NumericLiteral(_)
                        | oxc_ast::ast::Expression::BooleanLiteral(_)
                        | oxc_ast::ast::Expression::NullLiteral(_)
                )
        }
    }
}

fn parse_headers_object_expr(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut static_hdrs = Vec::new();
    let mut dyn_hdrs = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        let low = key.to_ascii_lowercase();
        if let Expression::StringLiteral(v) = &p.value {
            static_hdrs.push((low, v.value.as_str()?.to_string()));
        } else {
            let mut reps = Vec::new();
            if !collect_ctx_replacements(&p.value, ctx, &mut reps, has_user_call) {
                return None;
            }
            let val_js = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                p.value.span(),
                reps,
            )?);
            dyn_hdrs.push((low, val_js, false));
        }
    }
    Some((static_hdrs, dyn_hdrs))
}

fn parse_response_init_expr(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(u16, Option<String>, Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut status = 200u16;
    let mut status_expr: Option<String> = None;
    let mut static_hdrs = Vec::new();
    let mut dyn_hdrs = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "status" => {
                if let Expression::NumericLiteral(n) = &p.value {
                    let v = n.value;
                    if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
                        status = v as u16;
                        status_expr = None;
                    } else {
                        return None;
                    }
                } else {
                    let mut reps = Vec::new();
                    if !collect_ctx_replacements(&p.value, ctx, &mut reps, has_user_call) {
                        return None;
                    }
                    status_expr = Some(inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        p.value.span(),
                        reps,
                    )?));
                }
            }
            "headers" => {
                let Expression::ObjectExpression(hobj) = &p.value else {
                    return None;
                };
                let (sh, dh) = parse_headers_object_expr(hobj, ctx, wrapped, has_user_call)?;
                static_hdrs.extend(sh);
                dyn_hdrs.extend(dh);
            }
            _ => return None,
        }
    }
    Some((status, status_expr, static_hdrs, dyn_hdrs))
}

/// Optimization 11: Inline `%` fast check around `__pyris_decode(__sN)` so non-encoded
/// dynamic params avoid a JS function call frame on the hot path.
fn inline_fast_decode_calls(src: &str) -> String {
    const PAT: &str = "__pyris_decode(";
    let mut out = String::with_capacity(src.len() + 32);
    let mut rest = src;
    while let Some(idx) = rest.find(PAT) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + PAT.len()..];
        if let Some(close) = after.find(')') {
            let arg = &after[..close];
            if arg.starts_with("__s")
                && arg.len() > 3
                && arg[3..].bytes().all(|b| b.is_ascii_digit())
            {
                let after_close = &after[close + 1..];
                if (out.ends_with('(') && after_close.starts_with(')'))
                    || (out.ends_with("${") && after_close.starts_with('}'))
                    || (out.ends_with("= ") && after_close.starts_with(';'))
                {
                    out.push_str(&format!(
                        "{arg}.indexOf(\"%\") === -1 ? {arg} : __pyris_decode({arg})"
                    ));
                } else {
                    out.push_str(&format!(
                        "({arg}.indexOf(\"%\") === -1 ? {arg} : __pyris_decode({arg}))"
                    ));
                }
                rest = after_close;
                continue;
            }
        }
        out.push_str(PAT);
        rest = after;
    }
    out.push_str(rest);
    out
}

fn parse_static_status_arg(arg: &oxc_ast::ast::Argument<'_>) -> Option<u16> {
    use oxc_ast::ast::Expression;
    if let Some(Expression::NumericLiteral(n)) = arg.as_expression() {
        let v = n.value;
        if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
            return Some(v as u16);
        }
    }
    None
}

fn parse_static_response_init(
    arg: &oxc_ast::ast::Argument<'_>,
) -> Option<(u16, Vec<(String, String)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
        return None;
    };
    let mut status = 200u16;
    let mut headers = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        if p.shorthand {
            return None;
        }
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "status" => {
                if let Expression::NumericLiteral(n) = &p.value {
                    let v = n.value;
                    if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
                        status = v as u16;
                    } else {
                        return None;
                    }
                } else {
                    return None;
                }
            }
            "headers" => {
                let Expression::ObjectExpression(hobj) = &p.value else {
                    return None;
                };
                for hprop in &hobj.properties {
                    let ObjectPropertyKind::ObjectProperty(hp) = hprop else {
                        return None;
                    };
                    if hp.shorthand {
                        return None;
                    }
                    let hkey = match &hp.key {
                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                        PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                            s.value.as_str()?
                        }
                        _ => return None,
                    };
                    let Expression::StringLiteral(hv) = &hp.value else {
                        return None;
                    };
                    headers.push((hkey.to_ascii_lowercase(), hv.value.as_str()?.to_string()));
                }
            }
            _ => return None,
        }
    }
    Some((status, headers))
}

#[derive(Debug, Clone)]
enum PreambleItem {
    Const { lhs: String, init: String },
    Stmt(String),
}

fn render_preamble_items(items: Vec<PreambleItem>) -> Vec<String> {
    items
        .into_iter()
        .map(|item| match item {
            PreambleItem::Const { lhs, init } => {
                inline_fast_decode_calls(&format!("const {lhs} = {init};"))
            }
            PreambleItem::Stmt(s) => format!("{};", inline_fast_decode_calls(&s)),
        })
        .collect()
}

/// Round 20: Lower `new HTTPException(status?, { message? })` (from `hono/http-exception`)
/// directly to a Zero-Context `new Response(message, { status })` when no custom `app.onError`
/// is registered. Bails out if `res` option is provided or options contain unsupported properties.
fn parse_http_exception_throw<'a>(
    arg: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<InlineResponse> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::NewExpression(ne) = arg else {
        return None;
    };
    let Expression::Identifier(callee_id) = &ne.callee else {
        return None;
    };
    if !ctx
        .official_mw
        .is_some_and(|m| m.http_exception.contains(callee_id.name.as_str()))
    {
        return None;
    }
    if ne.arguments.len() > 2 {
        return None;
    }
    let status = if ne.arguments.is_empty() {
        500
    } else {
        parse_static_status_arg(&ne.arguments[0])?
    };
    let mut body_expr = "\"\"".to_string();
    if ne.arguments.len() == 2 {
        let Some(Expression::ObjectExpression(obj)) = ne.arguments[1].as_expression() else {
            return None;
        };
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            let key = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                    s.value.as_str()?
                }
                _ => return None,
            };
            match key {
                "message" => match &p.value {
                    Expression::StringLiteral(s) => {
                        let raw = s.value.as_str()?;
                        body_expr = format!("{raw:?}");
                    }
                    other => {
                        let mut reps = Vec::new();
                        if !collect_ctx_replacements(other, ctx, &mut reps, has_user_call) {
                            return None;
                        }
                        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
                            wrapped,
                            other.span(),
                            reps,
                        )?);
                        body_expr = if matches!(other, Expression::TemplateLiteral(_)) {
                            rewritten
                        } else {
                            format!("(({rewritten}) ?? \"\")")
                        };
                    }
                },
                "cause" => {
                    // `cause` does not affect HTTPException.getResponse(); allow only pure
                    // literals/identifiers so dropping it cannot skip side effects.
                    if !matches!(
                        &p.value,
                        Expression::Identifier(_)
                            | Expression::StringLiteral(_)
                            | Expression::NumericLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::NullLiteral(_)
                    ) {
                        return None;
                    }
                }
                // `res` or unknown options fall back to runtime HTTPException
                _ => return None,
            }
        }
    }
    Some(InlineResponse {
        kind: InlineKind::Text,
        body_expr,
        status,
        status_expr: None,
        extra_headers: Vec::new(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: *has_user_call,
        is_async: false,
    })
}

/// Round 52: Lower general `throw <expr>;` statements inside Zero-Context route handlers
/// when no header/status mutations precede the throw. Tries fast-path `HTTPException`
/// lowering first, then falls back to `InlineKind::Throw` with `has_user_call = true`
/// so the outer/async `try { ... } catch (err)` always routes the error to `onError`.
fn parse_throw_stmt<'a>(
    arg: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
    allow_general_throw: bool,
) -> Option<InlineResponse> {
    if let Some(res) = parse_http_exception_throw(arg, ctx, wrapped, has_user_call) {
        return Some(res);
    }
    if !allow_general_throw {
        return None;
    }
    let mut reps = Vec::new();
    if !collect_ctx_replacements(arg, ctx, &mut reps, has_user_call) {
        return None;
    }
    let body_expr = inline_fast_decode_calls(&apply_span_replacements(wrapped, arg.span(), reps)?);
    *has_user_call = true;
    Some(InlineResponse {
        kind: InlineKind::Throw,
        body_expr,
        status: 500,
        status_expr: None,
        extra_headers: Vec::new(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: true,
        is_async: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_inline_return_expr<'a>(
    ret_expr: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    pre_status: Option<u16>,
    pre_status_expr: Option<String>,
    mut extra_headers: Vec<(String, String)>,
    mut preamble_items: Vec<PreambleItem>,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    has_early_returns: bool,
) -> Option<InlineResponse> {
    use oxc_ast::ast::Expression;
    let c_name = ctx.c_name;
    let params = ctx.params;

    // Optimization 48: Support `new Response(body, init?)` and `Response.json(data, init?)`
    if let Expression::NewExpression(ne) = ret_expr {
        if matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
            && ne.arguments.len() <= 2
            && preamble_items.is_empty()
        {
            let mut status = pre_status.unwrap_or(200);
            if ne.arguments.len() == 2 {
                let (st, hdrs) = parse_static_response_init(&ne.arguments[1])?;
                status = st;
                extra_headers.extend(hdrs);
            }
            let body_expr = if ne.arguments.is_empty() {
                "null".to_string()
            } else {
                let arg_expr = ne.arguments[0].as_expression()?;
                let mut replacements = Vec::new();
                if !collect_ctx_replacements(
                    arg_expr,
                    ctx,
                    &mut replacements,
                    has_user_call,
                ) {
                    return None;
                }
                inline_fast_decode_calls(&apply_span_replacements(
                    wrapped,
                    arg_expr.span(),
                    replacements,
                )?)
            };
            return Some(InlineResponse {
                kind: InlineKind::Body,
                body_expr,
                status,
                status_expr: None,
                extra_headers,
                dyn_headers: Vec::new(),
                preamble: Vec::new(),
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            });
        }
    }

    let Expression::CallExpression(call) = ret_expr else {
        return None;
    };

    // Round 95 (v0.7.10): Zero-Context AOT fusion for `hono/streaming` (`stream`, `streamText`, `streamSSE`).
    // Replaces Hono's double-buffered TransformStream + ReadableStream + per-request TextEncoder + WeakMap
    // with a single direct ReadableStream + shared TextEncoder + prebuilt static headers!
    if let (Expression::Identifier(callee_id), Some(omw)) = (&call.callee, ctx.official_mw) {
        let name = callee_id.name.as_str();
        let is_stream = omw.stream_fn.contains(name);
        let is_stream_text = omw.stream_text_fn.contains(name);
        let is_stream_sse = omw.stream_sse_fn.contains(name);
        if (is_stream || is_stream_text || is_stream_sse)
            && (2..=3).contains(&call.arguments.len())
            && matches!(
                call.arguments[0].as_expression(),
                Some(Expression::Identifier(id)) if id.name.as_str() == c_name
            )
        {
            let cb_expr = call.arguments[1].as_expression()?;
            let cb_src = &wrapped[cb_expr.span().start as usize..cb_expr.span().end as usize];
            if !js_has_free_ident(cb_src, c_name) {
                let err_src = if call.arguments.len() == 3 {
                    let err_expr = call.arguments[2].as_expression()?;
                    let s = &wrapped[err_expr.span().start as usize..err_expr.span().end as usize];
                    if js_has_free_ident(s, c_name) {
                        return None;
                    }
                    Some(s)
                } else {
                    None
                };
                let set_hdr = |hdrs: &mut Vec<(String, String)>, k: &str, v: &str| {
                    hdrs.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
                    hdrs.push((k.to_string(), v.to_string()));
                };
                if is_stream_text {
                    set_hdr(&mut extra_headers, "Content-Type", "text/plain; charset=UTF-8");
                    set_hdr(&mut extra_headers, "X-Content-Type-Options", "nosniff");
                    set_hdr(&mut extra_headers, "Transfer-Encoding", "chunked");
                } else if is_stream_sse {
                    set_hdr(&mut extra_headers, "Transfer-Encoding", "chunked");
                    set_hdr(&mut extra_headers, "Content-Type", "text/event-stream");
                    set_hdr(&mut extra_headers, "Cache-Control", "no-cache");
                    set_hdr(&mut extra_headers, "Connection", "keep-alive");
                }
                let helper = if is_stream_sse {
                    "__pyris_stream_sse"
                } else {
                    "__pyris_stream"
                };
                let body_expr = match err_src {
                    Some(es) => format!("{helper}({cb_src}, {es})"),
                    None => format!("{helper}({cb_src})"),
                };
                let preamble = render_preamble_items(preamble_items);
                *has_user_call = true;
                return Some(InlineResponse {
                    kind: InlineKind::Body,
                    body_expr,
                    status: pre_status.unwrap_or(200),
                    status_expr: None,
                    extra_headers,
                    dyn_headers: Vec::new(),
                    preamble,
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                });
            }
        }
        // Round 96 (v0.7.11): Zero-Context AOT fusion for `return proxy(input, init?)` from `hono/proxy`
        if omw.proxy_fn.contains(name)
            && (1..=2).contains(&call.arguments.len())
            && extra_headers.is_empty()
            && pre_status.is_none()
        {
            let mut replacements = Vec::new();
            let fn_sp = callee_id.span();
            replacements.push((
                fn_sp.start as usize,
                fn_sp.end as usize,
                "__pyris_proxy".to_string(),
            ));
            let arg0 = call.arguments[0].as_expression()?;
            if !collect_ctx_replacements(arg0, ctx, &mut replacements, has_user_call) {
                return None;
            }
            if call.arguments.len() == 2 {
                let arg1 = call.arguments[1].as_expression()?;
                if !collect_proxy_init_replacements(arg1, ctx, &mut replacements, has_user_call) {
                    return None;
                }
            }
            let body_expr = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                call.span(),
                replacements,
            )?);
            let preamble = render_preamble_items(preamble_items);
            *has_user_call = true;
            return Some(InlineResponse {
                kind: InlineKind::RawResponse,
                body_expr: format!("await {body_expr}"),
                status: 200,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: true,
                is_async: true,
            });
        }
    }

    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    let Expression::Identifier(obj) = &mem.object else {
        return None;
    };

    if obj.name.as_str() == "Response"
        && mem.property.name.as_str() == "json"
        && (1..=2).contains(&call.arguments.len())
        && preamble_items.is_empty()
    {
        let mut status = pre_status.unwrap_or(200);
        if call.arguments.len() == 2 {
            let (st, hdrs) = parse_static_response_init(&call.arguments[1])?;
            status = st;
            extra_headers.extend(hdrs);
        }
        let arg_expr = call.arguments[0].as_expression()?;
        let mut replacements = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rewritten = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let mut safe_raw_vars: HashSet<&str> = params
            .iter()
            .filter(|p| p.safe_raw)
            .map(|p| p.expr.as_str())
            .collect();
        if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
            safe_raw_vars.insert("__pyris_req_id");
        }
        let known_string_vars: HashSet<&str> =
            ctx.known_string_vars.iter().map(|s| s.as_str()).collect();
        let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
            format!("{pre_serialized:?}")
        } else if let Some(fast_tpl) =
            try_compile_fast_json_template(&rewritten, &safe_raw_vars, &known_string_vars)
        {
            simplify_header_coalesce(&inline_fast_decode_calls(&fast_tpl))
        } else {
            format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
        };
        return Some(InlineResponse {
            kind: InlineKind::Json,
            body_expr: body,
            status,
            status_expr: None,
            extra_headers,
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    if obj.name.as_str() == c_name
        && mem.property.name.as_str() == "notFound"
        && call.arguments.is_empty()
    {
        if !ctx.official_mw.is_some_and(|m| m.has_custom_not_found) {
            if !extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                extra_headers.push((
                    "content-type".to_string(),
                    "text/plain; charset=UTF-8".to_string(),
                ));
            }
            let preamble = render_preamble_items(preamble_items);
            return Some(InlineResponse {
                kind: InlineKind::Text,
                body_expr: "\"404 Not Found\"".to_string(),
                status: 404,
                status_expr: None,
                extra_headers,
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            });
        }
        if let Some(nf) = ctx.inlined_not_found {
            for (k, v) in &nf.extra_headers {
                if let Some(existing) = extra_headers
                    .iter_mut()
                    .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
                {
                    existing.1 = v.clone();
                } else {
                    extra_headers.push((k.clone(), v.clone()));
                }
            }
            let preamble = render_preamble_items(preamble_items);
            return Some(InlineResponse {
                kind: nf.kind.clone(),
                body_expr: nf.body_expr.clone(),
                status: nf.status,
                status_expr: nf.status_expr.clone(),
                extra_headers,
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call || nf.has_user_call,
                is_async: false,
            });
        }
    }

    if obj.name.as_str() != c_name || call.arguments.is_empty() || call.arguments.len() > 3 {
        return None;
    }
    let method_name = mem.property.name.as_str();
    if method_name == "redirect" && call.arguments.len() > 2 {
        return None;
    }
    let is_fused_render =
        method_name == "render" && renderer_mw.is_some() && call.arguments.len() <= 2;
    let mut status_expr: Option<String> = None;
    let mut arg_dyn_headers: Vec<(String, String, bool)> = Vec::new();
    let status = if method_name == "render" {
        if !is_fused_render {
            return None;
        }
        status_expr = pre_status_expr;
        pre_status.unwrap_or(200)
    } else if call.arguments.len() >= 2 {
        if method_name != "redirect"
            && matches!(
                call.arguments[1].as_expression(),
                Some(Expression::ObjectExpression(_))
            )
        {
            let Expression::ObjectExpression(init_obj) = call.arguments[1].as_expression()? else {
                unreachable!()
            };
            let (st, st_expr, hdrs, dhdrs) =
                parse_response_init_expr(init_obj, ctx, wrapped, has_user_call)?;
            status_expr = st_expr;
            for (hk, hv) in hdrs {
                let low = hk.to_ascii_lowercase();
                if low != "set-cookie" {
                    extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&low));
                }
                extra_headers.push((low, hv));
            }
            arg_dyn_headers.extend(dhdrs);
            st
        } else if let Some(st) = parse_static_status_arg(&call.arguments[1]) {
            st
        } else {
            // Round 105 (v0.8.5): Dynamic status expression in c.json/text/html/body/redirect
            let st_arg = call.arguments[1].as_expression()?;
            let mut st_reps = Vec::new();
            if !collect_ctx_replacements(st_arg, ctx, &mut st_reps, has_user_call) {
                return None;
            }
            status_expr = Some(inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                st_arg.span(),
                st_reps,
            )?));
            200
        }
    } else if method_name == "redirect" {
        302
    } else {
        status_expr = pre_status_expr;
        pre_status.unwrap_or(200)
    };
    // Optimization 22 + Round 105: Support 3rd-argument static & dynamic headers object
    if !is_fused_render && call.arguments.len() == 3 {
        let Expression::ObjectExpression(hobj) = call.arguments[2].as_expression()? else {
            return None;
        };
        let (arg_hdrs, arg_dhdrs) = parse_headers_object_expr(hobj, ctx, wrapped, has_user_call)?;
        for (hk, hv) in arg_hdrs {
            let low = hk.to_ascii_lowercase();
            if low != "set-cookie" {
                extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&low));
            }
            extra_headers.push((low, hv));
        }
        arg_dyn_headers.extend(arg_dhdrs);
    }
    let arg_expr = call.arguments[0].as_expression()?;

    if method_name == "redirect" {
        if status_expr.is_none() {
            if let Expression::StringLiteral(s) = arg_expr {
                let loc = s.value.as_str()?.to_string();
                let preamble = render_preamble_items(preamble_items);
                return Some(InlineResponse {
                    kind: InlineKind::RedirectStatic(loc),
                    body_expr: "null".to_string(),
                    status,
                    status_expr: None,
                    extra_headers,
                    dyn_headers: Vec::new(),
                    preamble,
                    steps: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                });
            }
        }
        if !extra_headers.is_empty() {
            return None;
        }
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            arg_expr.span(),
            replacements,
        )?);
        let preamble = render_preamble_items(preamble_items);
        return Some(InlineResponse {
            kind: InlineKind::RedirectDynamic,
            body_expr: rewritten,
            status,
            status_expr,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    let kind = match method_name {
        "text" => InlineKind::Text,
        "json" => InlineKind::Json,
        "html" => InlineKind::Html,
        "body" | "newResponse" => InlineKind::Body,
        "render" if is_fused_render => InlineKind::Html,
        _ => return None,
    };

    // If there is a single `const x = <expr>; return c.xxx(x);` (with no early returns),
    // fold `x` directly into arg so Fast-JSON template & constant pre-serialization still trigger!
    let (rewritten, preamble): (String, Vec<String>) = if !has_early_returns
        && preamble_items.len() == 1
        && matches!(
            (&preamble_items[0], arg_expr),
            (PreambleItem::Const { lhs, .. }, Expression::Identifier(id)) if id.name.as_str() == lhs
        )
    {
        let PreambleItem::Const { init, .. } = preamble_items.remove(0) else {
            unreachable!();
        };
        (init, Vec::new())
    } else {
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rw = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let pre = render_preamble_items(preamble_items);
        (rw, pre)
    };

    match kind {
        InlineKind::Text | InlineKind::Body => Some(InlineResponse {
            kind,
            body_expr: inline_fast_decode_calls(&rewritten),
            status,
            status_expr,
            extra_headers,
            dyn_headers: arg_dyn_headers,
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        }),
        InlineKind::Json => {
            let mut safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
                safe_raw_vars.insert("__pyris_req_id");
            }
            let known_string_vars: HashSet<&str> =
                ctx.known_string_vars.iter().map(|s| s.as_str()).collect();
            let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
                format!("{pre_serialized:?}")
            } else if let Some(fast_tpl) =
                try_compile_fast_json_template(&rewritten, &safe_raw_vars, &known_string_vars)
            {
                simplify_header_coalesce(&inline_fast_decode_calls(&fast_tpl))
            } else {
                format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
            };
            Some(InlineResponse {
                kind,
                body_expr: body,
                status,
                status_expr,
                extra_headers,
                dyn_headers: arg_dyn_headers,
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            })
        }
        InlineKind::Html => {
            use oxc_ast::ast::{ObjectPropertyKind, PropertyKey};
            let mut safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
                safe_raw_vars.insert("__pyris_req_id");
            }
            if is_fused_render {
                let renderer = renderer_mw?;
                let mut extra_render_props: HashMap<String, String> = HashMap::new();
                if call.arguments.len() == 2 {
                    let Some(Expression::ObjectExpression(pobj)) = call.arguments[1].as_expression()
                    else {
                        return None;
                    };
                    for prop in &pobj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str().to_string(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?.to_string()
                            }
                            _ => return None,
                        };
                        let mut p_reps = Vec::new();
                        if !collect_ctx_replacements(
                            &p.value,
                            ctx,
                            &mut p_reps,
                            has_user_call,
                        ) {
                            return None;
                        }
                        let val_js = apply_span_replacements(wrapped, p.value.span(), p_reps)?;
                        extra_render_props.insert(key, val_js);
                    }
                }
                let body_html = if let Some(compiled) =
                    jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars)
                {
                    compiled
                } else {
                    let t = rewritten.trim();
                    if t.starts_with('"') || t.starts_with('\'') {
                        jsx_aot::CompiledHtml::from_static_js_literal(t.to_string())
                    } else {
                        return None;
                    }
                };
                let fused =
                    renderer.fuse_with_body(&body_html, &extra_render_props, jsx_ctx, &safe_raw_vars)?;
                let user_call = fused.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&fused.js_expr),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: user_call,
                    is_async: fused.is_async,
                });
            }
            // Optimization 51 (Round 8-9): AOT-compile `hono/jsx` trees inside `c.html(<JSX>)`
            if let Some(compiled) = jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars) {
                let user_call = compiled.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&compiled.js_expr),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: user_call,
                    is_async: compiled.is_async,
                });
            }
            // Optimization 30: Allow arbitrary safe string expressions in `c.html(...)`
            // (Skip JSX/Promise-like expressions by requiring non-async safe expressions)
            let t = rewritten.trim();
            if t.starts_with('"')
                || t.starts_with('\'')
                || t.starts_with('`')
                || !*has_user_call
            {
                Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&rewritten),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                })
            } else {
                None
            }
        }
        InlineKind::RedirectStatic(_)
        | InlineKind::RedirectDynamic
        | InlineKind::RawResponse
        | InlineKind::Throw => {
            unreachable!()
        }
    }
}

pub(super) fn try_inline_dynamic_parts_with_jsx(
    js_code: &str,
    params: &[TrieParam],
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
) -> Option<InlineResponse> {
    try_inline_dynamic_parts_full(
        js_code,
        params,
        jsx_ctx,
        renderer_mw,
        &[],
        &[],
        &[],
        None,
        None,
        &[],
        None,
    )
}

/// AST-verified zero-context inlining for dynamic (and static) handlers, including
/// single-expression arrows, FunctionExpressions (#44), multi-statement blocks with
/// interleaved `const` / `await` / `waitUntil` / `if` early returns / `HTTPException`,
/// `c.status`/`c.header`, `setCookie`/`deleteCookie`, `getCookie`, `c.req.valid(...)`,
/// and promoted `c.get(key)` / `c.var.<key>` middleware variables.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_inline_dynamic_parts_full(
    js_code: &str,
    params: &[TrieParam],
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    valid_targets: &[&str],
    promoted_vars: &[(String, String)],
    known_string_vars: &[String],
    official_mw: Option<&OfficialMwBindings>,
    route_path: Option<&str>,
    matched_routes: &[(String, String, String)],
    inlined_not_found: Option<&InlineResponse>,
) -> Option<InlineResponse> {
    use oxc_ast::ast::{
        ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind,
    };

    // Round 74: Zero-Context + Zero-URL inlining for `app.mount()` fetch wrappers.
    if let Some(rest) = js_code
        .strip_prefix("(c) => (")
        .and_then(|s| s.strip_suffix(")(c.req.raw, c.env, c.executionCtx)"))
    {
        return Some(InlineResponse {
            kind: InlineKind::RawResponse,
            body_expr: format!("({rest})(request, env, executionCtx)"),
            status: 200,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: true,
            is_async: false,
        });
    }
    const MOUNT_PREFIX: &str = "(c) => { const __u = c.req.url, __ps = __u.indexOf(\"/\", 8), __q = __u.indexOf(\"?\", __ps); return (";
    if let Some(after_prefix) = js_code.strip_prefix(MOUNT_PREFIX) {
        if let Some((handler_src, tail)) = after_prefix.split_once(")(new Request(__u.slice(0, __ps) + (c.req.path.length === ") {
            if let Some((strip_len_str, _)) = tail.split_once(" ? ") {
                if let Ok(strip_len) = strip_len_str.parse::<usize>() {
                    return Some(InlineResponse {
                        kind: InlineKind::RawResponse,
                        body_expr: format!(
                            "({handler_src})(new Request(__url.slice(0, __pathStart) + (pathname.length === {strip_len} ? (__queryStart === -1 ? \"/\" : \"/\" + __url.slice(__queryStart)) : __url.slice(__pathStart + {strip_len})), request), env, executionCtx)"
                        ),
                        status: 200,
                        status_expr: None,
                        extra_headers: Vec::new(),
                        dyn_headers: Vec::new(),
                        preamble: Vec::new(),
                        steps: Vec::new(),
                        has_user_call: true,
                        is_async: false,
                    });
                }
            }
        }
    }

    let wrapped = format!("({js_code});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return None;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return None;
    };
    let expr = match &stmt.expression {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };
    let (is_async, c_name, arrow_expr_opt, func_body_opt) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.params.items.len() > 1 {
                return None;
            }
            let c_name = if arrow.params.items.is_empty() {
                "__pyris_no_ctx"
            } else {
                let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                    return None;
                };
                c_id.name.as_str()
            };
            match &arrow.body {
                ArrowFunctionBody::FunctionBody(body) => (arrow.r#async, c_name, None, Some(&**body)),
                _ => (arrow.r#async, c_name, arrow.body.as_expression(), None),
            }
        }
        // Optimization 44: Support `function(c) { ... }` and `async function(c) { ... }` handlers
        Expression::FunctionExpression(func) => {
            if func.r#generator || func.params.items.len() > 1 {
                return None;
            }
            let c_name = if func.params.items.is_empty() {
                "__pyris_no_ctx"
            } else {
                let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                    return None;
                };
                c_id.name.as_str()
            };
            (func.r#async, c_name, None, func.body.as_deref())
        }
        _ => return None,
    };

    let mut local_known_strings: Vec<String> = known_string_vars.to_vec();
    let mut local_string_or_nullish_vars: HashSet<String> = HashSet::new();
    let mut active_promoted_vars: Vec<(String, String)> = promoted_vars.to_vec();
    let mut handler_ctx_vars: HashMap<String, String> = HashMap::new();
    for p in params {
        if p.expr.starts_with("__s") && p.expr[3..].bytes().all(|b| b.is_ascii_digit()) {
            local_known_strings.push(p.expr.clone());
        }
    }
    macro_rules! make_ctx {
        () => {
            InlineCtx {
                c_name,
                params,
                allow_await: is_async,
                valid_targets,
                promoted_vars: &active_promoted_vars,
                known_string_vars: &local_known_strings,
                local_renames: &[],
                official_mw,
                route_path,
                matched_routes,
                allow_mw_var_placeholders: false,
                inlined_not_found,
                post_res_var: None,
            }
        };
    }

    let mut has_user_call = false;
    let mut preamble_items: Vec<PreambleItem> = Vec::new();
    let mut pre_status: Option<u16> = None;
    let mut pre_status_expr: Option<String> = None;
    let mut extra_headers: Vec<(String, String)> = Vec::new();
    let mut dyn_headers: Vec<(String, String, bool)> = Vec::new();
    let mut sc_counter: usize = 0;
    let mut cond_var_counter: usize = 0;
    let mut steps: Vec<InlinedStep> = Vec::new();

    let mut final_throw_res: Option<InlineResponse> = None;
    let ret_expr_opt = if let Some(e) = arrow_expr_opt {
        Some(e)
    } else if let Some(body) = func_body_opt {
        if body.statements.is_empty() {
            return None;
        }
        // Optimization 15, 21 & 43 + Round 13 + Round 16 + Round 18 + Round 20:
        // Support interleaved `const x = <safe_expr>;` (including destructuring patterns),
        // `await <safe_expr>;`, `c.executionCtx.waitUntil(...)`, `c.status(N);`, `c.header("k", "v");`,
        // `setCookie(c, ...)` / `deleteCookie(c, ...)`, early-return `if (<cond>) return c.xxx(...);`,
        // and `if (<cond>) throw new HTTPException(...);`
        for stmt in &body.statements[..body.statements.len() - 1] {
            match stmt {
                Statement::VariableDeclaration(vd) => {
                    let is_let = vd.kind == VariableDeclarationKind::Let;
                    if vd.kind != VariableDeclarationKind::Const && !is_let {
                        return None;
                    }
                    for decl in &vd.declarations {
                        if !is_safe_binding_pattern(&decl.id, c_name) {
                            return None;
                        }
                        let lhs_span = decl.id.span();
                        let lhs_src = wrapped.get(lhs_span.start as usize..lhs_span.end as usize)?;
                        if is_let {
                            if steps.is_empty() && !preamble_items.is_empty() {
                                for s in render_preamble_items(std::mem::take(&mut preamble_items))
                                {
                                    steps.push(InlinedStep::Stmt(s));
                                }
                            }
                            if let Some(init_expr) = decl.init.as_ref() {
                                let mut reps = Vec::new();
                                if !collect_ctx_replacements(
                                    init_expr,
                                    make_ctx!(),
                                    &mut reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                let rewritten_init =
                                    apply_span_replacements(&wrapped, init_expr.span(), reps)?;
                                steps.push(InlinedStep::Stmt(inline_fast_decode_calls(&format!(
                                    "let {lhs_src} = {rewritten_init};"
                                ))));
                            } else {
                                steps.push(InlinedStep::Stmt(format!("let {lhs_src};")));
                            }
                            continue;
                        }
                        let init_expr = decl.init.as_ref()?;
                        let mut reps = Vec::new();
                        if !collect_ctx_replacements(
                            init_expr,
                            make_ctx!(),
                            &mut reps,
                            &mut has_user_call,
                        ) {
                            return None;
                        }
                        let rewritten_init =
                            apply_span_replacements(&wrapped, init_expr.span(), reps)?;
                        if let BindingPattern::BindingIdentifier(id) = &decl.id {
                            let known_set: HashSet<String> =
                                local_known_strings.iter().cloned().collect();
                            if super::json_aot::is_guaranteed_string_expr(
                                &rewritten_init,
                                &known_set,
                            ) {
                                local_known_strings.push(id.name.to_string());
                            } else if super::json_aot::is_string_or_nullish_expr(
                                &rewritten_init,
                                &known_set,
                            ) {
                                local_string_or_nullish_vars.insert(id.name.to_string());
                            }
                        }
                        if steps.is_empty() {
                            preamble_items.push(PreambleItem::Const {
                                lhs: lhs_src.to_string(),
                                init: rewritten_init,
                            });
                        } else {
                            steps.push(InlinedStep::Stmt(inline_fast_decode_calls(&format!(
                                "const {lhs_src} = {rewritten_init};"
                            ))));
                        }
                    }
                }
                Statement::ExpressionStatement(es) => {
                    // Round 18 & 20: Standalone `await <safe_expr>;` in async handlers (e.g. `await c.env.KV.put(...)`)
                    // Round 94: `await setSignedCookie(c, name, val, secret, opt?)`
                    if is_async {
                        if let Expression::AwaitExpression(aw) = &es.expression {
                            if let Expression::CallExpression(call) = &aw.argument {
                                if let Expression::Identifier(fn_id) = &call.callee {
                                    if official_mw
                                        .is_some_and(|m| m.cookie_set_signed.contains(fn_id.name.as_str()))
                                        && (call.arguments.len() == 4 || call.arguments.len() == 5)
                                    {
                                        if !matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name) {
                                            return None;
                                        }
                                        let Some(Expression::StringLiteral(n_lit)) =
                                            call.arguments[1].as_expression()
                                        else {
                                            return None;
                                        };
                                        let (final_name, attrs_suffix) =
                                            serialize_static_cookie_parts(
                                                n_lit.value.as_str()?,
                                                call.arguments.get(4),
                                                false,
                                            )?;
                                        let val_expr = call.arguments[2].as_expression()?;
                                        let sec_expr = call.arguments[3].as_expression()?;
                                        let mut v_reps = Vec::new();
                                        if !collect_ctx_replacements(
                                            val_expr,
                                            make_ctx!(),
                                            &mut v_reps,
                                            &mut has_user_call,
                                        ) {
                                            return None;
                                        }
                                        let val_js = inline_fast_decode_calls(
                                            &apply_span_replacements(&wrapped, val_expr.span(), v_reps)?,
                                        );
                                        let mut s_reps = Vec::new();
                                        if !collect_ctx_replacements(
                                            sec_expr,
                                            make_ctx!(),
                                            &mut s_reps,
                                            &mut has_user_call,
                                        ) {
                                            return None;
                                        }
                                        let sec_js = inline_fast_decode_calls(
                                            &apply_span_replacements(&wrapped, sec_expr.span(), s_reps)?,
                                        );
                                        let sc_var = format!("__pyris_sc_{sc_counter}");
                                        sc_counter += 1;
                                        let init_expr = format!(
                                            "await __pyris_sign_cookie({final_name:?}, {val_js}, {sec_js}, {attrs_suffix:?})"
                                        );
                                        if steps.is_empty() {
                                            preamble_items.push(PreambleItem::Const {
                                                lhs: sc_var.clone(),
                                                init: init_expr,
                                            });
                                        } else {
                                            steps.push(InlinedStep::Stmt(format!(
                                                "const {sc_var} = {init_expr};"
                                            )));
                                        }
                                        dyn_headers.push(("set-cookie".to_string(), sc_var, true));
                                        continue;
                                    }
                                }
                            }
                            let mut reps = Vec::new();
                            if !collect_ctx_replacements(
                                &es.expression,
                                make_ctx!(),
                                &mut reps,
                                &mut has_user_call,
                            ) {
                                return None;
                            }
                            let rewritten =
                                apply_span_replacements(&wrapped, es.expression.span(), reps)?;
                            if steps.is_empty() {
                                preamble_items.push(PreambleItem::Stmt(rewritten));
                            } else {
                                steps.push(InlinedStep::Stmt(format!(
                                    "{};",
                                    inline_fast_decode_calls(&rewritten)
                                )));
                            }
                            continue;
                        }
                    }
                    let mut handled_expr_stmt = false;
                    if let Expression::CallExpression(call) = &es.expression {
                    // Round 16: Zero-context `setCookie(c, name, val, opt?)` & `deleteCookie(c, name, opt?)`
                    if let Expression::Identifier(fn_id) = &call.callee {
                        let fn_name = fn_id.name.as_str();
                        let is_set = official_mw.is_some_and(|m| m.cookie_set.contains(fn_name));
                        let is_del = official_mw.is_some_and(|m| m.cookie_delete.contains(fn_name));
                        let is_timing = official_mw.is_some_and(|m| {
                            m.timing_start.contains(fn_name)
                                || m.timing_end.contains(fn_name)
                                || m.timing_set.contains(fn_name)
                                || m.timing_wrap.contains(fn_name)
                        });
                        if is_timing {
                            let mut reps = Vec::new();
                            if !collect_ctx_replacements(
                                &es.expression,
                                make_ctx!(),
                                &mut reps,
                                &mut has_user_call,
                            ) {
                                return None;
                            }
                            let rewritten = apply_span_replacements(
                                &wrapped,
                                es.expression.span(),
                                reps,
                            )?;
                            if steps.is_empty() {
                                preamble_items.push(PreambleItem::Stmt(rewritten));
                            } else {
                                steps.push(InlinedStep::Stmt(format!(
                                    "{};",
                                    inline_fast_decode_calls(&rewritten)
                                )));
                            }
                            continue;
                        }
                        if is_set && (call.arguments.len() == 3 || call.arguments.len() == 4) {
                            if !matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name) {
                                return None;
                            }
                            let Some(Expression::StringLiteral(n_lit)) = call.arguments[1].as_expression() else {
                                return None;
                            };
                            if let Some(Expression::StringLiteral(v_lit)) = call.arguments[2].as_expression() {
                                let cookie = serialize_static_cookie(
                                    n_lit.value.as_str()?,
                                    v_lit.value.as_str()?,
                                    call.arguments.get(3),
                                    false,
                                )?;
                                if dyn_headers.iter().any(|(k, _, _)| k == "set-cookie") {
                                    dyn_headers.push(("set-cookie".to_string(), format!("{cookie:?}"), true));
                                } else {
                                    extra_headers.push(("set-cookie".to_string(), cookie));
                                }
                            } else {
                                let (final_name, attrs_suffix) = serialize_static_cookie_parts(
                                    n_lit.value.as_str()?,
                                    call.arguments.get(3),
                                    false,
                                )?;
                                let val_expr = call.arguments[2].as_expression()?;
                                let mut v_reps = Vec::new();
                                if !collect_ctx_replacements(
                                    val_expr,
                                    make_ctx!(),
                                    &mut v_reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                let val_js = inline_fast_decode_calls(&apply_span_replacements(
                                    &wrapped,
                                    val_expr.span(),
                                    v_reps,
                                )?);
                                dyn_headers.push((
                                    "set-cookie".to_string(),
                                    format!("{final_name:?} + \"=\" + encodeURIComponent({val_js}) + {attrs_suffix:?}"),
                                    true,
                                ));
                            }
                            continue;
                        } else if is_del && (call.arguments.len() == 2 || call.arguments.len() == 3) {
                            if !matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name) {
                                return None;
                            }
                            let Some(Expression::StringLiteral(n_lit)) = call.arguments[1].as_expression() else {
                                return None;
                            };
                            let cookie = serialize_static_cookie(
                                n_lit.value.as_str()?,
                                "",
                                call.arguments.get(2),
                                true,
                            )?;
                            if dyn_headers.iter().any(|(k, _, _)| k == "set-cookie") {
                                dyn_headers.push(("set-cookie".to_string(), format!("{cookie:?}"), true));
                            } else {
                                extra_headers.push(("set-cookie".to_string(), cookie));
                            }
                            continue;
                        }
                        if is_set || is_del {
                            return None;
                        }
                    } else if let Expression::StaticMemberExpression(mem) = &call.callee {
                    // Round 18 & 20: Zero-context `c.executionCtx.waitUntil(...)` / `passThroughOnException()`
                    if matches!(
                        mem.property.name.as_str(),
                        "waitUntil" | "passThroughOnException"
                    ) {
                        if let Expression::StaticMemberExpression(inner) = &mem.object {
                            if inner.property.name.as_str() == "executionCtx"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                            {
                                let mut reps = Vec::new();
                                if !collect_ctx_replacements(
                                    &es.expression,
                                    make_ctx!(),
                                    &mut reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                let rewritten = apply_span_replacements(
                                    &wrapped,
                                    es.expression.span(),
                                    reps,
                                )?;
                                if steps.is_empty() {
                                    preamble_items.push(PreambleItem::Stmt(rewritten));
                                } else {
                                    steps.push(InlinedStep::Stmt(format!(
                                        "{};",
                                        inline_fast_decode_calls(&rewritten)
                                    )));
                                }
                                continue;
                            }
                        }
                    }
                    if matches!(&mem.object, Expression::Identifier(obj) if obj.name.as_str() == c_name)
                    {
                    match mem.property.name.as_str() {
                        "status" if call.arguments.len() == 1 => {
                            if let Some(st) = parse_static_status_arg(&call.arguments[0]) {
                                pre_status = Some(st);
                                pre_status_expr = None;
                            } else {
                                let st_arg = call.arguments[0].as_expression()?;
                                let mut st_reps = Vec::new();
                                if !collect_ctx_replacements(
                                    st_arg,
                                    make_ctx!(),
                                    &mut st_reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                pre_status_expr = Some(inline_fast_decode_calls(
                                    &apply_span_replacements(&wrapped, st_arg.span(), st_reps)?,
                                ));
                            }
                            handled_expr_stmt = true;
                        }
                        "set" if call.arguments.len() == 2 => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key = k.value.as_str()?.to_string();
                            let val_expr = call.arguments[1].as_expression()?;
                            let mut val_reps = Vec::new();
                            if !collect_ctx_replacements(
                                val_expr,
                                make_ctx!(),
                                &mut val_reps,
                                &mut has_user_call,
                            ) {
                                return None;
                            }
                            let val_js = inline_fast_decode_calls(&apply_span_replacements(
                                &wrapped,
                                val_expr.span(),
                                val_reps,
                            )?);
                            if steps.is_empty() && !preamble_items.is_empty() {
                                for s in render_preamble_items(std::mem::take(&mut preamble_items))
                                {
                                    steps.push(InlinedStep::Stmt(s));
                                }
                            }
                            if let Some(existing_var) = handler_ctx_vars.get(&key) {
                                steps.push(InlinedStep::Stmt(format!("{existing_var} = {val_js};")));
                            } else {
                                let var = format!("__pyris_cv{cond_var_counter}");
                                cond_var_counter += 1;
                                steps.push(InlinedStep::Stmt(format!("let {var} = {val_js};")));
                                handler_ctx_vars.insert(key.clone(), var.clone());
                                active_promoted_vars.push((key, var));
                            }
                            handled_expr_stmt = true;
                        }
                        "header" if call.arguments.len() == 2 || call.arguments.len() == 3 => {
                            let append = if call.arguments.len() == 3 {
                                let Some(Expression::ObjectExpression(obj)) =
                                    call.arguments[2].as_expression()
                                else {
                                    return None;
                                };
                                let mut app_flag = false;
                                for prop in &obj.properties {
                                    let oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) = prop else {
                                        return None;
                                    };
                                    let key_name = match &p.key {
                                        oxc_ast::ast::PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        oxc_ast::ast::PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                        _ => return None,
                                    };
                                    if key_name == "append" {
                                        if let Expression::BooleanLiteral(b) = &p.value {
                                            app_flag = b.value;
                                        } else {
                                            return None;
                                        }
                                    } else {
                                        return None;
                                    }
                                }
                                app_flag
                            } else {
                                false
                            };
                            let val_expr = call.arguments[1].as_expression()?;
                            if let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            {
                                let low = k.value.as_str()?.to_ascii_lowercase();
                                let has_dyn_key =
                                    dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                                if let Expression::StringLiteral(v) = val_expr {
                                    let val = v.value.as_str()?.to_string();
                                    if append {
                                        if low == "set-cookie" && !has_dyn_key {
                                            extra_headers.push((low, val));
                                        } else {
                                            // Round 97 (v0.7.12): Support `{ append: true }` for any header via `dyn_headers`.
                                            dyn_headers.push((low, format!("{val:?}"), true));
                                        }
                                    } else if has_dyn_key {
                                        dyn_headers.push((low, format!("{val:?}"), false));
                                    } else {
                                        extra_headers.retain(|(ek, _)| ek != &low);
                                        dyn_headers.retain(|(dk, _, _)| dk != &low);
                                        extra_headers.push((low, val));
                                    }
                                } else {
                                    // Round 97 (v0.7.12): Dynamic `c.header(name, dynVal, { append? })` & `undefined` delete.
                                    if low == "content-type" && matches!(val_expr, Expression::Identifier(id) if id.name.as_str() == "undefined") {
                                        return None;
                                    }
                                    let mut val_reps = Vec::new();
                                    if !collect_ctx_replacements(
                                        val_expr,
                                        make_ctx!(),
                                        &mut val_reps,
                                        &mut has_user_call,
                                    ) {
                                        return None;
                                    }
                                    let val_js = inline_fast_decode_calls(&apply_span_replacements(
                                        &wrapped,
                                        val_expr.span(),
                                        val_reps,
                                    )?);
                                    if !append && !has_dyn_key {
                                        extra_headers.retain(|(ek, _)| ek != &low);
                                        dyn_headers.retain(|(dk, _, _)| dk != &low);
                                    }
                                    dyn_headers.push((low, val_js, append));
                                }
                            } else {
                                // Round 107 (v0.8.7): Dynamic header name `c.header(dynName, val, { append? })`
                                let key_expr = call.arguments[0].as_expression()?;
                                let mut key_reps = Vec::new();
                                if !collect_ctx_replacements(
                                    key_expr,
                                    make_ctx!(),
                                    &mut key_reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                let key_js = inline_fast_decode_calls(&apply_span_replacements(
                                    &wrapped,
                                    key_expr.span(),
                                    key_reps,
                                )?);
                                let val_js = if let Expression::StringLiteral(v) = val_expr {
                                    format!("{:?}", v.value.as_str()?)
                                } else {
                                    let mut val_reps = Vec::new();
                                    if !collect_ctx_replacements(
                                        val_expr,
                                        make_ctx!(),
                                        &mut val_reps,
                                        &mut has_user_call,
                                    ) {
                                        return None;
                                    }
                                    inline_fast_decode_calls(&apply_span_replacements(
                                        &wrapped,
                                        val_expr.span(),
                                        val_reps,
                                    )?)
                                };
                                if steps.is_empty() && !preamble_items.is_empty() {
                                    for s in
                                        render_preamble_items(std::mem::take(&mut preamble_items))
                                    {
                                        steps.push(InlinedStep::Stmt(s));
                                    }
                                }
                                let hk_var = format!("__pyris_hk{cond_var_counter}");
                                cond_var_counter += 1;
                                steps.push(InlinedStep::Stmt(format!("const {hk_var} = {key_js};")));
                                dyn_headers.push((format!("\0{hk_var}"), val_js, append));
                            }
                            handled_expr_stmt = true;
                        }
                        _ => return None,
                    }
                    }
                    }
                    }
                    // Round 100 (v0.8.0): Lift general expression/assignment statements (e.g. `x = ...`, `arr.push(...)`, `fn(...)`)
                    if !handled_expr_stmt {
                        let mut expr_reps = Vec::new();
                        if !collect_ctx_replacements(
                            &es.expression,
                            make_ctx!(),
                            &mut expr_reps,
                            &mut has_user_call,
                        ) {
                            return None;
                        }
                        let expr_js = inline_fast_decode_calls(&apply_span_replacements(
                            &wrapped,
                            es.expression.span(),
                            expr_reps,
                        )?);
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        has_user_call = true;
                        steps.push(InlinedStep::Stmt(format!("{expr_js};")));
                    }
                }
                // Optimization 43 + Round 20 + Round 100 + Round 101:
                // Early-return `if (<safe_cond>) { [stmts...] return/throw ... }`
                // OR non-returning `if (...) { ... } [else ...]` without `c`/`return`/`throw`.
                Statement::IfStatement(if_stmt) => {
                    let (er_prefix_stmts, er_tail_stmt): (&[Statement<'_>], Option<&Statement<'_>>) =
                        if if_stmt.alternate.is_none() {
                            match &if_stmt.consequent {
                                Statement::BlockStatement(blk) if !blk.body.is_empty() => {
                                    let last = blk.body.last().unwrap();
                                    if matches!(
                                        last,
                                        Statement::ReturnStatement(_) | Statement::ThrowStatement(_)
                                    ) {
                                        (&blk.body[..blk.body.len() - 1], Some(last))
                                    } else {
                                        (&[], None)
                                    }
                                }
                                s @ (Statement::ReturnStatement(_)
                                | Statement::ThrowStatement(_)) => (&[], Some(s)),
                                _ => (&[], None),
                            }
                        } else {
                            (&[], None)
                        };
                    let Some(branch_stmt) = er_tail_stmt else {
                        let lifted = lift_rewritten_non_returning_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                        )
                        .or_else(|| {
                            let cur_ctx = InlineCtx {
                                c_name,
                                params,
                                allow_await: is_async,
                                valid_targets,
                                promoted_vars: &[],
                                known_string_vars: &local_known_strings,
                                local_renames: &[],
                                official_mw,
                                route_path,
                                matched_routes,
                                allow_mw_var_placeholders: false,
                                inlined_not_found,
                                post_res_var: None,
                            };
                            lift_conditional_ctx_if(
                                if_stmt,
                                cur_ctx,
                                &wrapped,
                                c_name,
                                official_mw,
                                pre_status,
                                &mut pre_status_expr,
                                &mut dyn_headers,
                                &mut active_promoted_vars,
                                &mut handler_ctx_vars,
                                &mut cond_var_counter,
                                &mut has_user_call,
                            )
                        })?;
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        steps.push(InlinedStep::Stmt(lifted));
                        continue;
                    };
                    let mut cond_reps = Vec::new();
                    if !collect_ctx_replacements(
                        &if_stmt.test,
                        make_ctx!(),
                        &mut cond_reps,
                        &mut has_user_call,
                    ) {
                        return None;
                    }
                    let cond_js = inline_fast_decode_calls(&apply_span_replacements(
                        &wrapped,
                        if_stmt.test.span(),
                        cond_reps,
                    )?);
                    let mut er_stmts: Vec<String> = Vec::with_capacity(er_prefix_stmts.len());
                    let mut er_status = pre_status;
                    let mut er_status_expr = pre_status_expr.clone();
                    let mut er_extra_headers = extra_headers.clone();
                    let mut er_dyn_headers = dyn_headers.clone();
                    let mut er_promoted_vars = active_promoted_vars.clone();
                    let mut er_ctx_vars: Vec<(String, String)> = Vec::new();
                    lift_branch_prefix_stmts(
                        er_prefix_stmts,
                        make_ctx!(),
                        &wrapped,
                        c_name,
                        official_mw,
                        &mut er_status,
                        &mut er_status_expr,
                        &mut er_extra_headers,
                        &mut er_dyn_headers,
                        &mut er_promoted_vars,
                        &mut er_ctx_vars,
                        &mut cond_var_counter,
                        &mut er_stmts,
                        &mut has_user_call,
                    )?;
                    let er_ctx = InlineCtx {
                        promoted_vars: &er_promoted_vars,
                        ..make_ctx!()
                    };
                    let er_res = match branch_stmt {
                        Statement::ReturnStatement(rs) => {
                            let er_expr = rs.argument.as_ref()?;
                            let prev_extra_len = er_extra_headers.len();
                            let mut r = parse_inline_return_expr(
                                er_expr,
                                er_ctx,
                                &wrapped,
                                er_status,
                                er_status_expr,
                                er_extra_headers,
                                Vec::new(),
                                &mut has_user_call,
                                jsx_ctx,
                                renderer_mw,
                                false,
                            )?;
                            if matches!(r.kind, InlineKind::RedirectDynamic) {
                                return None;
                            }
                            let has_dyn_key = er_dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                            let mut trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
                            if has_dyn_key && r.extra_headers.len() > prev_extra_len {
                                for (k, v) in r.extra_headers.drain(prev_extra_len..) {
                                    trailing_arg_hdrs.push((k, format!("{v:?}"), false));
                                }
                            }
                            r.dyn_headers = er_dyn_headers
                                .into_iter()
                                .filter(|(dk, _, append)| {
                                    *append
                                        || dk.starts_with('\0')
                                        || !r
                                            .extra_headers
                                            .iter()
                                            .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
                                })
                                .chain(trailing_arg_hdrs)
                                .chain(std::mem::take(&mut r.dyn_headers))
                                .collect();
                            r
                        }
                        Statement::ThrowStatement(ts) => parse_throw_stmt(
                            &ts.argument,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                            er_extra_headers.is_empty()
                                && er_dyn_headers.is_empty()
                                && er_status.is_none(),
                        )?,
                        _ => return None,
                    };
                    for ident in super::json_aot::extract_guarded_typeof_string(&cond_js) {
                        if !local_known_strings.contains(&ident) {
                            local_known_strings.push(ident);
                        }
                    }
                    let guarded_header_ident: Option<String> =
                        if let Some((ident, _lit)) =
                            super::json_aot::extract_guarded_string_eq(&cond_js)
                        {
                            local_known_strings.push(ident.clone());
                            Some(ident)
                        } else if let Some(ident) = cond_js.trim().strip_prefix('!') {
                            let ident = ident.trim();
                            if local_string_or_nullish_vars.contains(ident) {
                                local_known_strings.push(ident.to_string());
                            }
                            if !ident.is_empty()
                                && ident
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
                            {
                                Some(ident.to_string())
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                    // Round 42: When `const x = (request.headers.get("...") ?? undefined);` is
                    // immediately followed by `if (!x) return/throw ...` or `if (x !== "lit") return/throw ...`
                    // and the early-return body does not reference `x`, `null` vs `undefined` is unobservable.
                    if let Some(g_ident) = guarded_header_ident {
                        if er_stmts.is_empty() && !er_res.body_expr.contains(&g_ident) {
                            let strip_hdr_undef = |expr: &str| -> Option<String> {
                                let inner = expr
                                    .trim()
                                    .strip_prefix('(')
                                    .and_then(|s| s.strip_suffix(')'))?
                                    .trim();
                                let base = inner.strip_suffix("?? undefined")?.trim();
                                if base.starts_with("request.headers.get(") && base.ends_with(')') {
                                    Some(base.to_string())
                                } else {
                                    None
                                }
                            };
                            if steps.is_empty() {
                                if let Some(PreambleItem::Const { lhs, init }) =
                                    preamble_items.last_mut()
                                {
                                    if lhs == &g_ident {
                                        if let Some(base) = strip_hdr_undef(init) {
                                            *init = base;
                                        }
                                    }
                                }
                            } else if let Some(InlinedStep::Stmt(last_stmt)) = steps.last_mut() {
                                let prefix = format!("const {g_ident} = ");
                                if let Some(rest) = last_stmt
                                    .strip_prefix(&prefix)
                                    .and_then(|s| s.strip_suffix(';'))
                                {
                                    if let Some(base) = strip_hdr_undef(rest) {
                                        *last_stmt = format!("{prefix}{base};");
                                    }
                                }
                            }
                        }
                    }
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(InlinedStep::EarlyReturn(EarlyReturn {
                        cond: cond_js,
                        stmts: er_stmts,
                        res: er_res,
                    }));
                }
                // Round 100, 101 & 103: Lift loops & non-returning `switch` statements,
                // rewriting safe nested `c.*` expressions (e.g. `c.req.*`, `c.env.*`, `c.var.*`) via AST spans.
                Statement::ForStatement(_)
                | Statement::ForOfStatement(_)
                | Statement::ForInStatement(_)
                | Statement::WhileStatement(_)
                | Statement::DoWhileStatement(_)
                | Statement::SwitchStatement(_) => {
                    let lifted = lift_rewritten_non_returning_stmt(
                        stmt,
                        make_ctx!(),
                        &wrapped,
                        &mut has_user_call,
                    )?;
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(InlinedStep::Stmt(lifted));
                }
                // Round 101 (v0.8.1): Non-terminal `try { ... } catch [(e)] { ... }`
                // Form B: Guard `try { ... } catch [(e)] { [stmts...] return/throw ...; }` (rewrites `c.req.*` in `try`)
                // Form A: Pure non-returning `try { ... } catch { ... } [finally { ... }]` without `c`/`return`/`throw`
                Statement::TryStatement(ts) => {
                    let is_guard_catch = ts.finalizer.is_none()
                        && ts.handler.as_ref().is_some_and(|h| {
                            matches!(
                                h.body.body.last(),
                                Some(
                                    Statement::ReturnStatement(_)
                                        | Statement::ThrowStatement(_)
                                )
                            )
                        });
                    if is_guard_catch {
                        let handler = ts.handler.as_ref()?;
                        let catch_var: Option<String> = match &handler.param {
                            None => None,
                            Some(cp) => match &cp.pattern {
                                BindingPattern::BindingIdentifier(id)
                                    if id.name.as_str() != c_name =>
                                {
                                    Some(id.name.to_string())
                                }
                                _ => return None,
                            },
                        };
                        let mut try_stmts: Vec<String> = Vec::with_capacity(ts.block.body.len());
                        for tstmt in &ts.block.body {
                            try_stmts.push(lift_simple_block_stmt(
                                tstmt,
                                make_ctx!(),
                                &wrapped,
                                c_name,
                                &mut has_user_call,
                            )?);
                        }
                        let mut catch_stmts: Vec<String> =
                            Vec::with_capacity(handler.body.body.len().saturating_sub(1));
                        let mut c_status = pre_status;
                        let mut c_status_expr = pre_status_expr.clone();
                        let mut c_extra_headers = extra_headers.clone();
                        let mut c_dyn_headers = dyn_headers.clone();
                        let mut c_promoted_vars = active_promoted_vars.clone();
                        let mut c_ctx_vars: Vec<(String, String)> = Vec::new();
                        lift_branch_prefix_stmts(
                            &handler.body.body[..handler.body.body.len() - 1],
                            make_ctx!(),
                            &wrapped,
                            c_name,
                            official_mw,
                            &mut c_status,
                            &mut c_status_expr,
                            &mut c_extra_headers,
                            &mut c_dyn_headers,
                            &mut c_promoted_vars,
                            &mut c_ctx_vars,
                            &mut cond_var_counter,
                            &mut catch_stmts,
                            &mut has_user_call,
                        )?;
                        let c_ctx = InlineCtx {
                            promoted_vars: &c_promoted_vars,
                            ..make_ctx!()
                        };
                        let catch_res = match handler.body.body.last()? {
                            Statement::ReturnStatement(rs) => {
                                let er_expr = rs.argument.as_ref()?;
                                let prev_extra_len = c_extra_headers.len();
                                let mut r = parse_inline_return_expr(
                                    er_expr,
                                    c_ctx,
                                    &wrapped,
                                    c_status,
                                    c_status_expr,
                                    c_extra_headers,
                                    Vec::new(),
                                    &mut has_user_call,
                                    jsx_ctx,
                                    renderer_mw,
                                    false,
                                )?;
                                if matches!(r.kind, InlineKind::RedirectDynamic) {
                                    return None;
                                }
                                let has_dyn_key =
                                    c_dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                                let mut trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
                                if has_dyn_key && r.extra_headers.len() > prev_extra_len {
                                    for (k, v) in r.extra_headers.drain(prev_extra_len..) {
                                        trailing_arg_hdrs.push((k, format!("{v:?}"), false));
                                    }
                                }
                                r.dyn_headers = c_dyn_headers
                                    .into_iter()
                                    .filter(|(dk, _, append)| {
                                        *append
                                            || dk.starts_with('\0')
                                            || !r
                                                .extra_headers
                                                .iter()
                                                .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
                                    })
                                    .chain(trailing_arg_hdrs)
                                    .chain(std::mem::take(&mut r.dyn_headers))
                                    .collect();
                                r
                            }
                            Statement::ThrowStatement(ts_err) => parse_throw_stmt(
                                &ts_err.argument,
                                c_ctx,
                                &wrapped,
                                &mut has_user_call,
                                c_extra_headers.is_empty()
                                    && c_dyn_headers.is_empty()
                                    && c_status.is_none(),
                            )?,
                            _ => return None,
                        };
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        has_user_call = true;
                        steps.push(InlinedStep::TryCatchReturn {
                            stmts: try_stmts,
                            catch_var,
                            catch_stmts,
                            res: Box::new(catch_res),
                        });
                    } else {
                        let lifted = lift_rewritten_non_returning_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                        )?;
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        steps.push(InlinedStep::Stmt(lifted));
                    }
                }
                _ => return None,
            }
        }
        match body.statements.last()? {
            Statement::ExpressionStatement(es) if body.statements.len() == 1 => Some(&es.expression),
            Statement::ReturnStatement(rs) => Some(rs.argument.as_ref()?),
            Statement::ThrowStatement(ts) => {
                final_throw_res = Some(parse_throw_stmt(
                    &ts.argument,
                    make_ctx!(),
                    &wrapped,
                    &mut has_user_call,
                    extra_headers.is_empty() && dyn_headers.is_empty() && pre_status.is_none(),
                )?);
                None
            }
            // Round 98 & 102: Terminal `if (cond) { [stmts/c.header/c.status...] return/throw } else [if ...] { ... }` chains
            Statement::IfStatement(if_stmt) if if_stmt.alternate.is_some() => {
                let mut cur_if = if_stmt;
                loop {
                    let (br_prefix, branch_stmt): (&[Statement<'_>], &Statement<'_>) =
                        match &cur_if.consequent {
                            Statement::BlockStatement(blk) if !blk.body.is_empty() => {
                                (&blk.body[..blk.body.len() - 1], blk.body.last().unwrap())
                            }
                            other => (&[], other),
                        };
                    let mut cond_reps = Vec::new();
                    if !collect_ctx_replacements(
                        &cur_if.test,
                        make_ctx!(),
                        &mut cond_reps,
                        &mut has_user_call,
                    ) {
                        return None;
                    }
                    let cond_js = inline_fast_decode_calls(&apply_span_replacements(
                        &wrapped,
                        cur_if.test.span(),
                        cond_reps,
                    )?);
                    let mut br_stmts: Vec<String> = Vec::with_capacity(br_prefix.len());
                    let mut br_status = pre_status;
                    let mut br_status_expr = pre_status_expr.clone();
                    let mut br_extra_headers = extra_headers.clone();
                    let mut br_dyn_headers = dyn_headers.clone();
                    let mut br_promoted_vars = active_promoted_vars.clone();
                    let mut br_ctx_vars: Vec<(String, String)> = Vec::new();
                    lift_branch_prefix_stmts(
                        br_prefix,
                        make_ctx!(),
                        &wrapped,
                        c_name,
                        official_mw,
                        &mut br_status,
                        &mut br_status_expr,
                        &mut br_extra_headers,
                        &mut br_dyn_headers,
                        &mut br_promoted_vars,
                        &mut br_ctx_vars,
                        &mut cond_var_counter,
                        &mut br_stmts,
                        &mut has_user_call,
                    )?;
                    let br_ctx = InlineCtx {
                        promoted_vars: &br_promoted_vars,
                        ..make_ctx!()
                    };
                    let er_res = match branch_stmt {
                        Statement::ReturnStatement(rs) => {
                            let er_expr = rs.argument.as_ref()?;
                            let prev_extra_len = br_extra_headers.len();
                            let mut r = parse_inline_return_expr(
                                er_expr,
                                br_ctx,
                                &wrapped,
                                br_status,
                                br_status_expr,
                                br_extra_headers,
                                Vec::new(),
                                &mut has_user_call,
                                jsx_ctx,
                                renderer_mw,
                                false,
                            )?;
                            if matches!(r.kind, InlineKind::RedirectDynamic) {
                                return None;
                            }
                            let has_dyn_key =
                                br_dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                            let mut trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
                            if has_dyn_key && r.extra_headers.len() > prev_extra_len {
                                for (k, v) in r.extra_headers.drain(prev_extra_len..) {
                                    trailing_arg_hdrs.push((k, format!("{v:?}"), false));
                                }
                            }
                            r.dyn_headers = br_dyn_headers
                                .into_iter()
                                .filter(|(dk, _, append)| {
                                    *append
                                        || dk.starts_with('\0')
                                        || !r
                                            .extra_headers
                                            .iter()
                                            .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
                                })
                                .chain(trailing_arg_hdrs)
                                .chain(std::mem::take(&mut r.dyn_headers))
                                .collect();
                            r
                        }
                        Statement::ThrowStatement(ts) => parse_throw_stmt(
                            &ts.argument,
                            br_ctx,
                            &wrapped,
                            &mut has_user_call,
                            br_extra_headers.is_empty()
                                && br_dyn_headers.is_empty()
                                && br_status.is_none(),
                        )?,
                        _ => return None,
                    };
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(InlinedStep::EarlyReturn(EarlyReturn {
                        cond: cond_js,
                        stmts: br_stmts,
                        res: er_res,
                    }));
                    let alt = cur_if.alternate.as_ref()?;
                    match alt {
                        Statement::IfStatement(next_if) if next_if.alternate.is_some() => {
                            cur_if = next_if;
                        }
                        _ => {
                            let (alt_prefix, alt_stmt): (&[Statement<'_>], &Statement<'_>) =
                                match alt {
                                    Statement::BlockStatement(blk) if !blk.body.is_empty() => {
                                        (&blk.body[..blk.body.len() - 1], blk.body.last().unwrap())
                                    }
                                    other => (&[], other),
                                };
                            let mut alt_stmts: Vec<String> = Vec::with_capacity(alt_prefix.len());
                            let mut alt_ctx_vars: Vec<(String, String)> = Vec::new();
                            let alt_base_ctx = InlineCtx {
                                c_name,
                                params,
                                allow_await: is_async,
                                valid_targets,
                                promoted_vars: &[],
                                known_string_vars: &local_known_strings,
                                local_renames: &[],
                                official_mw,
                                route_path,
                                matched_routes,
                                allow_mw_var_placeholders: false,
                                inlined_not_found,
                                post_res_var: None,
                            };
                            lift_branch_prefix_stmts(
                                alt_prefix,
                                alt_base_ctx,
                                &wrapped,
                                c_name,
                                official_mw,
                                &mut pre_status,
                                &mut pre_status_expr,
                                &mut extra_headers,
                                &mut dyn_headers,
                                &mut active_promoted_vars,
                                &mut alt_ctx_vars,
                                &mut cond_var_counter,
                                &mut alt_stmts,
                                &mut has_user_call,
                            )?;
                            for s in alt_stmts {
                                steps.push(InlinedStep::Stmt(s));
                            }
                            break match alt_stmt {
                                Statement::ReturnStatement(rs) => Some(rs.argument.as_ref()?),
                                Statement::ThrowStatement(ts) => {
                                    final_throw_res = Some(parse_throw_stmt(
                                        &ts.argument,
                                        make_ctx!(),
                                        &wrapped,
                                        &mut has_user_call,
                                        extra_headers.is_empty()
                                            && dyn_headers.is_empty()
                                            && pre_status.is_none(),
                                    )?);
                                    None
                                }
                                _ => return None,
                            };
                        }
                    }
                }
            }
            // Round 99 (v0.7.14): Terminal `switch (disc) { case ...: return/throw; default: return/throw; }`
            Statement::SwitchStatement(sw) => {
                let mut disc_reps = Vec::new();
                if !collect_ctx_replacements(
                    &sw.discriminant,
                    make_ctx!(),
                    &mut disc_reps,
                    &mut has_user_call,
                ) {
                    return None;
                }
                let disc_js = inline_fast_decode_calls(&apply_span_replacements(
                    &wrapped,
                    sw.discriminant.span(),
                    disc_reps,
                )?);
                let is_simple_disc = matches!(sw.discriminant, Expression::Identifier(_));
                let disc_ref = if is_simple_disc {
                    disc_js
                } else {
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(InlinedStep::Stmt(format!("const __pyris_sw = {disc_js};")));
                    "__pyris_sw".to_string()
                };
                let mut pending_tests: Vec<String> = Vec::new();
                let mut default_branch: Option<(&[Statement<'_>], &Statement<'_>)> = None;
                let mut seen_default = false;
                for case in &sw.cases {
                    if let Some(test_expr) = &case.test {
                        if seen_default {
                            return None;
                        }
                        let mut t_reps = Vec::new();
                        if !collect_ctx_replacements(
                            test_expr,
                            make_ctx!(),
                            &mut t_reps,
                            &mut has_user_call,
                        ) {
                            return None;
                        }
                        let t_js = inline_fast_decode_calls(&apply_span_replacements(
                            &wrapped,
                            test_expr.span(),
                            t_reps,
                        )?);
                        pending_tests.push(format!("{disc_ref} === ({t_js})"));
                    } else {
                        if seen_default || !pending_tests.is_empty() {
                            return None;
                        }
                        seen_default = true;
                    }
                    if case.consequent.is_empty() {
                        if seen_default {
                            return None;
                        }
                        continue;
                    }
                    let (case_prefix, branch_stmt): (&[Statement<'_>], &Statement<'_>) =
                        if case.consequent.len() == 1 {
                            match &case.consequent[0] {
                                Statement::BlockStatement(blk) if !blk.body.is_empty() => {
                                    (&blk.body[..blk.body.len() - 1], blk.body.last().unwrap())
                                }
                                other => (&[], other),
                            }
                        } else {
                            (
                                &case.consequent[..case.consequent.len() - 1],
                                case.consequent.last().unwrap(),
                            )
                        };
                    if seen_default {
                        default_branch = Some((case_prefix, branch_stmt));
                        continue;
                    }
                    let mut br_stmts: Vec<String> = Vec::with_capacity(case_prefix.len());
                    let mut br_status = pre_status;
                    let mut br_status_expr = pre_status_expr.clone();
                    let mut br_extra_headers = extra_headers.clone();
                    let mut br_dyn_headers = dyn_headers.clone();
                    let mut br_promoted_vars = active_promoted_vars.clone();
                    let mut br_ctx_vars: Vec<(String, String)> = Vec::new();
                    lift_branch_prefix_stmts(
                        case_prefix,
                        make_ctx!(),
                        &wrapped,
                        c_name,
                        official_mw,
                        &mut br_status,
                        &mut br_status_expr,
                        &mut br_extra_headers,
                        &mut br_dyn_headers,
                        &mut br_promoted_vars,
                        &mut br_ctx_vars,
                        &mut cond_var_counter,
                        &mut br_stmts,
                        &mut has_user_call,
                    )?;
                    let br_ctx = InlineCtx {
                        promoted_vars: &br_promoted_vars,
                        ..make_ctx!()
                    };
                    let er_res = match branch_stmt {
                        Statement::ReturnStatement(rs) => {
                            let er_expr = rs.argument.as_ref()?;
                            let prev_extra_len = br_extra_headers.len();
                            let mut r = parse_inline_return_expr(
                                er_expr,
                                br_ctx,
                                &wrapped,
                                br_status,
                                br_status_expr,
                                br_extra_headers,
                                Vec::new(),
                                &mut has_user_call,
                                jsx_ctx,
                                renderer_mw,
                                false,
                            )?;
                            if matches!(r.kind, InlineKind::RedirectDynamic) {
                                return None;
                            }
                            let has_dyn_key =
                                br_dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                            let mut trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
                            if has_dyn_key && r.extra_headers.len() > prev_extra_len {
                                for (k, v) in r.extra_headers.drain(prev_extra_len..) {
                                    trailing_arg_hdrs.push((k, format!("{v:?}"), false));
                                }
                            }
                            r.dyn_headers = br_dyn_headers
                                .into_iter()
                                .filter(|(dk, _, append)| {
                                    *append
                                        || dk.starts_with('\0')
                                        || !r
                                            .extra_headers
                                            .iter()
                                            .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
                                })
                                .chain(trailing_arg_hdrs)
                                .chain(std::mem::take(&mut r.dyn_headers))
                                .collect();
                            r
                        }
                        Statement::ThrowStatement(ts) => parse_throw_stmt(
                            &ts.argument,
                            br_ctx,
                            &wrapped,
                            &mut has_user_call,
                            br_extra_headers.is_empty()
                                && br_dyn_headers.is_empty()
                                && br_status.is_none(),
                        )?,
                        _ => return None,
                    };
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    let cond_js = std::mem::take(&mut pending_tests).join(" || ");
                    steps.push(InlinedStep::EarlyReturn(EarlyReturn {
                        cond: cond_js,
                        stmts: br_stmts,
                        res: er_res,
                    }));
                }
                if !pending_tests.is_empty() {
                    return None;
                }
                let (def_prefix, def) = default_branch?;
                let mut def_stmts: Vec<String> = Vec::with_capacity(def_prefix.len());
                let mut def_ctx_vars: Vec<(String, String)> = Vec::new();
                let def_base_ctx = InlineCtx {
                    c_name,
                    params,
                    allow_await: is_async,
                    valid_targets,
                    promoted_vars: &[],
                    known_string_vars: &local_known_strings,
                    local_renames: &[],
                    official_mw,
                    route_path,
                    matched_routes,
                    allow_mw_var_placeholders: false,
                    inlined_not_found,
                    post_res_var: None,
                };
                lift_branch_prefix_stmts(
                    def_prefix,
                    def_base_ctx,
                    &wrapped,
                    c_name,
                    official_mw,
                    &mut pre_status,
                    &mut pre_status_expr,
                    &mut extra_headers,
                    &mut dyn_headers,
                    &mut active_promoted_vars,
                    &mut def_ctx_vars,
                    &mut cond_var_counter,
                    &mut def_stmts,
                    &mut has_user_call,
                )?;
                if !def_stmts.is_empty() && steps.is_empty() && !preamble_items.is_empty() {
                    for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                        steps.push(InlinedStep::Stmt(s));
                    }
                }
                for s in def_stmts {
                    steps.push(InlinedStep::Stmt(s));
                }
                match def {
                    Statement::ReturnStatement(rs) => Some(rs.argument.as_ref()?),
                    Statement::ThrowStatement(ts) => {
                        final_throw_res = Some(parse_throw_stmt(
                            &ts.argument,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                            extra_headers.is_empty() && dyn_headers.is_empty() && pre_status.is_none(),
                        )?);
                        None
                    }
                    _ => return None,
                }
            }
            // Round 99 (v0.7.14): Terminal `try { [const ...] return c.xxx(...); } catch [(e)] { return/throw ...; }`
            Statement::TryStatement(ts) if ts.finalizer.is_none() => {
                let handler = ts.handler.as_ref()?;
                let catch_var = if let Some(param) = &handler.param {
                    let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                        return None;
                    };
                    if id.name.as_str() == c_name {
                        return None;
                    }
                    Some(id.name.as_str().to_string())
                } else {
                    None
                };
                if ts.block.body.is_empty() || handler.body.body.len() != 1 {
                    return None;
                }
                let mut try_stmts = Vec::new();
                let mut try_async = false;
                for st in &ts.block.body[..ts.block.body.len() - 1] {
                    let Statement::VariableDeclaration(vd) = st else {
                        return None;
                    };
                    if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                        return None;
                    }
                    let decl = &vd.declarations[0];
                    let init_expr = decl.init.as_ref()?;
                    let lhs = match &decl.id {
                        BindingPattern::BindingIdentifier(id) => {
                            if id.name.as_str() == c_name {
                                return None;
                            }
                            id.name.as_str().to_string()
                        }
                        BindingPattern::ObjectPattern(obj_pat) => {
                            if obj_pat.rest.is_some() || obj_pat.properties.is_empty() {
                                return None;
                            }
                            for p in &obj_pat.properties {
                                if let BindingPattern::BindingIdentifier(id) = &p.value {
                                    if id.name.as_str() == c_name {
                                        return None;
                                    }
                                } else {
                                    return None;
                                }
                            }
                            wrapped[obj_pat.span.start as usize..obj_pat.span.end as usize]
                                .to_string()
                        }
                        _ => return None,
                    };
                    let mut init_reps = Vec::new();
                    if !collect_ctx_replacements(
                        init_expr,
                        make_ctx!(),
                        &mut init_reps,
                        &mut has_user_call,
                    ) {
                        return None;
                    }
                    let init_js = inline_fast_decode_calls(&apply_span_replacements(
                        &wrapped,
                        init_expr.span(),
                        init_reps,
                    )?);
                    if init_js.contains("await ") {
                        try_async = true;
                    }
                    try_stmts.push(format!("const {lhs} = {init_js};"));
                }
                let Statement::ReturnStatement(try_rs) = ts.block.body.last()? else {
                    return None;
                };
                let try_ret_expr = try_rs.argument.as_ref()?;
                let prev_try_extra_len = extra_headers.len();
                let mut try_res = parse_inline_return_expr(
                    try_ret_expr,
                    make_ctx!(),
                    &wrapped,
                    pre_status,
                    pre_status_expr.clone(),
                    extra_headers.clone(),
                    Vec::new(),
                    &mut has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    true,
                )?;
                if matches!(try_res.kind, InlineKind::RedirectDynamic) {
                    return None;
                }
                if try_async {
                    try_res.is_async = true;
                }
                let has_try_dyn_key = dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
                let mut try_trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
                if has_try_dyn_key && try_res.extra_headers.len() > prev_try_extra_len {
                    for (k, v) in try_res.extra_headers.drain(prev_try_extra_len..) {
                        try_trailing_arg_hdrs.push((k, format!("{v:?}"), false));
                    }
                }
                try_res.dyn_headers = dyn_headers
                    .iter()
                    .filter(|(dk, _, append)| {
                        *append
                            || dk.starts_with('\0')
                            || !try_res
                                .extra_headers
                                .iter()
                                .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
                    })
                    .cloned()
                    .chain(try_trailing_arg_hdrs)
                    .chain(std::mem::take(&mut try_res.dyn_headers))
                    .collect();
                if steps.is_empty() && !preamble_items.is_empty() {
                    for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                        steps.push(InlinedStep::Stmt(s));
                    }
                }
                steps.push(InlinedStep::TryReturn {
                    stmts: try_stmts,
                    res: Box::new(try_res),
                    catch_var,
                });
                match &handler.body.body[0] {
                    Statement::ReturnStatement(rs) => Some(rs.argument.as_ref()?),
                    Statement::ThrowStatement(ts_err) => {
                        final_throw_res = Some(parse_throw_stmt(
                            &ts_err.argument,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                            extra_headers.is_empty() && dyn_headers.is_empty() && pre_status.is_none(),
                        )?);
                        None
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    } else {
        return None;
    };

    let prev_final_extra_len = extra_headers.len();
    let has_steps = !steps.is_empty();
    let mut res = if let Some(mut throw_res) = final_throw_res {
        if !preamble_items.is_empty() {
            throw_res.preamble = render_preamble_items(preamble_items);
        }
        throw_res
    } else {
        let ret_expr = ret_expr_opt?;
        parse_inline_return_expr(
            ret_expr,
            make_ctx!(),
            &wrapped,
            pre_status,
            pre_status_expr,
            extra_headers,
            preamble_items,
            &mut has_user_call,
            jsx_ctx,
            renderer_mw,
            has_steps || !dyn_headers.is_empty(),
        )?
    };
    let er_has_user = steps.iter().any(|s| match s {
        InlinedStep::EarlyReturn(e) => e.res.has_user_call,
        InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } => {
            res.has_user_call
        }
        InlinedStep::Stmt(_) => false,
    });
    let er_is_async = steps.iter().any(|s| match s {
        InlinedStep::EarlyReturn(e) => e.res.is_async,
        InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } => {
            res.is_async
        }
        InlinedStep::Stmt(_) => false,
    });
    res.steps = steps;
    let has_final_dyn_key = dyn_headers.iter().any(|(dk, _, _)| dk.starts_with('\0'));
    let mut final_trailing_arg_hdrs: Vec<(String, String, bool)> = Vec::new();
    if has_final_dyn_key && res.extra_headers.len() > prev_final_extra_len {
        for (k, v) in res.extra_headers.drain(prev_final_extra_len..) {
            final_trailing_arg_hdrs.push((k, format!("{v:?}"), false));
        }
    }
    res.dyn_headers = dyn_headers
        .into_iter()
        .filter(|(dk, _, append)| {
            *append
                || dk.starts_with('\0')
                || !res
                    .extra_headers
                    .iter()
                    .any(|(ek, _)| ek.eq_ignore_ascii_case(dk))
        })
        .chain(final_trailing_arg_hdrs)
        .chain(std::mem::take(&mut res.dyn_headers))
        .collect();
    res.has_user_call = res.has_user_call || er_has_user;
    res.is_async = is_async || res.is_async || er_is_async;
    if res.steps.is_empty() && matches!(res.kind, InlineKind::Html | InlineKind::Text | InlineKind::Json) {
        optimize_inlined_body(&mut res.body_expr, &mut res.preamble);
    }
    Some(res)
}

/// Round 101 (v0.8.1): Lift a single non-returning statement inside a guard `if` block
/// or `try`/`catch` block, rewriting safe `c.*` expressions via `collect_ctx_replacements`.
fn lift_simple_block_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    has_user_call: &mut bool,
) -> Option<String> {
    use oxc_ast::ast::{Statement, VariableDeclarationKind};
    use oxc_span::GetSpan;
    match stmt {
        Statement::VariableDeclaration(vd) => {
            let kw = match vd.kind {
                VariableDeclarationKind::Const => "const",
                VariableDeclarationKind::Let => "let",
                _ => return None,
            };
            let mut parts = Vec::with_capacity(vd.declarations.len());
            for decl in &vd.declarations {
                if !is_safe_binding_pattern(&decl.id, c_name) {
                    return None;
                }
                let lhs_span = decl.id.span();
                let lhs_src = wrapped.get(lhs_span.start as usize..lhs_span.end as usize)?;
                if let Some(init_expr) = decl.init.as_ref() {
                    let mut reps = Vec::new();
                    if !collect_ctx_replacements(init_expr, ctx, &mut reps, has_user_call) {
                        return None;
                    }
                    let init_js = inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        init_expr.span(),
                        reps,
                    )?);
                    parts.push(format!("{kw} {lhs_src} = {init_js};"));
                } else if kw == "let" {
                    parts.push(format!("let {lhs_src};"));
                } else {
                    return None;
                }
            }
            Some(parts.join(" "))
        }
        Statement::ExpressionStatement(es) => {
            let mut reps = Vec::new();
            if !collect_ctx_replacements(&es.expression, ctx, &mut reps, has_user_call) {
                return None;
            }
            let expr_js = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                es.expression.span(),
                reps,
            )?);
            *has_user_call = true;
            Some(format!("{expr_js};"))
        }
        Statement::IfStatement(_)
        | Statement::ForStatement(_)
        | Statement::ForOfStatement(_)
        | Statement::ForInStatement(_)
        | Statement::WhileStatement(_)
        | Statement::DoWhileStatement(_)
        | Statement::SwitchStatement(_)
        | Statement::TryStatement(_) => {
            lift_rewritten_non_returning_stmt(stmt, ctx, wrapped, has_user_call)
        }
        _ => None,
    }
}

/// Round 103 (v0.8.3): Recursively collect safe `c.*` span replacements inside a non-returning
/// statement (`if/else`, `for`, `for..of`, `for..in`, `while`, `do..while`, `switch`, `try/catch`).
/// Rejects `return`, `throw`, `c`-shadowing bindings, and unsupported `c.*` mutations.
fn collect_stmt_ctx_replacements(
    stmt: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    out: &mut Vec<(usize, usize, String)>,
    has_user_call: &mut bool,
    allow_return_throw: bool,
) -> bool {
    use oxc_ast::ast::{
        AssignmentTarget, BindingPattern, Expression, ForStatementInit, ForStatementLeft,
        Statement, VariableDeclarationKind,
    };
    let check_var_decl =
        |vd: &oxc_ast::ast::VariableDeclaration<'_>,
         out: &mut Vec<(usize, usize, String)>,
         has_user_call: &mut bool|
         -> bool {
            if !matches!(
                vd.kind,
                VariableDeclarationKind::Const | VariableDeclarationKind::Let
            ) {
                return false;
            }
            for decl in &vd.declarations {
                if !is_safe_binding_pattern(&decl.id, ctx.c_name) {
                    return false;
                }
                if let Some(init) = &decl.init {
                    if !collect_ctx_replacements(init, ctx, out, has_user_call) {
                        return false;
                    }
                }
            }
            true
        };
    let check_for_left =
        |left: &ForStatementLeft<'_>,
         out: &mut Vec<(usize, usize, String)>,
         has_user_call: &mut bool|
         -> bool {
            match left {
                ForStatementLeft::VariableDeclaration(vd) => check_var_decl(vd, out, has_user_call),
                other => match other.as_assignment_target() {
                    Some(AssignmentTarget::AssignmentTargetIdentifier(id)) => {
                        id.name.as_str() != ctx.c_name
                    }
                    Some(AssignmentTarget::StaticMemberExpression(m)) => {
                        !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                            && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                    }
                    Some(AssignmentTarget::ComputedMemberExpression(m)) => {
                        !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                            && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                            && collect_ctx_replacements(&m.expression, ctx, out, has_user_call)
                    }
                    _ => false,
                },
            }
        };
    match stmt {
        Statement::BlockStatement(blk) => blk
            .body
            .iter()
            .all(|s| collect_stmt_ctx_replacements(s, ctx, out, has_user_call, allow_return_throw)),
        Statement::EmptyStatement(_)
        | Statement::BreakStatement(_)
        | Statement::ContinueStatement(_) => true,
        Statement::ReturnStatement(rs) if allow_return_throw => rs
            .argument
            .as_ref()
            .is_none_or(|e| collect_ctx_replacements(e, ctx, out, has_user_call)),
        Statement::ThrowStatement(ts) if allow_return_throw => {
            collect_ctx_replacements(&ts.argument, ctx, out, has_user_call)
        }
        Statement::VariableDeclaration(vd) => check_var_decl(vd, out, has_user_call),
        Statement::ExpressionStatement(es) => {
            collect_ctx_replacements(&es.expression, ctx, out, has_user_call)
        }
        Statement::IfStatement(i) => {
            collect_ctx_replacements(&i.test, ctx, out, has_user_call)
                && collect_stmt_ctx_replacements(&i.consequent, ctx, out, has_user_call, allow_return_throw)
                && i.alternate
                    .as_ref()
                    .is_none_or(|alt| collect_stmt_ctx_replacements(alt, ctx, out, has_user_call, allow_return_throw))
        }
        Statement::ForStatement(f) => {
            let init_ok = match &f.init {
                None => true,
                Some(ForStatementInit::VariableDeclaration(vd)) => {
                    check_var_decl(vd, out, has_user_call)
                }
                Some(other) => other
                    .as_expression()
                    .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call)),
            };
            init_ok
                && f.test
                    .as_ref()
                    .is_none_or(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
                && f.update
                    .as_ref()
                    .is_none_or(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
                && collect_stmt_ctx_replacements(&f.body, ctx, out, has_user_call, allow_return_throw)
        }
        Statement::ForOfStatement(f) => {
            check_for_left(&f.left, out, has_user_call)
                && collect_ctx_replacements(&f.right, ctx, out, has_user_call)
                && collect_stmt_ctx_replacements(&f.body, ctx, out, has_user_call, allow_return_throw)
        }
        Statement::ForInStatement(f) => {
            check_for_left(&f.left, out, has_user_call)
                && collect_ctx_replacements(&f.right, ctx, out, has_user_call)
                && collect_stmt_ctx_replacements(&f.body, ctx, out, has_user_call, allow_return_throw)
        }
        Statement::WhileStatement(w) => {
            collect_ctx_replacements(&w.test, ctx, out, has_user_call)
                && collect_stmt_ctx_replacements(&w.body, ctx, out, has_user_call, allow_return_throw)
        }
        Statement::DoWhileStatement(d) => {
            collect_stmt_ctx_replacements(&d.body, ctx, out, has_user_call, allow_return_throw)
                && collect_ctx_replacements(&d.test, ctx, out, has_user_call)
        }
        Statement::SwitchStatement(sw) => {
            collect_ctx_replacements(&sw.discriminant, ctx, out, has_user_call)
                && sw.cases.iter().all(|case| {
                    case.test
                        .as_ref()
                        .is_none_or(|t| collect_ctx_replacements(t, ctx, out, has_user_call))
                        && case
                            .consequent
                            .iter()
                            .all(|s| collect_stmt_ctx_replacements(s, ctx, out, has_user_call, allow_return_throw))
                })
        }
        Statement::TryStatement(ts) => {
            ts.block
                .body
                .iter()
                .all(|s| collect_stmt_ctx_replacements(s, ctx, out, has_user_call, allow_return_throw))
                && ts.handler.as_ref().is_none_or(|h| {
                    let param_ok = match &h.param {
                        None => true,
                        Some(cp) => matches!(
                            &cp.pattern,
                            BindingPattern::BindingIdentifier(id) if id.name.as_str() != ctx.c_name
                        ),
                    };
                    param_ok
                        && h.body
                            .body
                            .iter()
                            .all(|s| collect_stmt_ctx_replacements(s, ctx, out, has_user_call, allow_return_throw))
                })
                && ts.finalizer.as_ref().is_none_or(|fin| {
                    fin.body
                        .iter()
                        .all(|s| collect_stmt_ctx_replacements(s, ctx, out, has_user_call, allow_return_throw))
                })
        }
        _ => false,
    }
}

/// Round 103 (v0.8.3): Lift a non-returning statement into JS, rewriting nested `c.*` expressions.
fn lift_rewritten_non_returning_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<String> {
    use oxc_span::GetSpan;
    let mut reps = Vec::new();
    if !collect_stmt_ctx_replacements(stmt, ctx, &mut reps, has_user_call, false) {
        return None;
    }
    let rewritten = inline_fast_decode_calls(&apply_span_replacements(wrapped, stmt.span(), reps)?);
    *has_user_call = true;
    let trimmed = rewritten.trim();
    if trimmed.ends_with('}') || trimmed.ends_with(';') {
        Some(trimmed.to_string())
    } else {
        Some(format!("{trimmed};"))
    }
}

/// Round 102 (v0.8.2): Lift prefix statements inside a returning/throwing branch (`if`, `else`,
/// `switch` case/default, `catch`), supporting branch-local `c.status(...)`, `c.header(...)`,
/// `setCookie(...)`, `deleteCookie(...)`, and general safe statements.
#[allow(clippy::too_many_arguments)]
fn lift_branch_prefix_stmts(
    prefix: &[oxc_ast::ast::Statement<'_>],
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    branch_status: &mut Option<u16>,
    branch_status_expr: &mut Option<String>,
    branch_extra_headers: &mut Vec<(String, String)>,
    branch_dyn_headers: &mut Vec<(String, String, bool)>,
    branch_promoted_vars: &mut Vec<(String, String)>,
    branch_ctx_vars: &mut Vec<(String, String)>,
    var_counter: &mut usize,
    branch_stmts: &mut Vec<String>,
    has_user_call: &mut bool,
) -> Option<()> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey, Statement};
    use oxc_span::GetSpan;
    for ps in prefix {
        let cur_ctx = InlineCtx {
            promoted_vars: branch_promoted_vars.as_slice(),
            ..ctx
        };
        if let Statement::ExpressionStatement(es) = ps {
            if let Expression::CallExpression(call) = &es.expression {
                if let Expression::Identifier(fn_id) = &call.callee {
                    let fn_name = fn_id.name.as_str();
                    let is_set = official_mw.is_some_and(|m| m.cookie_set.contains(fn_name));
                    let is_del = official_mw.is_some_and(|m| m.cookie_delete.contains(fn_name));
                    if is_set && (call.arguments.len() == 3 || call.arguments.len() == 4) {
                        if !matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name) {
                            return None;
                        }
                        let Some(Expression::StringLiteral(n_lit)) = call.arguments[1].as_expression() else {
                            return None;
                        };
                        if let Some(Expression::StringLiteral(v_lit)) = call.arguments[2].as_expression() {
                            let cookie = serialize_static_cookie(
                                n_lit.value.as_str()?,
                                v_lit.value.as_str()?,
                                call.arguments.get(3),
                                false,
                            )?;
                            if branch_dyn_headers.iter().any(|(k, _, _)| k == "set-cookie") {
                                branch_dyn_headers.push(("set-cookie".to_string(), format!("{cookie:?}"), true));
                            } else {
                                branch_extra_headers.push(("set-cookie".to_string(), cookie));
                            }
                        } else {
                            let (final_name, attrs_suffix) = serialize_static_cookie_parts(
                                n_lit.value.as_str()?,
                                call.arguments.get(3),
                                false,
                            )?;
                            let val_expr = call.arguments[2].as_expression()?;
                            let mut v_reps = Vec::new();
                            if !collect_ctx_replacements(val_expr, cur_ctx, &mut v_reps, has_user_call) {
                                return None;
                            }
                            let val_js = inline_fast_decode_calls(&apply_span_replacements(
                                wrapped,
                                val_expr.span(),
                                v_reps,
                            )?);
                            branch_dyn_headers.push((
                                "set-cookie".to_string(),
                                format!("{final_name:?} + \"=\" + encodeURIComponent({val_js}) + {attrs_suffix:?}"),
                                true,
                            ));
                        }
                        continue;
                    } else if is_del && (call.arguments.len() == 2 || call.arguments.len() == 3) {
                        if !matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name) {
                            return None;
                        }
                        let Some(Expression::StringLiteral(n_lit)) = call.arguments[1].as_expression() else {
                            return None;
                        };
                        let cookie = serialize_static_cookie(
                            n_lit.value.as_str()?,
                            "",
                            call.arguments.get(2),
                            true,
                        )?;
                        if branch_dyn_headers.iter().any(|(k, _, _)| k == "set-cookie") {
                            branch_dyn_headers.push(("set-cookie".to_string(), format!("{cookie:?}"), true));
                        } else {
                            branch_extra_headers.push(("set-cookie".to_string(), cookie));
                        }
                        continue;
                    } else if is_set || is_del {
                        return None;
                    }
                } else if let Expression::StaticMemberExpression(mem) = &call.callee {
                    if matches!(&mem.object, Expression::Identifier(obj) if obj.name.as_str() == c_name)
                    {
                        match mem.property.name.as_str() {
                            "set" if call.arguments.len() == 2 => {
                                let Some(Expression::StringLiteral(k)) =
                                    call.arguments[0].as_expression()
                                else {
                                    return None;
                                };
                                let key = k.value.as_str()?.to_string();
                                let val_expr = call.arguments[1].as_expression()?;
                                let mut val_reps = Vec::new();
                                if !collect_ctx_replacements(
                                    val_expr,
                                    cur_ctx,
                                    &mut val_reps,
                                    has_user_call,
                                ) {
                                    return None;
                                }
                                let val_js = inline_fast_decode_calls(&apply_span_replacements(
                                    wrapped,
                                    val_expr.span(),
                                    val_reps,
                                )?);
                                if let Some((_, existing_var)) =
                                    branch_ctx_vars.iter().find(|(bk, _)| bk == &key)
                                {
                                    branch_stmts.push(format!("{existing_var} = {val_js};"));
                                } else {
                                    let id = *var_counter;
                                    *var_counter += 1;
                                    let var = format!("__pyris_cv{id}");
                                    branch_stmts.push(format!("let {var} = {val_js};"));
                                    branch_ctx_vars.push((key.clone(), var.clone()));
                                    branch_promoted_vars.push((key, var));
                                }
                                continue;
                            }
                            "status" if call.arguments.len() == 1 => {
                                if let Some(st) = parse_static_status_arg(&call.arguments[0]) {
                                    *branch_status = Some(st);
                                    *branch_status_expr = None;
                                } else {
                                    let st_arg = call.arguments[0].as_expression()?;
                                    let mut st_reps = Vec::new();
                                    if !collect_ctx_replacements(st_arg, cur_ctx, &mut st_reps, has_user_call) {
                                        return None;
                                    }
                                    *branch_status_expr = Some(inline_fast_decode_calls(
                                        &apply_span_replacements(wrapped, st_arg.span(), st_reps)?,
                                    ));
                                }
                                continue;
                            }
                            "header" if call.arguments.len() == 2 || call.arguments.len() == 3 => {
                                let append = if call.arguments.len() == 3 {
                                    let Some(Expression::ObjectExpression(obj)) =
                                        call.arguments[2].as_expression()
                                    else {
                                        return None;
                                    };
                                    let mut app_flag = false;
                                    for prop in &obj.properties {
                                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                            return None;
                                        };
                                        let key_name = match &p.key {
                                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                            _ => return None,
                                        };
                                        if key_name == "append" {
                                            if let Expression::BooleanLiteral(b) = &p.value {
                                                app_flag = b.value;
                                            } else {
                                                return None;
                                            }
                                        } else {
                                            return None;
                                        }
                                    }
                                    app_flag
                                } else {
                                    false
                                };
                                let val_expr = call.arguments[1].as_expression()?;
                                if let Some(Expression::StringLiteral(k)) =
                                    call.arguments[0].as_expression()
                                {
                                    let low = k.value.as_str()?.to_ascii_lowercase();
                                    let has_dyn_key = branch_dyn_headers
                                        .iter()
                                        .any(|(dk, _, _)| dk.starts_with('\0'));
                                    if let Expression::StringLiteral(v) = val_expr {
                                        let val = v.value.as_str()?.to_string();
                                        if append {
                                            if low == "set-cookie" && !has_dyn_key {
                                                branch_extra_headers.push((low, val));
                                            } else {
                                                branch_dyn_headers.push((low, format!("{val:?}"), true));
                                            }
                                        } else if has_dyn_key {
                                            branch_dyn_headers.push((low, format!("{val:?}"), false));
                                        } else {
                                            branch_extra_headers.retain(|(ek, _)| ek != &low);
                                            branch_dyn_headers.retain(|(dk, _, _)| dk != &low);
                                            branch_extra_headers.push((low, val));
                                        }
                                    } else {
                                        if low == "content-type"
                                            && matches!(val_expr, Expression::Identifier(id) if id.name.as_str() == "undefined")
                                        {
                                            return None;
                                        }
                                        let mut val_reps = Vec::new();
                                        if !collect_ctx_replacements(
                                            val_expr,
                                            cur_ctx,
                                            &mut val_reps,
                                            has_user_call,
                                        ) {
                                            return None;
                                        }
                                        let val_js = inline_fast_decode_calls(
                                            &apply_span_replacements(wrapped, val_expr.span(), val_reps)?,
                                        );
                                        if !append && !has_dyn_key {
                                            branch_extra_headers.retain(|(ek, _)| ek != &low);
                                            branch_dyn_headers.retain(|(dk, _, _)| dk != &low);
                                        }
                                        branch_dyn_headers.push((low, val_js, append));
                                    }
                                } else {
                                    let key_expr = call.arguments[0].as_expression()?;
                                    let mut key_reps = Vec::new();
                                    if !collect_ctx_replacements(
                                        key_expr,
                                        cur_ctx,
                                        &mut key_reps,
                                        has_user_call,
                                    ) {
                                        return None;
                                    }
                                    let key_js = inline_fast_decode_calls(
                                        &apply_span_replacements(wrapped, key_expr.span(), key_reps)?,
                                    );
                                    let val_js = if let Expression::StringLiteral(v) = val_expr {
                                        format!("{:?}", v.value.as_str()?)
                                    } else {
                                        let mut val_reps = Vec::new();
                                        if !collect_ctx_replacements(
                                            val_expr,
                                            cur_ctx,
                                            &mut val_reps,
                                            has_user_call,
                                        ) {
                                            return None;
                                        }
                                        inline_fast_decode_calls(&apply_span_replacements(
                                            wrapped,
                                            val_expr.span(),
                                            val_reps,
                                        )?)
                                    };
                                    let id = *var_counter;
                                    *var_counter += 1;
                                    let hk_var = format!("__pyris_hk{id}");
                                    branch_stmts.push(format!("const {hk_var} = {key_js};"));
                                    branch_dyn_headers.push((format!("\0{hk_var}"), val_js, append));
                                }
                                continue;
                            }
                            _ => return None,
                        }
                    }
                }
            }
        }
        branch_stmts.push(lift_simple_block_stmt(ps, cur_ctx, wrapped, c_name, has_user_call)?);
    }
    Some(())
}

/// Round 106 (v0.8.6) & Round 107 (v0.8.7): Lift a non-returning `if (...) { ... } [else if ...] [else ...]`
/// that mutates `c.status(...)`, `c.header(...)`, `c.set(...)`, `setCookie(...)`, or `deleteCookie(...)`
/// into Zero-Context JS using conditional mutable variables (`__pyris_stN`, `__pyris_chdN`, `__pyris_chkN`, `__pyris_cvN`).
#[allow(clippy::too_many_arguments)]
fn lift_conditional_ctx_if(
    if_stmt: &oxc_ast::ast::IfStatement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &mut Option<String>,
    dyn_headers: &mut Vec<(String, String, bool)>,
    active_promoted_vars: &mut Vec<(String, String)>,
    handler_ctx_vars: &mut HashMap<String, String>,
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
) -> Option<String> {
    use oxc_ast::ast::Statement;
    use oxc_span::GetSpan;

    // 1. Flatten if / else if / else chain
    let test_ctx = InlineCtx {
        promoted_vars: active_promoted_vars.as_slice(),
        ..ctx
    };
    let mut raw_branches: Vec<(Option<String>, &[Statement<'_>])> = Vec::new();
    let mut cur: &oxc_ast::ast::IfStatement<'_> = if_stmt;
    loop {
        let mut cond_reps = Vec::new();
        if !collect_ctx_replacements(&cur.test, test_ctx, &mut cond_reps, has_user_call) {
            return None;
        }
        let cond_js = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            cur.test.span(),
            cond_reps,
        )?);
        let then_stmts: &[Statement<'_>] = match &cur.consequent {
            Statement::BlockStatement(b) => &b.body,
            s => std::slice::from_ref(s),
        };
        raw_branches.push((Some(cond_js), then_stmts));
        match &cur.alternate {
            None => break,
            Some(Statement::IfStatement(next_if)) => {
                cur = next_if;
            }
            Some(Statement::BlockStatement(b)) => {
                raw_branches.push((None, &b.body));
                break;
            }
            Some(s) => {
                raw_branches.push((None, std::slice::from_ref(s)));
                break;
            }
        }
    }

    // 2. Lift each branch with empty local status/header/ctx-var state
    struct LiftedCondBranch {
        cond: Option<String>,
        stmts: Vec<String>,
        status: Option<u16>,
        status_expr: Option<String>,
        extra_headers: Vec<(String, String)>,
        dyn_headers: Vec<(String, String, bool)>,
        ctx_vars: Vec<(String, String)>,
    }
    let mut branches: Vec<LiftedCondBranch> = Vec::with_capacity(raw_branches.len());
    for (cond, stmts) in raw_branches {
        let mut br_status: Option<u16> = None;
        let mut br_status_expr: Option<String> = None;
        let mut br_extra: Vec<(String, String)> = Vec::new();
        let mut br_dyn: Vec<(String, String, bool)> = Vec::new();
        let mut br_promoted = active_promoted_vars.clone();
        let mut br_ctx_vars: Vec<(String, String)> = Vec::new();
        let mut br_stmts: Vec<String> = Vec::new();
        lift_branch_prefix_stmts(
            stmts,
            ctx,
            wrapped,
            c_name,
            official_mw,
            &mut br_status,
            &mut br_status_expr,
            &mut br_extra,
            &mut br_dyn,
            &mut br_promoted,
            &mut br_ctx_vars,
            cond_var_counter,
            &mut br_stmts,
            has_user_call,
        )?;
        // Bail out if any branch explicitly passes `undefined`/`void 0` to delete a header
        if br_dyn.iter().any(|(_, v, append)| {
            !append && matches!(v.trim(), "undefined" | "void 0")
        }) {
            return None;
        }
        branches.push(LiftedCondBranch {
            cond,
            stmts: br_stmts,
            status: br_status,
            status_expr: br_status_expr,
            extra_headers: br_extra,
            dyn_headers: br_dyn,
            ctx_vars: br_ctx_vars,
        });
    }

    let mut decls: Vec<String> = Vec::new();

    // 3. Conditional status mutation -> `let __pyris_stN = <current>;`
    let any_status = branches
        .iter()
        .any(|b| b.status.is_some() || b.status_expr.is_some());
    if any_status {
        let id = *cond_var_counter;
        *cond_var_counter += 1;
        let st_var = format!("__pyris_st{id}");
        let init_st = pre_status_expr
            .clone()
            .unwrap_or_else(|| pre_status.unwrap_or(200).to_string());
        decls.push(format!("let {st_var} = {init_st};"));
        for b in &mut branches {
            if let Some(se) = b.status_expr.take() {
                b.stmts.push(format!("{st_var} = {se};"));
            } else if let Some(s) = b.status.take() {
                b.stmts.push(format!("{st_var} = {s};"));
            }
        }
        *pre_status_expr = Some(st_var);
    }

    // 3.5. Conditional `c.set(key, val)` mutations -> outer `let __pyris_cvN;`
    let mut cond_ctx_keys: Vec<String> = Vec::new();
    for b in &branches {
        for (k, _) in &b.ctx_vars {
            if !cond_ctx_keys.contains(k) {
                cond_ctx_keys.push(k.clone());
            }
        }
    }
    for key in cond_ctx_keys {
        let outer_var = if let Some(existing) = handler_ctx_vars.get(&key) {
            existing.clone()
        } else {
            let id = *cond_var_counter;
            *cond_var_counter += 1;
            let var = format!("__pyris_cv{id}");
            if let Some((_, prev_ident)) = active_promoted_vars.iter().rev().find(|(k, _)| k == &key)
            {
                decls.push(format!("let {var} = {prev_ident};"));
            } else {
                decls.push(format!("let {var};"));
            }
            handler_ctx_vars.insert(key.clone(), var.clone());
            active_promoted_vars.push((key.clone(), var.clone()));
            var
        };
        for b in &mut branches {
            if let Some((_, br_local_var)) = b.ctx_vars.iter().find(|(k, _)| k == &key) {
                b.stmts.push(format!("{outer_var} = {br_local_var};"));
            }
        }
    }

    // 4. Conditional non-append header mutations -> shared `let __pyris_chdN;` per unique key
    let mut set_key_vars: Vec<(String, String)> = Vec::new();
    let get_or_alloc_set_var = |key: &str,
                                set_key_vars: &mut Vec<(String, String)>,
                                decls: &mut Vec<String>,
                                counter: &mut usize|
     -> String {
        if let Some((_, v)) = set_key_vars.iter().find(|(k, _)| k == key) {
            return v.clone();
        }
        let id = *counter;
        *counter += 1;
        let var = format!("__pyris_chd{id}");
        decls.push(format!("let {var};"));
        set_key_vars.push((key.to_string(), var.clone()));
        var
    };

    let mut dyn_key_set_entries: Vec<(String, String)> = Vec::new();
    let mut append_entries: Vec<(String, String)> = Vec::new();
    for b in &mut branches {
        let extra = std::mem::take(&mut b.extra_headers);
        for (k, v) in extra {
            let low = k.to_ascii_lowercase();
            if low == "set-cookie" {
                let id = *cond_var_counter;
                *cond_var_counter += 1;
                let var = format!("__pyris_chd{id}");
                decls.push(format!("let {var};"));
                b.stmts.push(format!("{var} = {v:?};"));
                append_entries.push((low, var));
            } else {
                let var = get_or_alloc_set_var(&low, &mut set_key_vars, &mut decls, cond_var_counter);
                b.stmts.push(format!("{var} = {v:?};"));
            }
        }
        let dyn_h = std::mem::take(&mut b.dyn_headers);
        for (k, v_js, append) in dyn_h {
            if let Some(key_expr) = k.strip_prefix('\0') {
                let id = *cond_var_counter;
                *cond_var_counter += 1;
                let kvar = format!("__pyris_chk{id}");
                let vvar = format!("__pyris_chd{id}");
                decls.push(format!("let {kvar}; let {vvar};"));
                b.stmts.push(format!("{kvar} = {key_expr}; {vvar} = {v_js};"));
                if append {
                    append_entries.push((format!("\0{kvar}"), vvar));
                } else {
                    dyn_key_set_entries.push((format!("\0{kvar}"), vvar));
                }
                continue;
            }
            let low = k.to_ascii_lowercase();
            if append {
                let id = *cond_var_counter;
                *cond_var_counter += 1;
                let var = format!("__pyris_chd{id}");
                decls.push(format!("let {var};"));
                b.stmts.push(format!("{var} = {v_js};"));
                append_entries.push((low, var));
            } else {
                let var = get_or_alloc_set_var(&low, &mut set_key_vars, &mut decls, cond_var_counter);
                b.stmts.push(format!("{var} = {v_js};"));
            }
        }
    }

    for (k, var) in set_key_vars {
        dyn_headers.push((k, var, false));
    }
    for (k, var) in dyn_key_set_entries {
        dyn_headers.push((k, var, false));
    }
    for (k, var) in append_entries {
        dyn_headers.push((k, var, true));
    }

    // 5. Render JS
    let mut js = String::new();
    for d in decls {
        js.push_str(&d);
        js.push(' ');
    }
    for (idx, b) in branches.iter().enumerate() {
        let body_js = b.stmts.join(" ");
        match (&b.cond, idx) {
            (Some(c), 0) => js.push_str(&format!("if ({c}) {{ {body_js} }}")),
            (Some(c), _) => js.push_str(&format!(" else if ({c}) {{ {body_js} }}")),
            (None, _) => js.push_str(&format!(" else {{ {body_js} }}")),
        }
    }
    *has_user_call = true;
    Some(js)
}

/// Round 10: Inline top-level `__pyris_hmap(...)` calls into zero-closure `for` loops
/// and hoist repeated `__pyris_hesc_dec(__sN)` / inline-decoded param expressions via CSE.
fn optimize_inlined_body(body_expr: &mut String, preamble: &mut Vec<String>) {
    // Pass A: Inline unconditional `__pyris_hmap(ARR, (p0[, p1]) => BODY)` in `+`-concat chains
    if body_expr.contains("__pyris_hmap(") {
        inline_top_level_hmap_loops(body_expr, preamble);
    }

    // Pass B: CSE hoist repeated `__pyris_hesc_dec(__sN)` (2+ occurrences)
    if body_expr.contains("__pyris_hesc_dec(__s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let needle = b"__pyris_hesc_dec(__s";
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("__pyris_hesc_dec(__s") {
            let start = pos + rel;
            let num_start = start + needle.len();
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start && end < bytes.len() && bytes[end] == b')' {
                let var_num = &body_expr[num_start..end];
                *counts.entry(var_num.to_string()).or_insert(0) += 1;
                pos = end + 1;
            } else {
                pos = start + needle.len();
            }
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let call = format!("__pyris_hesc_dec(__s{var_num})");
                let hoisted = format!("__hd{var_num}");
                preamble.push(format!("const {hoisted} = {call};"));
                *body_expr = body_expr.replace(&call, &hoisted);
            }
        }
    }

    // Pass C: CSE hoist repeated `(__sN.indexOf("%") === -1 ? __sN : __pyris_decode(__sN))` (2+ occurrences)
    if body_expr.contains(".indexOf(\"%\") === -1 ? __s") {
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let bytes = body_expr.as_bytes();
        let mut pos = 0;
        while let Some(rel) = body_expr[pos..].find("(__s") {
            let start = pos + rel;
            let num_start = start + 4;
            let mut end = num_start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end > num_start {
                let var_num = &body_expr[num_start..end];
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                if body_expr[start..].starts_with(&full) {
                    *counts.entry(var_num.to_string()).or_insert(0) += 1;
                    pos = start + full.len();
                    continue;
                }
            }
            pos = start + 4;
        }
        for (var_num, cnt) in counts {
            if cnt >= 2 {
                let full = format!(
                    "(__s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num}))"
                );
                let hoisted = format!("__dp{var_num}");
                preamble.push(format!(
                    "const {hoisted} = __s{var_num}.indexOf(\"%\") === -1 ? __s{var_num} : __pyris_decode(__s{var_num});"
                ));
                *body_expr = body_expr.replace(&full, &hoisted);
            }
        }
    }
}

fn inline_top_level_hmap_loops(body_expr: &mut String, preamble: &mut Vec<String>) {
    use oxc_ast::ast::{ArrowFunctionBody, BinaryOperator, BindingPattern, Expression, Statement};
    use oxc_span::GetSpan;

    let wrapped = format!("({body_expr});");
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() || parsed.program.body.len() != 1 {
        return;
    }
    let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] else {
        return;
    };

    fn collect_hmap_in_add<'a>(
        expr: &'a Expression<'a>,
        wrapped: &str,
        out: &mut Vec<(usize, usize, String, Vec<String>, String, Option<(String, String)>)>,
    ) {
        match expr {
            Expression::ParenthesizedExpression(p) => collect_hmap_in_add(&p.expression, wrapped, out),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                collect_hmap_in_add(&b.left, wrapped, out);
                collect_hmap_in_add(&b.right, wrapped, out);
            }
            Expression::CallExpression(call) => {
                if !matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == "__pyris_hmap")
                    || call.arguments.len() != 2
                {
                    return;
                }
                let Some(arr_expr) = call.arguments[0].as_expression() else {
                    return;
                };
                let Some(cb_expr) = call.arguments[1].as_expression() else {
                    return;
                };
                let mut cb = cb_expr;
                while let Expression::ParenthesizedExpression(p) = cb {
                    cb = &p.expression;
                }
                let Expression::ArrowFunctionExpression(arrow) = cb else {
                    return;
                };
                if arrow.r#async || arrow.params.rest.is_some() || arrow.params.items.len() > 2 {
                    return;
                }
                let mut pnames = Vec::with_capacity(arrow.params.items.len());
                for item in &arrow.params.items {
                    let BindingPattern::BindingIdentifier(id) = &item.pattern else {
                        return;
                    };
                    pnames.push(id.name.as_str().to_string());
                }
                let body_node = match &arrow.body {
                    ArrowFunctionBody::FunctionBody(fb) => {
                        if fb.statements.len() != 1 {
                            return;
                        }
                        let Statement::ReturnStatement(r) = &fb.statements[0] else {
                            return;
                        };
                        let Some(arg) = r.argument.as_ref() else {
                            return;
                        };
                        arg
                    }
                    other => {
                        let Some(e) = other.as_expression() else {
                            return;
                        };
                        e
                    }
                };
                let cspan = call.span();
                let aspan = arr_expr.span();
                let mut unwrapped_body = body_node;
                while let Expression::ParenthesizedExpression(p) = unwrapped_body {
                    unwrapped_body = &p.expression;
                }
                let guarded = if let Expression::ConditionalExpression(cond) = unwrapped_body {
                    let mut alt = &cond.alternate;
                    while let Expression::ParenthesizedExpression(p) = alt {
                        alt = &p.expression;
                    }
                    if matches!(alt, Expression::StringLiteral(s) if s.value.as_str() == Some("")) {
                        let mut test = &cond.test;
                        while let Expression::ParenthesizedExpression(p) = test {
                            test = &p.expression;
                        }
                        let mut cons = &cond.consequent;
                        while let Expression::ParenthesizedExpression(p) = cons {
                            cons = &p.expression;
                        }
                        let tspan = test.span();
                        let kspan = cons.span();
                        Some((
                            wrapped[tspan.start as usize..tspan.end as usize].to_string(),
                            wrapped[kspan.start as usize..kspan.end as usize].to_string(),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let bspan = body_node.span();
                out.push((
                    cspan.start as usize,
                    cspan.end as usize,
                    wrapped[aspan.start as usize..aspan.end as usize].to_string(),
                    pnames,
                    wrapped[bspan.start as usize..bspan.end as usize].to_string(),
                    guarded,
                ));
            }
            _ => {}
        }
    }

    let mut found = Vec::new();
    collect_hmap_in_add(&stmt.expression, &wrapped, &mut found);
    if found.is_empty() {
        return;
    }

    found.sort_by_key(|f| f.0);
    let mut new_expr = String::with_capacity(body_expr.len());
    let mut cursor = 1usize; // skip leading '(' in `wrapped`
    let end_limit = wrapped.len() - 2; // exclude trailing `);`
    for (idx, (start, end, arr_src, pnames, loop_body, guarded)) in found.into_iter().enumerate() {
        if start < cursor || end > end_limit {
            return;
        }
        let m_var = format!("__m{idx}");
        let i_var = format!("__i{idx}");
        let a_var = format!("__a{idx}");
        let n_var = format!("__n{idx}");
        let bind_stmt = match pnames.len() {
            0 => String::new(),
            1 => format!("const {} = {a_var}[{i_var}]; ", pnames[0]),
            _ => format!("const {} = {a_var}[{i_var}], {} = {i_var}; ", pnames[0], pnames[1]),
        };
        // Round 11: Fuse a leading static string literal `"<ul ...>" + (__pyris_hmap(...))`
        // directly into `let __m0 = "<ul ...>";` to eliminate an extra rope concatenation.
        let seg = &wrapped[cursor..start];
        let mut init_val = "\"\"".to_string();
        let mut fused_prefix = false;
        if idx == 0 {
            let trimmed = seg.trim();
            if let Some(lit_part) = trimmed.strip_suffix("+ (").or_else(|| trimmed.strip_suffix('+'))
            {
                let lit_trim = lit_part.trim();
                if lit_trim.starts_with('"')
                    && lit_trim.ends_with('"')
                    && lit_trim.len() >= 2
                    && {
                        let b = lit_trim.as_bytes();
                        let mut i = 1;
                        let mut ok = true;
                        while i < b.len() - 1 {
                            if b[i] == b'\\' {
                                i += 2;
                                continue;
                            }
                            if b[i] == b'"' {
                                ok = false;
                                break;
                            }
                            i += 1;
                        }
                        ok
                    }
                {
                    // Also check if `(` was opened before `__pyris_hmap` and closed right after
                    let had_open_paren = trimmed.ends_with("+ (");
                    if !had_open_paren || wrapped[end..end_limit].starts_with(')') {
                        init_val = lit_trim.to_string();
                        fused_prefix = true;
                        new_expr.push_str(&m_var);
                        cursor = if had_open_paren { end + 1 } else { end };
                    }
                }
            }
        }
        let append_stmt = if let Some((cond_src, cons_src)) = guarded {
            format!("if ({cond_src}) {m_var} += {cons_src};")
        } else {
            format!("{m_var} += {loop_body};")
        };
        preamble.push(format!(
            "let {m_var} = {init_val}; for (let {i_var} = 0, {a_var} = {arr_src}, {n_var} = {a_var}.length; {i_var} < {n_var}; {i_var}++) {{ {bind_stmt}{append_stmt} }}"
        ));
        if !fused_prefix {
            if let Some(before_paren) = seg.strip_suffix('(') {
                if wrapped[end..end_limit].starts_with(')') {
                    new_expr.push_str(before_paren);
                    new_expr.push_str(&m_var);
                    cursor = end + 1;
                    continue;
                }
            }
            new_expr.push_str(seg);
            new_expr.push_str(&m_var);
            cursor = end;
        }
    }
    new_expr.push_str(&wrapped[cursor..end_limit]);
    *body_expr = new_expr;
}

fn apply_span_replacements(
    wrapped: &str,
    arg_span: oxc_span::Span,
    mut replacements: Vec<(usize, usize, String)>,
) -> Option<String> {
    let arg_start = arg_span.start as usize;
    let arg_end = arg_span.end as usize;
    let mut rewritten = wrapped[arg_start..arg_end].to_string();
    replacements.sort_by(|a, b| b.0.cmp(&a.0));
    for (s, e, rep) in replacements {
        let rel_s = s.checked_sub(arg_start)?;
        let rel_e = e.checked_sub(arg_start)?;
        if rel_e > rewritten.len() {
            return None;
        }
        rewritten.replace_range(rel_s..rel_e, &rep);
    }
    let simplified = simplify_header_coalesce(&rewritten);
    if let Some(folded) = try_fold_const_template_literal(&simplified) {
        return Some(folded);
    }
    Some(simplified)
}

fn match_c_param_call<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
) -> Option<&'a str> {
    use oxc_ast::ast::Expression;
    let Expression::CallExpression(call) = expr else {
        return None;
    };
    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    if mem.property.name.as_str() != "param" || call.arguments.len() != 1 {
        return None;
    }
    let is_c_param = match &mem.object {
        Expression::Identifier(id) => id.name.as_str() == c_name,
        Expression::StaticMemberExpression(inner) => {
            inner.property.name.as_str() == "req"
                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
        }
        _ => false,
    };
    if !is_c_param {
        return None;
    }
    if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression() {
        return lit.value.as_str();
    }
    None
}

fn collect_ctx_replacements(
    expr: &oxc_ast::ast::Expression<'_>,
    ctx: InlineCtx<'_>,
    out: &mut Vec<(usize, usize, String)>,
    has_user_call: &mut bool,
) -> bool {
    use oxc_ast::ast::{ArrayExpressionElement, Expression, LogicalOperator, ObjectPropertyKind};
    let c_name = ctx.c_name;
    let params = ctx.params;
    let allow_await = ctx.allow_await;

    match expr {
        Expression::Identifier(id) => {
            if id.name.as_str() == c_name {
                return false;
            }
            if let Some((_, renamed)) = ctx
                .local_renames
                .iter()
                .rev()
                .find(|(k, _)| k == id.name.as_str())
            {
                let sp = id.span();
                out.push((sp.start as usize, sp.end as usize, renamed.clone()));
            }
            true
        }
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::RegExpLiteral(_) => true,
        Expression::ParenthesizedExpression(p) => {
            collect_ctx_replacements(&p.expression, ctx, out, has_user_call)
        }
        Expression::UnaryExpression(u) => {
            collect_ctx_replacements(&u.argument, ctx, out, has_user_call)
        }
        Expression::AwaitExpression(aw) if allow_await => {
            *has_user_call = true;
            collect_ctx_replacements(&aw.argument, ctx, out, has_user_call)
        }
        Expression::BinaryExpression(b) => {
            collect_ctx_replacements(&b.left, ctx, out, has_user_call)
                && collect_ctx_replacements(&b.right, ctx, out, has_user_call)
        }
        Expression::LogicalExpression(l) => {
            // Optimization 10: Fold `c.req.param("k") ?? fallback` at compile time
            if l.operator == LogicalOperator::Coalesce {
                if let Some(key) = match_c_param_call(&l.left, c_name) {
                    if let Some(p) = params.iter().rev().find(|p| p.name == key) {
                        // Param is guaranteed present non-empty string -> drop `?? right`
                        let rep = if p.safe_raw {
                            p.expr.clone()
                        } else {
                            format!("__pyris_decode({})", p.expr)
                        };
                        let sp = l.span();
                        out.push((sp.start as usize, sp.end as usize, rep));
                        return true;
                    } else {
                        // Param is guaranteed undefined -> drop `left ??` and keep `right`
                        if !collect_ctx_replacements(&l.right, ctx, out, has_user_call) {
                            return false;
                        }
                        let lsp = l.span();
                        let rsp = l.right.span();
                        out.push((lsp.start as usize, rsp.start as usize, String::new()));
                        return true;
                    }
                }
            }
            collect_ctx_replacements(&l.left, ctx, out, has_user_call)
                && collect_ctx_replacements(&l.right, ctx, out, has_user_call)
        }
        Expression::ConditionalExpression(cond) => {
            collect_ctx_replacements(&cond.test, ctx, out, has_user_call)
                && collect_ctx_replacements(&cond.consequent, ctx, out, has_user_call)
                && collect_ctx_replacements(&cond.alternate, ctx, out, has_user_call)
        }
        Expression::TemplateLiteral(tpl) => tpl
            .expressions
            .iter()
            .all(|e| collect_ctx_replacements(e, ctx, out, has_user_call)),
        Expression::ArrayExpression(arr) => arr.elements.iter().all(|el| match el {
            ArrayExpressionElement::SpreadElement(sp) => {
                collect_ctx_replacements(&sp.argument, ctx, out, has_user_call)
            }
            ArrayExpressionElement::Elision(_) => true,
            other => other
                .as_expression()
                .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call)),
        }),
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| match prop {
            ObjectPropertyKind::ObjectProperty(p) => {
                if p.shorthand {
                    if let Expression::Identifier(id) = &p.value {
                        if id.name.as_str() == c_name {
                            return false;
                        }
                        if let Some((_, renamed)) = ctx
                            .local_renames
                            .iter()
                            .rev()
                            .find(|(k, _)| k == id.name.as_str())
                        {
                            let sp = p.span();
                            out.push((
                                sp.start as usize,
                                sp.end as usize,
                                format!("{}: {renamed}", id.name.as_str()),
                            ));
                            return true;
                        }
                    }
                }
                collect_ctx_replacements(&p.value, ctx, out, has_user_call)
            }
            ObjectPropertyKind::SpreadProperty(sp) => {
                collect_ctx_replacements(&sp.argument, ctx, out, has_user_call)
            }
            ObjectPropertyKind::MethodProperty(_) => false,
        }),
        Expression::StaticMemberExpression(mem) => {
            // Round 61 & 93: Inline `c.req.matchedRoutes.length` and `matchedRoutes(c).length` to compile-time integer literal
            if mem.property.name.as_str() == "length" {
                if let Expression::CallExpression(call) = &mem.object {
                    if let Expression::Identifier(fn_id) = &call.callee {
                        if ctx
                            .official_mw
                            .is_some_and(|m| m.matched_routes_fn.contains(fn_id.name.as_str()))
                            && call.arguments.len() == 1
                            && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                            && !ctx.matched_routes.is_empty()
                        {
                            let sp = mem.span();
                            out.push((
                                sp.start as usize,
                                sp.end as usize,
                                ctx.matched_routes.len().to_string(),
                            ));
                            return true;
                        }
                    }
                }
                if let Expression::StaticMemberExpression(mr) = &mem.object {
                    if mr.property.name.as_str() == "matchedRoutes" {
                        if let Expression::StaticMemberExpression(req) = &mr.object {
                            if matches!(&req.object, Expression::Identifier(obj) if obj.name.as_str() == c_name)
                                && req.property.name.as_str() == "req"
                            {
                                if let Some(rp) = ctx.route_path {
                                    let sp = mem.span();
                                    let len = if rp.is_empty() { "0" } else { "1" };
                                    out.push((sp.start as usize, sp.end as usize, len.to_string()));
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
            // Check `c.req.path` / `c.req.method` / `c.req.url` / `c.req.raw` / `c.req.routePath` / `c.req.matchedRoutes`
            if let Expression::StaticMemberExpression(inner) = &mem.object {
                if let Expression::Identifier(obj) = &inner.object {
                    if obj.name.as_str() == c_name && inner.property.name.as_str() == "req" {
                        let replacement = match mem.property.name.as_str() {
                            "path" => Some("pathname".to_string()),
                            "method" => Some("method".to_string()),
                            "url" => Some("__url".to_string()),
                            // Optimization 35: Inline `c.req.raw` directly to `request`
                            "raw" => Some("request".to_string()),
                            // Round 61: Zero-Context `c.req.routePath` and `c.req.matchedRoutes`
                            "routePath" => ctx.route_path.map(|rp| format!("{rp:?}")),
                            "matchedRoutes" => ctx.route_path.map(|rp| {
                                if rp.is_empty() {
                                    "[]".to_string()
                                } else {
                                    format!("[{{ path: {rp:?}, method: method, basePath: \"\" }}]")
                                }
                            }),
                            _ => None,
                        };
                        if let Some(rep) = replacement {
                            let sp = mem.span();
                            out.push((sp.start as usize, sp.end as usize, rep));
                            return true;
                        }
                        return false;
                    }
                    // Round 22 & 23: Inline `c.var.<key>` for promoted middleware variables
                    if obj.name.as_str() == c_name && inner.property.name.as_str() == "var" {
                        let prop = mem.property.name.as_str();
                        if let Some((_, ident)) =
                            ctx.promoted_vars.iter().rev().find(|(k, _)| k == prop)
                        {
                            let sp = mem.span();
                            out.push((sp.start as usize, sp.end as usize, ident.clone()));
                            return true;
                        }
                        if ctx.allow_mw_var_placeholders && !prop.is_empty() {
                            let sp = mem.span();
                            out.push((
                                sp.start as usize,
                                sp.end as usize,
                                encode_mw_var_placeholder(prop),
                            ));
                            return true;
                        }
                        return false;
                    }
                    // v1.1.0: Post-`await next()` read-only `c.res.{status,statusText,ok,redirected,type,url}`
                    if obj.name.as_str() == c_name && inner.property.name.as_str() == "res" {
                        if let Some(res_var) = ctx.post_res_var {
                            let prop = mem.property.name.as_str();
                            if matches!(
                                prop,
                                "status" | "statusText" | "ok" | "redirected" | "type" | "url"
                            ) {
                                let sp = mem.span();
                                out.push((
                                    sp.start as usize,
                                    sp.end as usize,
                                    format!("{res_var}.{prop}"),
                                ));
                                return true;
                            }
                        }
                        return false;
                    }
                }
            }
            if let Expression::Identifier(obj) = &mem.object {
                if obj.name.as_str() == c_name {
                    // Optimization 36: Inline `c.env` and `c.executionCtx` directly to Worker args
                    let replacement = match mem.property.name.as_str() {
                        "env" => Some("env"),
                        "executionCtx" => {
                            *has_user_call = true;
                            Some("(executionCtx || __pyris_no_ectx())")
                        }
                        _ => None,
                    };
                    if let Some(rep) = replacement {
                        let sp = mem.span();
                        out.push((sp.start as usize, sp.end as usize, rep.to_string()));
                        return true;
                    }
                    return false;
                }
            }
            collect_ctx_replacements(&mem.object, ctx, out, has_user_call)
        }
        Expression::ComputedMemberExpression(mem) => {
            collect_ctx_replacements(&mem.object, ctx, out, has_user_call)
                && collect_ctx_replacements(&mem.expression, ctx, out, has_user_call)
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if matches!(
                    mem.property.name.as_str(),
                    "waitUntil" | "passThroughOnException"
                ) {
                    if let Expression::StaticMemberExpression(inner) = &mem.object {
                        if inner.property.name.as_str() == "executionCtx"
                            && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                        {
                            *has_user_call = true;
                            let call_sp = call.span();
                            let callee_sp = mem.span();
                            out.push((
                                call_sp.start as usize,
                                callee_sp.end as usize,
                                format!(
                                    "(!executionCtx && __pyris_no_ectx(), executionCtx.{}",
                                    mem.property.name
                                ),
                            ));
                            for arg in &call.arguments {
                                let Some(e) = arg.as_expression() else {
                                    return false;
                                };
                                if !collect_ctx_replacements(e, ctx, out, has_user_call) {
                                    return false;
                                };
                            }
                            out.push((
                                call_sp.end as usize,
                                call_sp.end as usize,
                                ")".to_string(),
                            ));
                            return true;
                        }
                    }
                }
                // v1.1.0: Post-`await next()` `c.res.headers.get(...)` / `c.res.headers.has(...)`
                if let Some(res_var) = ctx.post_res_var {
                    if matches!(mem.property.name.as_str(), "get" | "has")
                        && call.arguments.len() == 1
                    {
                        if let Expression::StaticMemberExpression(hdrs) = &mem.object {
                            if hdrs.property.name.as_str() == "headers" {
                                if let Expression::StaticMemberExpression(res_m) = &hdrs.object {
                                    if res_m.property.name.as_str() == "res"
                                        && matches!(&res_m.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                                    {
                                        if let Some(arg_expr) = call.arguments[0].as_expression() {
                                            let callee_sp = mem.span();
                                            out.push((
                                                callee_sp.start as usize,
                                                callee_sp.end as usize,
                                                format!("{res_var}.headers.{}", mem.property.name),
                                            ));
                                            return collect_ctx_replacements(
                                                arg_expr,
                                                ctx,
                                                out,
                                                has_user_call,
                                            );
                                        }
                                        return false;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Round 16: Zero-context `getCookie(c, "name", prefix?)`
            if let Expression::Identifier(fn_id) = &call.callee {
                if ctx
                    .official_mw
                    .is_some_and(|m| m.cookie_get.contains(fn_id.name.as_str()))
                {
                    if call.arguments.len() == 1
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        let sp = call.span();
                        out.push((
                            sp.start as usize,
                            sp.end as usize,
                            "__pyris_cookies_obj(request)".to_string(),
                        ));
                        return true;
                    }
                    if (call.arguments.len() == 2 || call.arguments.len() == 3)
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        if let Some(Expression::StringLiteral(k_lit)) =
                            call.arguments[1].as_expression()
                        {
                            if let Some(key) = k_lit.value.as_str() {
                                let final_key = if call.arguments.len() == 3 {
                                    let Some(Expression::StringLiteral(p_lit)) =
                                        call.arguments[2].as_expression()
                                    else {
                                        return false;
                                    };
                                    match p_lit.value.as_str() {
                                        Some("secure") => format!("__Secure-{key}"),
                                        Some("host") => format!("__Host-{key}"),
                                        _ => return false,
                                    }
                                } else {
                                    key.to_string()
                                };
                                let sp = call.span();
                                out.push((
                                    sp.start as usize,
                                    sp.end as usize,
                                    format!("__pyris_get_cookie(request, {final_key:?})"),
                                ));
                                return true;
                            }
                        } else if call.arguments.len() == 2 {
                            // Round 104 (v0.8.4): Dynamic `getCookie(c, dynKey)`
                            if let Some(arg_expr) = call.arguments[1].as_expression() {
                                let call_sp = call.span();
                                let arg_sp = arg_expr.span();
                                out.push((
                                    call_sp.start as usize,
                                    arg_sp.start as usize,
                                    "__pyris_cookie_dyn(request, ".to_string(),
                                ));
                                if !collect_ctx_replacements(arg_expr, ctx, out, has_user_call) {
                                    return false;
                                }
                                out.push((
                                    arg_sp.end as usize,
                                    call_sp.end as usize,
                                    ")".to_string(),
                                ));
                                return true;
                            }
                        }
                    }
                    return false;
                }
                // Round 94 (v0.7.9): Zero-context `getSignedCookie(c, secret, name?, prefix?)`
                if ctx
                    .official_mw
                    .is_some_and(|m| m.cookie_get_signed.contains(fn_id.name.as_str()))
                {
                    let first_is_c = matches!(
                        call.arguments.first().and_then(|a| a.as_expression()),
                        Some(Expression::Identifier(id)) if id.name.as_str() == c_name
                    );
                    if !first_is_c {
                        return false;
                    }
                    if call.arguments.len() == 2 {
                        let Some(sec_expr) = call.arguments[1].as_expression() else {
                            return false;
                        };
                        let fn_sp = fn_id.span();
                        out.push((
                            fn_sp.start as usize,
                            fn_sp.end as usize,
                            "__pyris_get_signed_cookies".to_string(),
                        ));
                        let arg0_sp = call.arguments[0].span();
                        out.push((
                            arg0_sp.start as usize,
                            arg0_sp.end as usize,
                            "request".to_string(),
                        ));
                        return collect_ctx_replacements(sec_expr, ctx, out, has_user_call);
                    }
                    if call.arguments.len() == 3 || call.arguments.len() == 4 {
                        let Some(sec_expr) = call.arguments[1].as_expression() else {
                            return false;
                        };
                        let Some(name_expr) = call.arguments[2].as_expression() else {
                            return false;
                        };
                        if call.arguments.len() == 4 {
                            let (
                                Expression::StringLiteral(k_lit),
                                Some(Expression::StringLiteral(p_lit)),
                            ) = (name_expr, call.arguments[3].as_expression())
                            else {
                                return false;
                            };
                            let Some(key) = k_lit.value.as_str() else {
                                return false;
                            };
                            let final_key = match p_lit.value.as_str() {
                                Some("secure") => format!("__Secure-{key}"),
                                Some("host") => format!("__Host-{key}"),
                                _ => return false,
                            };
                            let fn_sp = fn_id.span();
                            out.push((
                                fn_sp.start as usize,
                                fn_sp.end as usize,
                                "__pyris_get_signed_cookie".to_string(),
                            ));
                            let arg0_sp = call.arguments[0].span();
                            out.push((
                                arg0_sp.start as usize,
                                arg0_sp.end as usize,
                                "request".to_string(),
                            ));
                            if !collect_ctx_replacements(sec_expr, ctx, out, has_user_call) {
                                return false;
                            }
                            let a2_sp = call.arguments[2].span();
                            let a3_sp = call.arguments[3].span();
                            out.push((
                                a2_sp.start as usize,
                                a3_sp.end as usize,
                                format!("{final_key:?}"),
                            ));
                            return true;
                        }
                        let fn_sp = fn_id.span();
                        out.push((
                            fn_sp.start as usize,
                            fn_sp.end as usize,
                            "__pyris_get_signed_cookie".to_string(),
                        ));
                        let arg0_sp = call.arguments[0].span();
                        out.push((
                            arg0_sp.start as usize,
                            arg0_sp.end as usize,
                            "request".to_string(),
                        ));
                        return collect_ctx_replacements(sec_expr, ctx, out, has_user_call)
                            && collect_ctx_replacements(name_expr, ctx, out, has_user_call);
                    }
                    return false;
                }
                // Round 96 (v0.7.11): Zero-Context `getRuntimeKey()` and `env(c, runtime?)` from `hono/adapter`
                if ctx
                    .official_mw
                    .is_some_and(|m| m.adapter_runtime_key_fn.contains(fn_id.name.as_str()))
                {
                    if call.arguments.is_empty() {
                        let sp = call.span();
                        out.push((
                            sp.start as usize,
                            sp.end as usize,
                            "__PYRIS_RUNTIME_KEY".to_string(),
                        ));
                        return true;
                    }
                    return false;
                }
                if ctx
                    .official_mw
                    .is_some_and(|m| m.adapter_env_fn.contains(fn_id.name.as_str()))
                {
                    if (1..=2).contains(&call.arguments.len())
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        let fn_sp = fn_id.span();
                        out.push((
                            fn_sp.start as usize,
                            fn_sp.end as usize,
                            "__pyris_env".to_string(),
                        ));
                        let arg0_sp = call.arguments[0].span();
                        out.push((
                            arg0_sp.start as usize,
                            arg0_sp.end as usize,
                            "env".to_string(),
                        ));
                        if call.arguments.len() == 2 {
                            let Some(rt_expr) = call.arguments[1].as_expression() else {
                                return false;
                            };
                            return collect_ctx_replacements(rt_expr, ctx, out, has_user_call);
                        }
                        return true;
                    }
                    return false;
                }
                // Round 96 (v0.7.11): Zero-Context `proxy(input, init?)` from `hono/proxy` inside expressions / await
                if ctx
                    .official_mw
                    .is_some_and(|m| m.proxy_fn.contains(fn_id.name.as_str()))
                {
                    if (1..=2).contains(&call.arguments.len()) {
                        let Some(arg0) = call.arguments[0].as_expression() else {
                            return false;
                        };
                        let fn_sp = fn_id.span();
                        out.push((
                            fn_sp.start as usize,
                            fn_sp.end as usize,
                            "__pyris_proxy".to_string(),
                        ));
                        *has_user_call = true;
                        if !collect_ctx_replacements(arg0, ctx, out, has_user_call) {
                            return false;
                        }
                        if call.arguments.len() == 2 {
                            let Some(arg1) = call.arguments[1].as_expression() else {
                                return false;
                            };
                            return collect_proxy_init_replacements(arg1, ctx, out, has_user_call);
                        }
                        return true;
                    }
                    return false;
                }
                // Round 92 (v0.7.7): Zero-context `accepts(c, options)` from `hono/accepts`
                if ctx
                    .official_mw
                    .is_some_and(|m| m.accepts.contains(fn_id.name.as_str()))
                {
                    if call.arguments.len() == 2
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        let Some(opt_expr) = call.arguments[1].as_expression() else {
                            return false;
                        };
                        let fn_sp = fn_id.span();
                        out.push((
                            fn_sp.start as usize,
                            fn_sp.end as usize,
                            "__pyris_accepts".to_string(),
                        ));
                        let arg0_sp = call.arguments[0].span();
                        out.push((
                            arg0_sp.start as usize,
                            arg0_sp.end as usize,
                            "request".to_string(),
                        ));
                        // Custom `match` callback or non-literal options may execute user code.
                        let might_call_user = match opt_expr {
                            Expression::ObjectExpression(obj) => obj.properties.iter().any(|p| {
                                match p {
                                    ObjectPropertyKind::SpreadProperty(_)
                                    | ObjectPropertyKind::MethodProperty(_) => true,
                                    ObjectPropertyKind::ObjectProperty(op) => matches!(
                                        &op.key,
                                        oxc_ast::ast::PropertyKey::StaticIdentifier(id) if id.name.as_str() == "match"
                                    ) || matches!(
                                        &op.key,
                                        oxc_ast::ast::PropertyKey::StaticStringLiteral(s) | oxc_ast::ast::PropertyKey::StringLiteral(s) if s.value.as_str() == Some("match")
                                    ),
                                }
                            }),
                            _ => true,
                        };
                        if might_call_user {
                            *has_user_call = true;
                        }
                        if !collect_ctx_replacements(opt_expr, ctx, out, has_user_call) {
                            return false;
                        }
                        return true;
                    }
                    return false;
                }
                // Round 93 (v0.7.8): Zero-context AOT constant-folding for `hono/route`
                // (`routePath`, `baseRoutePath`, `basePath`, `matchedRoutes`)
                if let Some(m) = ctx.official_mw {
                    let fn_name = fn_id.name.as_str();
                    let is_rp = m.route_path_fn.contains(fn_name);
                    let is_brp = m.base_route_path_fn.contains(fn_name);
                    let is_bp = m.base_path_fn.contains(fn_name);
                    let is_mr = m.matched_routes_fn.contains(fn_name);
                    if is_rp || is_brp || is_bp || is_mr {
                        let first_is_c = matches!(
                            call.arguments.first().and_then(|a| a.as_expression()),
                            Some(Expression::Identifier(id)) if id.name.as_str() == c_name
                        );
                        if !first_is_c || ctx.matched_routes.is_empty() {
                            return false;
                        }
                        if is_mr {
                            if call.arguments.len() != 1 {
                                return false;
                            }
                            let entries: Vec<String> = ctx
                                .matched_routes
                                .iter()
                                .map(|(p, meth, bp)| {
                                    format!("{{ path: {p:?}, method: {meth:?}, basePath: {bp:?} }}")
                                })
                                .collect();
                            let sp = call.span();
                            out.push((
                                sp.start as usize,
                                sp.end as usize,
                                format!("[{}]", entries.join(", ")),
                            ));
                            return true;
                        }
                        if call.arguments.len() > 2 {
                            return false;
                        }
                        let resolved: Option<&(String, String, String)> =
                            if call.arguments.len() == 1 {
                                ctx.matched_routes.last()
                            } else {
                                let Some(idx_expr) = call.arguments[1].as_expression() else {
                                    return false;
                                };
                                let idx_val: Option<isize> = match idx_expr {
                                    Expression::NumericLiteral(n)
                                        if n.value.fract() == 0.0 =>
                                    {
                                        Some(n.value as isize)
                                    }
                                    Expression::UnaryExpression(u)
                                        if u.operator
                                            == oxc_ast::ast::UnaryOperator::UnaryNegation =>
                                    {
                                        match &u.argument {
                                            Expression::NumericLiteral(n)
                                                if n.value.fract() == 0.0 =>
                                            {
                                                Some(-(n.value as isize))
                                            }
                                            _ => None,
                                        }
                                    }
                                    _ => None,
                                };
                                let Some(idx) = idx_val else {
                                    return false;
                                };
                                let len = ctx.matched_routes.len() as isize;
                                let pos = if idx < 0 { len + idx } else { idx };
                                if pos >= 0 && pos < len {
                                    ctx.matched_routes.get(pos as usize)
                                } else {
                                    None
                                }
                            };
                        let val_str = if is_rp {
                            resolved.map(|r| r.0.as_str()).unwrap_or("")
                        } else {
                            let bp = resolved.map(|r| r.2.as_str()).unwrap_or("");
                            if is_bp && (bp.contains(':') || bp.contains('*')) {
                                return false;
                            }
                            bp
                        };
                        let sp = call.span();
                        out.push((sp.start as usize, sp.end as usize, format!("{val_str:?}")));
                        return true;
                    }
                }
                // Round 78 (v0.6.3): Zero-context `startTime`/`endTime`/`setMetric`/`wrapTime` from `hono/timing`
                if let Some(helper) = ctx.official_mw.and_then(|m| {
                    let n = fn_id.name.as_str();
                    if m.timing_start.contains(n) {
                        Some("__pyris_tm_start")
                    } else if m.timing_end.contains(n) {
                        Some("__pyris_tm_end")
                    } else if m.timing_set.contains(n) {
                        Some("__pyris_tm_set")
                    } else if m.timing_wrap.contains(n) {
                        Some("__pyris_tm_wrap")
                    } else {
                        None
                    }
                }) {
                    if call.arguments.len() >= 2
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        let fn_sp = fn_id.span();
                        out.push((fn_sp.start as usize, fn_sp.end as usize, helper.to_string()));
                        let arg0_sp = call.arguments[0].span();
                        out.push((arg0_sp.start as usize, arg0_sp.end as usize, "__tm".to_string()));
                        if helper == "__pyris_tm_wrap" {
                            *has_user_call = true;
                        }
                        for arg in &call.arguments[1..] {
                            let Some(a_expr) = arg.as_expression() else {
                                return false;
                            };
                            if !collect_ctx_replacements(a_expr, ctx, out, has_user_call) {
                                return false;
                            }
                        }
                        return true;
                    }
                    return false;
                }
            }

            // Check `c.req.param(...)`, `c.param(...)`, `c.req.header("name")`, `c.req.query("key")`,
            // `c.req.valid("json"|"query"|"param")` (Round 16),
            // and Round 13 body methods `c.req.json()` / `text()` / `arrayBuffer()` / `blob()` / `formData()`
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                let prop_name = mem.property.name.as_str();
                // Round 22 & 23: Inline `c.get("<key>")` for promoted middleware variables
                if prop_name == "get"
                    && call.arguments.len() == 1
                    && matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                {
                    if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression()
                    {
                        if let Some(key) = lit.value.as_str() {
                            if let Some((_, ident)) =
                                ctx.promoted_vars.iter().rev().find(|(k, _)| k == key)
                            {
                                let sp = call.span();
                                out.push((sp.start as usize, sp.end as usize, ident.clone()));
                                return true;
                            }
                            if ctx.allow_mw_var_placeholders && !key.is_empty() {
                                let sp = call.span();
                                out.push((
                                    sp.start as usize,
                                    sp.end as usize,
                                    encode_mw_var_placeholder(key),
                                ));
                                return true;
                            }
                        }
                    }
                    return false;
                }
                if prop_name == "param" && call.arguments.len() <= 1 {
                    let is_c_param = match &mem.object {
                        Expression::Identifier(id) => id.name.as_str() == c_name,
                        Expression::StaticMemberExpression(inner) => {
                            inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                        }
                        _ => false,
                    };
                    if is_c_param {
                        if call.arguments.is_empty() {
                            if ctx.allow_mw_var_placeholders && params.is_empty() {
                                let sp = call.span();
                                out.push((
                                    sp.start as usize,
                                    sp.end as usize,
                                    MW_ALL_PARAMS_PLACEHOLDER.to_string(),
                                ));
                                return true;
                            }
                            // Optimization 17: Zero-context `c.req.param()` (all params object)
                            let mut seen = HashSet::<&str>::new();
                            let mut fields: Vec<String> = Vec::new();
                            for p in params.iter().rev() {
                                if seen.insert(p.name.as_str()) {
                                    let val = if p.safe_raw {
                                        p.expr.clone()
                                    } else {
                                        format!("__pyris_decode({})", p.expr)
                                    };
                                    fields.push(format!("{:?}: {val}", p.name));
                                }
                            }
                            fields.reverse();
                            let rep = format!("({{ {} }})", fields.join(", "));
                            let sp = call.span();
                            out.push((sp.start as usize, sp.end as usize, rep));
                            return true;
                        }
                        if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression()
                        {
                            if let Some(key) = lit.value.as_str() {
                                if ctx.allow_mw_var_placeholders && params.is_empty() && !key.is_empty() {
                                    let sp = call.span();
                                    out.push((
                                        sp.start as usize,
                                        sp.end as usize,
                                        encode_mw_param_placeholder(key),
                                    ));
                                    return true;
                                }
                                let rep = if let Some(p) =
                                    params.iter().rev().find(|p| p.name == key)
                                {
                                    if p.safe_raw {
                                        p.expr.clone()
                                    } else {
                                        format!("__pyris_decode({})", p.expr)
                                    }
                                } else {
                                    "undefined".to_string()
                                };
                                let sp = call.span();
                                out.push((sp.start as usize, sp.end as usize, rep));
                                return true;
                            }
                        } else if let Some(arg_expr) = call.arguments[0].as_expression() {
                            // Round 104 (v0.8.4): Dynamic `c.req.param(dynKey)`
                            let mut seen = HashSet::<&str>::new();
                            let mut fields: Vec<String> = Vec::new();
                            let mut checks: Vec<String> = Vec::new();
                            for p in params.iter().rev() {
                                if seen.insert(p.name.as_str()) {
                                    let val = if p.safe_raw {
                                        p.expr.clone()
                                    } else {
                                        format!("__pyris_decode({})", p.expr)
                                    };
                                    fields.push(format!("{:?}: {val}", p.name));
                                    checks.push(format!("__k === {:?} ? {val}", p.name));
                                }
                            }
                            fields.reverse();
                            checks.reverse();
                            let all_obj = format!("{{ {} }}", fields.join(", "));
                            let lookup = if checks.is_empty() {
                                "undefined".to_string()
                            } else {
                                format!("{} : undefined", checks.join(" : "))
                            };
                            let call_sp = call.span();
                            let arg_sp = arg_expr.span();
                            out.push((
                                call_sp.start as usize,
                                arg_sp.start as usize,
                                format!("((__k) => __k === undefined ? ({all_obj}) : ({lookup}))("),
                            ));
                            if !collect_ctx_replacements(arg_expr, ctx, out, has_user_call) {
                                return false;
                            }
                            out.push((
                                arg_sp.end as usize,
                                call_sp.end as usize,
                                ")".to_string(),
                            ));
                            return true;
                        }
                        return false;
                    }
                } else if prop_name == "valid" && call.arguments.len() == 1 {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        if let Some(Expression::StringLiteral(lit)) =
                            call.arguments[0].as_expression()
                        {
                            if let Some(target) = lit.value.as_str() {
                                if ctx.valid_targets.contains(&target) {
                                    let sp = call.span();
                                    out.push((
                                        sp.start as usize,
                                        sp.end as usize,
                                        format!("__pyris_valid_{target}"),
                                    ));
                                    return true;
                                }
                            }
                        }
                        return false;
                    }
                } else if matches!(
                    prop_name,
                    "json" | "text" | "arrayBuffer" | "blob" | "formData" | "parseBody"
                ) && call.arguments.is_empty()
                {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        *has_user_call = true;
                        let sp = call.span();
                        let rep = if prop_name == "parseBody" {
                            "__pyris_parse_body(request)".to_string()
                        } else {
                            format!("request.{prop_name}()")
                        };
                        out.push((sp.start as usize, sp.end as usize, rep));
                        return true;
                    }
                } else if (prop_name == "header" || prop_name == "query" || prop_name == "queries")
                    && call.arguments.is_empty()
                {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        let rep = match prop_name {
                            "header" => "Object.fromEntries(request.headers)".to_string(),
                            "queries" => "__pyris_queries_all(__url, __queryStart)".to_string(),
                            _ => "__pyris_query_all(__url, __queryStart)".to_string(),
                        };
                        let sp = call.span();
                        out.push((sp.start as usize, sp.end as usize, rep));
                        return true;
                    }
                } else if (prop_name == "header" || prop_name == "query" || prop_name == "queries")
                    && call.arguments.len() == 1
                {
                    let is_c_req = matches!(
                        &mem.object,
                        Expression::StaticMemberExpression(inner)
                            if inner.property.name.as_str() == "req"
                                && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    );
                    if is_c_req {
                        if let Some(Expression::StringLiteral(lit)) = call.arguments[0].as_expression()
                        {
                            if let Some(key) = lit.value.as_str() {
                                if prop_name == "header" {
                                    let rep = format!("(request.headers.get({key:?}) ?? undefined)");
                                    let sp = call.span();
                                    out.push((sp.start as usize, sp.end as usize, rep));
                                    return true;
                                } else if !key.is_empty()
                                    && key
                                        .chars()
                                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
                                {
                                    let helper = if prop_name == "queries" {
                                        "__pyris_queries"
                                    } else {
                                        "__pyris_query"
                                    };
                                    let rep = format!("{helper}(__url, __queryStart, {key:?})");
                                    let sp = call.span();
                                    out.push((sp.start as usize, sp.end as usize, rep));
                                    return true;
                                }
                            }
                        }
                        // Round 104 (v0.8.4): Dynamic `c.req.header(dynKey)`, `c.req.query(dynKey)`,
                        // `c.req.queries(dynKey)`, and special-char literal keys like `filter[status]`.
                        if let Some(arg_expr) = call.arguments[0].as_expression() {
                            let prefix = match prop_name {
                                "header" => "__pyris_hdr(request, ",
                                "queries" => "__pyris_qs_dyn(__url, __queryStart, ",
                                _ => "__pyris_q_dyn(__url, __queryStart, ",
                            };
                            let call_sp = call.span();
                            let arg_sp = arg_expr.span();
                            out.push((
                                call_sp.start as usize,
                                arg_sp.start as usize,
                                prefix.to_string(),
                            ));
                            if !collect_ctx_replacements(arg_expr, ctx, out, has_user_call) {
                                return false;
                            }
                            out.push((
                                arg_sp.end as usize,
                                call_sp.end as usize,
                                ")".to_string(),
                            ));
                            return true;
                        }
                        return false;
                    }
                }
            }
            *has_user_call = true;
            collect_ctx_replacements(&call.callee, ctx, out, has_user_call)
                && call.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
                })
        }
        Expression::TaggedTemplateExpression(tt) => {
            *has_user_call = true;
            collect_ctx_replacements(&tt.tag, ctx, out, has_user_call)
                && tt
                    .quasi
                    .expressions
                    .iter()
                    .all(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
        }
        // Round 105 (v0.8.5): Full sync/async ArrowFunctionExpression & FunctionExpression callbacks
        // (destructured/default/rest params, multi-statement bodies, nested c.* rewriting).
        Expression::ArrowFunctionExpression(arrow) => {
            use oxc_ast::ast::ArrowFunctionBody;
            let params_ok = arrow
                .params
                .items
                .iter()
                .all(|item| is_safe_binding_pattern(&item.pattern, c_name))
                && arrow
                    .params
                    .rest
                    .as_ref()
                    .is_none_or(|r| is_safe_binding_pattern(&r.rest.argument, c_name));
            if !params_ok {
                return false;
            }
            let nested_ctx = InlineCtx {
                allow_await: arrow.r#async,
                ..ctx
            };
            match &arrow.body {
                ArrowFunctionBody::FunctionBody(fb) => fb
                    .statements
                    .iter()
                    .all(|s| collect_stmt_ctx_replacements(s, nested_ctx, out, has_user_call, true)),
                other => other
                    .as_expression()
                    .is_some_and(|e| collect_ctx_replacements(e, nested_ctx, out, has_user_call)),
            }
        }
        Expression::FunctionExpression(func) if !func.generator => {
            if func
                .id
                .as_ref()
                .is_some_and(|id| id.name.as_str() == c_name)
            {
                return false;
            }
            let params_ok = func
                .params
                .items
                .iter()
                .all(|item| is_safe_binding_pattern(&item.pattern, c_name))
                && func
                    .params
                    .rest
                    .as_ref()
                    .is_none_or(|r| is_safe_binding_pattern(&r.rest.argument, c_name));
            if !params_ok {
                return false;
            }
            let Some(fb) = &func.body else {
                return false;
            };
            let nested_ctx = InlineCtx {
                allow_await: func.r#async,
                ..ctx
            };
            fb.statements
                .iter()
                .all(|s| collect_stmt_ctx_replacements(s, nested_ctx, out, has_user_call, true))
        }
        Expression::NewExpression(ne) => {
            *has_user_call = true;
            collect_ctx_replacements(&ne.callee, ctx, out, has_user_call)
                && ne.arguments.iter().all(|a| {
                    a.as_expression()
                        .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
                })
        }
        Expression::ChainExpression(ch) => {
            use oxc_ast::ast::ChainElement;
            match &ch.expression {
                ChainElement::StaticMemberExpression(m) => {
                    collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                }
                ChainElement::ComputedMemberExpression(m) => {
                    collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                        && collect_ctx_replacements(&m.expression, ctx, out, has_user_call)
                }
                ChainElement::CallExpression(call) => {
                    *has_user_call = true;
                    collect_ctx_replacements(&call.callee, ctx, out, has_user_call)
                        && call.arguments.iter().all(|a| {
                            a.as_expression()
                                .is_some_and(|e| collect_ctx_replacements(e, ctx, out, has_user_call))
                        })
                }
                _ => false,
            }
        }
        Expression::AssignmentExpression(ae) => {
            use oxc_ast::ast::AssignmentTarget;
            let lhs_ok = match &ae.left {
                AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str() != ctx.c_name,
                AssignmentTarget::StaticMemberExpression(m) => {
                    !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                        && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                }
                AssignmentTarget::ComputedMemberExpression(m) => {
                    !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                        && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                        && collect_ctx_replacements(&m.expression, ctx, out, has_user_call)
                }
                _ => false,
            };
            lhs_ok && collect_ctx_replacements(&ae.right, ctx, out, has_user_call)
        }
        Expression::UpdateExpression(ue) => {
            use oxc_ast::ast::SimpleAssignmentTarget;
            match &ue.argument {
                SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                    id.name.as_str() != ctx.c_name
                }
                SimpleAssignmentTarget::StaticMemberExpression(m) => {
                    !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                        && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                }
                SimpleAssignmentTarget::ComputedMemberExpression(m) => {
                    !matches!(&m.object, Expression::Identifier(id) if id.name.as_str() == ctx.c_name)
                        && collect_ctx_replacements(&m.object, ctx, out, has_user_call)
                        && collect_ctx_replacements(&m.expression, ctx, out, has_user_call)
                }
                _ => false,
            }
        }
        // Any other complex expression (closures, etc.) bails out safely
        _ => false,
    }
}

/// Conservative scan checking whether `ident` appears as a free identifier in JS source `src`.
/// Skips single/double-quoted string literals, line/block comments, and `.prop` accesses,
/// while scanning inside template literals so `${ident}` is always detected.
fn js_has_free_ident(src: &str, ident: &str) -> bool {
    let b = src.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut prev_non_ws: u8 = 0;
    while i < n {
        let ch = b[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == b'\'' || ch == b'"' {
            let q = ch;
            i += 1;
            while i < n {
                if b[i] == b'\\' {
                    i += 2;
                } else if b[i] == q {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            prev_non_ws = q;
            continue;
        }
        if ch == b'/' && i + 1 < n {
            if b[i + 1] == b'/' {
                i += 2;
                while i < n && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b[i + 1] == b'*' {
                i += 2;
                while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(n);
                continue;
            }
        }
        if ch.is_ascii_alphabetic() || ch == b'_' || ch == b'$' {
            let start = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            if prev_non_ws != b'.' && &src[start..i] == ident {
                return true;
            }
            prev_non_ws = b'a';
            continue;
        }
        prev_non_ws = ch;
        i += 1;
    }
    false
}
