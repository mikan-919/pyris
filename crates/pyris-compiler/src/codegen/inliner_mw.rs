//! Middleware callback & safe Context-expression rewriting helpers extracted from `inliner.rs`.

use oxc_span::GetSpan;

use super::inliner::{
    InlineCtx, apply_span_replacements, collect_ctx_replacements, collect_stmt_ctx_replacements,
    expr_has_await, inline_fast_decode_calls, is_safe_binding_pattern, simplify_header_coalesce,
};
use super::middleware_fusion::OfficialMwBindings;

fn rewrite_safe_ctx_expr_inner<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    allow_await: bool,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
    post_res_var: Option<&str>,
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
        route_index: super::inliner_types::RouteIndexMode::Placeholder,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var,
        finalized: Some(post_res_var.is_some()),
        error_expr: if post_res_var.is_some() { None } else { Some("undefined") },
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
    rewrite_safe_ctx_expr_inner(expr, c_name, local_renames, allow_await, official_mw, wrapped, None)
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
    rewrite_safe_ctx_expr_inner(
        expr,
        c_name,
        local_renames,
        allow_await,
        official_mw,
        wrapped,
        Some("__PYRIS_POST_RES__"),
    )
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
                            || m.is_ssg_context.contains(n)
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
    rewrite_mw_callback_fn_impl(fn_expr, val_placeholders, official_mw, wrapped, false, false)
}

/// Variant of `rewrite_mw_callback_fn` for `ObjectPropertyKind::MethodProperty` methods
/// (e.g. `jwk({ async jwks_uri(c) { ... } })`).
pub(super) fn rewrite_mw_callback_function<'a>(
    func: &'a oxc_ast::ast::Function<'a>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<MwCallbackExpr> {
    if func.generator {
        return None;
    }
    let body = func.body.as_ref()?;
    rewrite_mw_callback_parts(
        func.r#async,
        &func.params,
        None,
        Some(body.as_ref()),
        val_placeholders,
        official_mw,
        wrapped,
        false,
        false,
    )
}

/// Synchronous-only variant of `rewrite_mw_callback_fn` for official middleware callbacks
/// that Hono invokes without `await` (e.g. `requestId({ generator: (c) => ... })`).
pub(super) fn rewrite_sync_mw_callback_fn<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<MwCallbackExpr> {
    rewrite_mw_callback_fn_impl(fn_expr, val_placeholders, official_mw, wrapped, true, false)
}

/// Synchronous-only variant where `c` (Context) is the first parameter followed by optional
/// value parameters (e.g. `secureHeaders` CSP directive callbacks `(c, directive) => string`).
pub(super) fn rewrite_sync_mw_callback_fn_ctx_first<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<MwCallbackExpr> {
    rewrite_mw_callback_fn_impl(fn_expr, val_placeholders, official_mw, wrapped, true, true)
}

fn rewrite_mw_callback_fn_impl<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
    sync_only: bool,
    ctx_first: bool,
) -> Option<MwCallbackExpr> {
    use oxc_ast::ast::{ArrowFunctionBody, Expression};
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
    rewrite_mw_callback_parts(
        is_async_fn,
        params,
        arrow_expr_opt,
        func_body_opt,
        val_placeholders,
        official_mw,
        wrapped,
        sync_only,
        ctx_first,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_mw_callback_parts<'a>(
    is_async_fn: bool,
    params: &'a oxc_ast::ast::FormalParameters<'a>,
    arrow_expr_opt: Option<&'a oxc_ast::ast::Expression<'a>>,
    func_body_opt: Option<&'a oxc_ast::ast::FunctionBody<'a>>,
    val_placeholders: &[&str],
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
    sync_only: bool,
    ctx_first: bool,
) -> Option<MwCallbackExpr> {
    use oxc_ast::ast::BindingPattern;
    if sync_only && is_async_fn {
        return None;
    }

    if params.rest.is_some() || params.items.len() > val_placeholders.len() + 1 {
        return None;
    }
    let (c_name, val_items) = if ctx_first {
        let c_name = if let Some(ctx_param) = params.items.first() {
            let BindingPattern::BindingIdentifier(id) = &ctx_param.pattern else {
                return None;
            };
            id.name.as_str()
        } else {
            ""
        };
        let val_items = if params.items.len() > 1 {
            &params.items[1..]
        } else {
            &[]
        };
        (c_name, val_items)
    } else {
        let c_name = if let Some(ctx_param) = params.items.get(val_placeholders.len()) {
            let BindingPattern::BindingIdentifier(id) = &ctx_param.pattern else {
                return None;
            };
            id.name.as_str()
        } else {
            ""
        };
        let val_param_count = params.items.len().min(val_placeholders.len());
        (c_name, &params.items[..val_param_count])
    };
    let val_param_count = val_items.len();
    for item in val_items {
        if !c_name.is_empty() && !is_safe_binding_pattern(&item.pattern, c_name) {
            return None;
        }
    }

    if let Some(body_expr) = arrow_expr_opt {
        let mut local_renames: Vec<(String, String)> = Vec::with_capacity(val_param_count);
        let mut all_ident_params = true;
        for (i, item) in val_items.iter().enumerate() {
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
                !sync_only && is_async_fn,
                official_mw,
                wrapped,
            )?;
            let needs_await = if sync_only {
                if used_await {
                    return None;
                }
                false
            } else {
                is_async_fn
                    || used_await
                    || !is_provably_sync_callback_expr(body_expr, c_name, official_mw)
            };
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
        allow_await: !sync_only && is_async_fn,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames: &[],
        official_mw,
        route_path: None,
        route_index: super::inliner_types::RouteIndexMode::Placeholder,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: None,
        post_res_var: None,
        finalized: Some(false),
        error_expr: Some("undefined"),
    };
    let mut reps = Vec::new();
    let mut has_user_call = false;
    for item in val_items {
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
    for item in val_items {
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
    let needs_await = if sync_only {
        false
    } else {
        is_async_fn
            || body
                .statements
                .iter()
                .any(|s| stmt_has_await_or_unproven_return(s, c_name, official_mw))
    };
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

