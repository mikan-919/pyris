//! Zero-Context `c.*` expression replacement, span rewriting, and identifier scanning helpers.

use std::collections::HashSet;

use oxc_span::GetSpan;

use super::inliner::{
    InlineCtx, collect_proxy_init_replacements, is_safe_binding_pattern,
};
use super::inliner_lift::collect_stmt_ctx_replacements;
use super::inliner_placeholder::{
    MW_ALL_PARAMS_PLACEHOLDER, encode_mw_param_placeholder, encode_mw_var_placeholder,
    simplify_header_coalesce, try_fold_const_template_literal,
};

pub(super) fn apply_span_replacements(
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

/// Rewrites the initializer of `const/let { k1, k2: alias, k3 = def } = c.var` into a
/// lightweight inline object literal `({ "k1": <ident1>, "k2": <ident2>, ... })` when the
/// pattern has no `...rest` and only static identifier/string keys, avoiding `__PyrisContext`
/// while preserving exact Hono v5 `c.var` property-read and default-value semantics.
pub(super) fn try_rewrite_c_var_object_destruct_init(
    pat: &oxc_ast::ast::BindingPattern<'_>,
    init_expr: &oxc_ast::ast::Expression<'_>,
    c_name: &str,
    promoted_vars: &[(String, String)],
    allow_mw_var_placeholders: bool,
) -> Option<String> {
    use oxc_ast::ast::{BindingPattern, Expression, PropertyKey};
    let BindingPattern::ObjectPattern(obj) = pat else {
        return None;
    };
    if obj.rest.is_some() {
        return None;
    }
    let mut inner = init_expr;
    while let Expression::ParenthesizedExpression(p) = inner {
        inner = &p.expression;
    }
    let Expression::StaticMemberExpression(mem) = inner else {
        return None;
    };
    if mem.property.name.as_str() != "var"
        || !matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
    {
        return None;
    }
    let mut entries = Vec::with_capacity(obj.properties.len());
    for prop in &obj.properties {
        let key = match &prop.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        let val_js = if let Some((_, ident)) = promoted_vars.iter().rev().find(|(k, _)| k == key) {
            ident.clone()
        } else if allow_mw_var_placeholders && !key.is_empty() {
            encode_mw_var_placeholder(key)
        } else {
            return None;
        };
        entries.push(format!("{key:?}: {val_js}"));
    }
    Some(format!("({{ {} }})", entries.join(", ")))
}

pub(super) fn collect_ctx_replacements(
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
                            // Round 61: Zero-Context `c.req.routePath`, `c.req.matchedRoutes`, and `c.req.routeIndex`
                            "routePath" => ctx.route_path.map(|rp| format!("{rp:?}")),
                            "routeIndex" => match ctx.route_index {
                                super::inliner_types::RouteIndexMode::Exact(i) => {
                                    Some(i.to_string())
                                }
                                super::inliner_types::RouteIndexMode::Placeholder => Some(
                                    super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER
                                        .to_string(),
                                ),
                                super::inliner_types::RouteIndexMode::None => None,
                            },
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
                            if matches!(
                                prop,
                                "body"
                                    | "bodyUsed"
                                    | "headers"
                                    | "text"
                                    | "json"
                                    | "arrayBuffer"
                                    | "blob"
                                    | "bytes"
                                    | "clone"
                            ) {
                                let inner_sp = inner.span();
                                *has_user_call = true;
                                out.push((
                                    inner_sp.start as usize,
                                    inner_sp.end as usize,
                                    res_var.to_string(),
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
                    // Optimization 36: Inline `c.env`, `c.executionCtx`, and post-`next()` `c.res`
                    let replacement = match mem.property.name.as_str() {
                        "env" => Some("env"),
                        "executionCtx" => {
                            *has_user_call = true;
                            Some("(executionCtx || __pyris_no_ectx())")
                        }
                        "res" => ctx.post_res_var.inspect(|_| {
                            *has_user_call = true;
                        }),
                        "finalized" => ctx.finalized.map(|v| if v { "true" } else { "false" }),
                        "error" => ctx.error_expr,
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
            // Static string bracket access `c.var["key"]` for promoted middleware variables
            if let Expression::StaticMemberExpression(inner) = &mem.object {
                if matches!(&inner.object, Expression::Identifier(obj) if obj.name.as_str() == c_name)
                    && inner.property.name.as_str() == "var"
                {
                    if let Expression::StringLiteral(lit) = &mem.expression {
                        if let Some(key) = lit.value.as_str() {
                            if let Some((_, ident)) =
                                ctx.promoted_vars.iter().rev().find(|(k, _)| k == key)
                            {
                                let sp = mem.span();
                                out.push((sp.start as usize, sp.end as usize, ident.clone()));
                                return true;
                            }
                            if ctx.allow_mw_var_placeholders && !key.is_empty() {
                                let sp = mem.span();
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
            }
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
                // v1.1.0+: Post-`await next()` read-only `c.res.headers.*` (reject direct mutators set/append/delete)
                if let Some(res_var) = ctx.post_res_var {
                    if let Expression::StaticMemberExpression(hdrs) = &mem.object {
                        if hdrs.property.name.as_str() == "headers" {
                            if let Expression::StaticMemberExpression(res_m) = &hdrs.object {
                                if res_m.property.name.as_str() == "res"
                                    && matches!(&res_m.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                                {
                                    let method = mem.property.name.as_str();
                                    if matches!(method, "get" | "has") && call.arguments.len() == 1
                                    {
                                        if let Some(arg_expr) = call.arguments[0].as_expression() {
                                            let callee_sp = mem.span();
                                            out.push((
                                                callee_sp.start as usize,
                                                callee_sp.end as usize,
                                                format!("{res_var}.headers.{method}"),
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
                                    if matches!(
                                        method,
                                        "entries" | "keys" | "values" | "getSetCookie"
                                    ) && call.arguments.is_empty()
                                    {
                                        let callee_sp = mem.span();
                                        out.push((
                                            callee_sp.start as usize,
                                            callee_sp.end as usize,
                                            format!("{res_var}.headers.{method}"),
                                        ));
                                        return true;
                                    }
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            // Zero-context `isSSGContext(c)` -> `Boolean(env?.HONO_SSG_CONTEXT)`
            if let Expression::Identifier(fn_id) = &call.callee {
                if ctx
                    .official_mw
                    .is_some_and(|m| m.is_ssg_context.contains(fn_id.name.as_str()))
                {
                    if call.arguments.len() == 1
                        && matches!(call.arguments[0].as_expression(), Some(Expression::Identifier(id)) if id.name.as_str() == c_name)
                    {
                        let sp = call.span();
                        out.push((
                            sp.start as usize,
                            sp.end as usize,
                            "Boolean(env?.HONO_SSG_CONTEXT)".to_string(),
                        ));
                        return true;
                    }
                    return false;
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
                        if !first_is_c {
                            return false;
                        }
                        if ctx.matched_routes.is_empty() {
                            if !ctx.allow_mw_var_placeholders || is_mr || call.arguments.len() > 2 {
                                return false;
                            }
                            if call.arguments.len() == 2 {
                                let is_self_route_idx = matches!(
                                    call.arguments[1].as_expression(),
                                    Some(Expression::StaticMemberExpression(mem))
                                        if mem.property.name.as_str() == "routeIndex"
                                            && matches!(
                                                &mem.object,
                                                Expression::StaticMemberExpression(inner)
                                                    if inner.property.name.as_str() == "req"
                                                        && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                                            )
                                );
                                if !is_self_route_idx
                                    || !matches!(
                                        ctx.route_index,
                                        super::inliner_types::RouteIndexMode::Placeholder
                                    )
                                {
                                    return false;
                                }
                            }
                            let ph = if is_rp {
                                super::inliner_placeholder::MW_ROUTE_PATH_PLACEHOLDER
                            } else if is_brp {
                                super::inliner_placeholder::MW_BASE_ROUTE_PATH_PLACEHOLDER
                            } else {
                                super::inliner_placeholder::MW_BASE_PATH_PLACEHOLDER
                            };
                            let sp = call.span();
                            out.push((sp.start as usize, sp.end as usize, ph.to_string()));
                            return true;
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
                                    Expression::StaticMemberExpression(mem)
                                        if mem.property.name.as_str() == "routeIndex"
                                            && matches!(
                                                &mem.object,
                                                Expression::StaticMemberExpression(inner)
                                                    if inner.property.name.as_str() == "req"
                                                        && matches!(&inner.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                                            ) =>
                                    {
                                        match ctx.route_index {
                                            super::inliner_types::RouteIndexMode::Exact(i) => {
                                                Some(i as isize)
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
                                if ctx.allow_mw_var_placeholders
                                    && matches!(
                                        target,
                                        "json" | "query" | "param" | "header" | "cookie" | "form"
                                    )
                                {
                                    let sp = call.span();
                                    out.push((
                                        sp.start as usize,
                                        sp.end as usize,
                                        super::inliner_placeholder::encode_mw_valid_placeholder(
                                            target,
                                        ),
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
pub(super) fn js_has_free_ident(src: &str, ident: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::js_has_free_ident;

    #[test]
    fn js_has_free_ident_skips_strings_and_handles_trailing_slash() {
        assert!(!js_has_free_ident("\"c\"", "c"));
        assert!(!js_has_free_ident("'c'", "c"));
        assert!(js_has_free_ident("foo(c)", "c"));
        assert!(!js_has_free_ident("obj.c", "c"));
        assert!(!js_has_free_ident("a /", "x"));
        assert!(!js_has_free_ident("// c\nreturn 1;", "c"));
    }
}
