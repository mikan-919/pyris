//! Hono v5 `defineHandler` / `composeHandlers` AOT unwrapping and cross-file
//! relative-imported `createFactory` / `createMiddleware` / `defineMiddleware` /
//! `defineHandler` / `createHandlers` resolution.

mod external;
pub use external::collect_imported_handler_bindings;

use std::collections::{HashMap, HashSet};

use oxc_ast::ast::{
    ArrowFunctionBody, BindingPattern, Expression, ObjectPropertyKind, PropertyKey,
    Statement, UnaryOperator,
};
use oxc_span::GetSpan;

use crate::ir::ExternalConstValue;
use crate::jsx_aot::contains_ident;

/// Factory specification extracted from a relative-imported module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportedFactorySpec {
    pub default_strict: Option<bool>,
    /// Standalone JS function expression for `initApp`, if self-contained.
    pub init_app_js: Option<String>,
}

/// Self-contained handler/middleware/factory bindings resolved from relative imports
/// (`./...`, `../...`) before analyzing a module.
#[derive(Debug, Clone, Default)]
pub struct ExternalBindings {
    /// local ident -> unwrapped JS expression for single middleware/handler
    pub mw_bindings: HashMap<String, String>,
    /// local ident -> expanded JS handler chain for `defineHandler(...)` / `composeHandlers(...)`
    pub handler_chain_bindings: HashMap<String, Vec<String>>,
    /// local ident -> expanded JS handler list for `factory.createHandlers(...)` (spreadable)
    pub handler_list_bindings: HashMap<String, Vec<String>>,
    /// local ident -> factory spec for `createFactory(...)` / `new Factory(...)`
    pub factories: HashMap<String, ImportedFactorySpec>,
    /// local ident -> evaluated compile-time config constant (`export const` string/int/string[])
    pub const_bindings: HashMap<String, ExternalConstValue>,
    /// Deduplicated `(pkg, imported_name)` pairs needed by inlined official middleware bindings
    /// (injected as `import { <imported> as __pyris_ext_<imported> } from "<pkg>";` and pruned when fused).
    pub synthetic_imports: Vec<(String, String)>,
}

impl ExternalBindings {
    pub fn has_binding(&self, local_name: &str) -> bool {
        self.mw_bindings.contains_key(local_name)
            || self.handler_chain_bindings.contains_key(local_name)
            || self.handler_list_bindings.contains_key(local_name)
            || self.factories.contains_key(local_name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReturnKind {
    Response,
    Json,
    Html,
    NoContent,
    Unknown,
}

pub(super) fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

pub(super) fn is_undefined_expr(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => u.operator == UnaryOperator::Void,
        _ => false,
    }
}

fn classify_return_expr(expr: &Expression<'_>, ctx_param: Option<&str>) -> ReturnKind {
    match strip_parens(expr) {
        Expression::NewExpression(ne) => {
            if let Expression::Identifier(id) = strip_parens(&ne.callee) {
                if id.name.as_str() == "Response" {
                    return ReturnKind::Response;
                }
            }
            ReturnKind::Unknown
        }
        Expression::CallExpression(call) => {
            if let Some(ctx) = ctx_param {
                if let Expression::StaticMemberExpression(member) = strip_parens(&call.callee) {
                    if let Expression::Identifier(obj) = strip_parens(&member.object) {
                        if obj.name.as_str() == ctx
                            && matches!(
                                member.property.name.as_str(),
                                "json"
                                    | "text"
                                    | "html"
                                    | "body"
                                    | "redirect"
                                    | "newResponse"
                                    | "notFound"
                            )
                        {
                            return ReturnKind::Response;
                        }
                    }
                }
            }
            ReturnKind::Unknown
        }
        Expression::ConditionalExpression(cond) => {
            let a = classify_return_expr(&cond.consequent, ctx_param);
            let b = classify_return_expr(&cond.alternate, ctx_param);
            if a == ReturnKind::Response && b == ReturnKind::Response {
                ReturnKind::Response
            } else {
                ReturnKind::Unknown
            }
        }
        Expression::ObjectExpression(_)
        | Expression::ArrayExpression(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_) => ReturnKind::Json,
        Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => ReturnKind::Html,
        Expression::NullLiteral(_) => ReturnKind::NoContent,
        other if is_undefined_expr(other) => ReturnKind::NoContent,
        _ => ReturnKind::Unknown,
    }
}

fn wrap_return_expr(kind: ReturnKind, expr_src: &str, ctx_name: &str) -> String {
    match kind {
        ReturnKind::Response | ReturnKind::Unknown => expr_src.to_string(),
        ReturnKind::Json => format!("{ctx_name}.json({expr_src})"),
        ReturnKind::Html => format!("{ctx_name}.html({expr_src})"),
        ReturnKind::NoContent => format!("{ctx_name}.body(null, 204)"),
    }
}

fn block_always_terminates(stmts: &[Statement<'_>]) -> bool {
    for stmt in stmts {
        match stmt {
            Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => return true,
            Statement::BlockStatement(b) => {
                if block_always_terminates(&b.body) {
                    return true;
                }
            }
            Statement::IfStatement(if_stmt) => {
                if let Some(alt) = &if_stmt.alternate {
                    let cons_ok = stmt_always_terminates(&if_stmt.consequent);
                    let alt_ok = stmt_always_terminates(alt);
                    if cons_ok && alt_ok {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn stmt_always_terminates(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(b) => block_always_terminates(&b.body),
        Statement::IfStatement(if_stmt) => {
            if let Some(alt) = &if_stmt.alternate {
                stmt_always_terminates(&if_stmt.consequent) && stmt_always_terminates(alt)
            } else {
                false
            }
        }
        _ => false,
    }
}

fn collect_returns_in_stmts<'a>(
    stmts: &'a [Statement<'a>],
    ctx_param: Option<&str>,
    allow_unknown: bool,
    out: &mut Vec<(u32, u32, ReturnKind, Option<(u32, u32)>)>,
) -> bool {
    for stmt in stmts {
        if !collect_returns_in_stmt(stmt, ctx_param, allow_unknown, out) {
            return false;
        }
    }
    true
}

fn collect_returns_in_stmt<'a>(
    stmt: &'a Statement<'a>,
    ctx_param: Option<&str>,
    allow_unknown: bool,
    out: &mut Vec<(u32, u32, ReturnKind, Option<(u32, u32)>)>,
) -> bool {
    match stmt {
        Statement::ReturnStatement(ret) => {
            let sp = ret.span();
            match &ret.argument {
                None => {
                    out.push((sp.start, sp.end, ReturnKind::NoContent, None));
                    true
                }
                Some(arg) => {
                    let kind = classify_return_expr(arg, ctx_param);
                    if !allow_unknown && kind == ReturnKind::Unknown {
                        return false;
                    }
                    let asp = arg.span();
                    out.push((sp.start, sp.end, kind, Some((asp.start, asp.end))));
                    true
                }
            }
        }
        Statement::BlockStatement(b) => {
            collect_returns_in_stmts(&b.body, ctx_param, allow_unknown, out)
        }
        Statement::IfStatement(if_stmt) => {
            if !collect_returns_in_stmt(&if_stmt.consequent, ctx_param, allow_unknown, out) {
                return false;
            }
            if let Some(alt) = &if_stmt.alternate {
                if !collect_returns_in_stmt(alt, ctx_param, allow_unknown, out) {
                    return false;
                }
            }
            true
        }
        Statement::ForStatement(f) => {
            collect_returns_in_stmt(&f.body, ctx_param, allow_unknown, out)
        }
        Statement::ForInStatement(f) => {
            collect_returns_in_stmt(&f.body, ctx_param, allow_unknown, out)
        }
        Statement::ForOfStatement(f) => {
            collect_returns_in_stmt(&f.body, ctx_param, allow_unknown, out)
        }
        Statement::WhileStatement(w) => {
            collect_returns_in_stmt(&w.body, ctx_param, allow_unknown, out)
        }
        Statement::DoWhileStatement(d) => {
            collect_returns_in_stmt(&d.body, ctx_param, allow_unknown, out)
        }
        Statement::SwitchStatement(sw) => {
            for case in &sw.cases {
                if !collect_returns_in_stmts(&case.consequent, ctx_param, allow_unknown, out) {
                    return false;
                }
            }
            true
        }
        Statement::TryStatement(t) => {
            if !collect_returns_in_stmts(&t.block.body, ctx_param, allow_unknown, out) {
                return false;
            }
            if let Some(h) = &t.handler {
                if !collect_returns_in_stmts(&h.body.body, ctx_param, allow_unknown, out) {
                    return false;
                }
            }
            if let Some(f) = &t.finalizer {
                if !collect_returns_in_stmts(&f.body, ctx_param, allow_unknown, out) {
                    return false;
                }
            }
            true
        }
        Statement::LabeledStatement(l) => {
            collect_returns_in_stmt(&l.body, ctx_param, allow_unknown, out)
        }
        _ => true,
    }
}

/// Adapt the final handler of `defineHandler(...mws, finalHandler)` so plain object,
/// string, or `null`/`undefined` returns are explicitly converted to `c.json(...)`,
/// `c.html(...)`, or `c.body(null, 204)` matching Hono v5 `toResponse`, keeping the
/// handler eligible for 100% Zero-Context AOT inlining.
pub fn adapt_define_handler_final(expr: &Expression<'_>, source: &str) -> Option<String> {
    match strip_parens(expr) {
        Expression::ArrowFunctionExpression(arrow) => {
            let ctx_param = arrow.params.items.first().and_then(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                _ => None,
            });
            match &arrow.body {
                ArrowFunctionBody::FunctionBody(fb) => adapt_block_fn(
                    arrow.span().start,
                    arrow.span().end,
                    arrow.params.span.start,
                    arrow.params.span.end,
                    arrow.params.items.is_empty() && arrow.params.rest.is_none(),
                    ctx_param,
                    &fb.statements,
                    source,
                ),
                other => {
                    let body_expr = other.as_expression()?;
                    let kind = classify_return_expr(body_expr, ctx_param);
                    match kind {
                        ReturnKind::Unknown => None,
                        ReturnKind::Response => {
                            let sp = arrow.span();
                            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
                        }
                        ReturnKind::Json | ReturnKind::Html | ReturnKind::NoContent => {
                            let bsp = body_expr.span();
                            let expr_src = source[bsp.start as usize..bsp.end as usize].trim();
                            let async_kw = if arrow.r#async { "async " } else { "" };
                            if let Some(c) = ctx_param {
                                let psp = arrow.params.span;
                                let params_src =
                                    source[psp.start as usize..psp.end as usize].trim();
                                let wrapped = wrap_return_expr(kind, expr_src, c);
                                Some(format!("{async_kw}{params_src} => {wrapped}"))
                            } else if arrow.params.items.is_empty() && arrow.params.rest.is_none() {
                                let wrapped = wrap_return_expr(kind, expr_src, "__pyris_c");
                                Some(format!("{async_kw}(__pyris_c) => {wrapped}"))
                            } else {
                                None
                            }
                        }
                    }
                }
            }
        }
        Expression::FunctionExpression(func) => {
            if func.generator {
                return None;
            }
            let body = func.body.as_ref()?;
            let ctx_param = func.params.items.first().and_then(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
                _ => None,
            });
            adapt_block_fn(
                func.span().start,
                func.span().end,
                func.params.span.start,
                func.params.span.end,
                func.params.items.is_empty() && func.params.rest.is_none(),
                ctx_param,
                &body.statements,
                source,
            )
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn adapt_block_fn(
    fn_start: u32,
    fn_end: u32,
    params_start: u32,
    params_end: u32,
    params_empty: bool,
    ctx_param: Option<&str>,
    stmts: &[Statement<'_>],
    source: &str,
) -> Option<String> {
    if !block_always_terminates(stmts) {
        return None;
    }
    let mut returns = Vec::new();
    if !collect_returns_in_stmts(stmts, ctx_param, false, &mut returns) {
        return None;
    }
    let needs_rewrite = returns
        .iter()
        .any(|(_, _, kind, _)| *kind != ReturnKind::Response);
    if !needs_rewrite {
        return Some(
            source[fn_start as usize..fn_end as usize]
                .trim()
                .to_string(),
        );
    }

    let (ctx_name, inject_param) = match ctx_param {
        Some(c) => (c, false),
        None if params_empty => ("__pyris_c", true),
        None => return None,
    };

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    if inject_param {
        edits.push((
            (params_start - fn_start) as usize,
            (params_end - fn_start) as usize,
            format!("({ctx_name})"),
        ));
    }
    for (r_start, r_end, kind, arg_span) in returns {
        if kind == ReturnKind::Response {
            continue;
        }
        match arg_span {
            Some((a_start, a_end)) => {
                let expr_src = source[a_start as usize..a_end as usize].trim();
                let wrapped = wrap_return_expr(kind, expr_src, ctx_name);
                edits.push((
                    (a_start - fn_start) as usize,
                    (a_end - fn_start) as usize,
                    wrapped,
                ));
            }
            None => {
                edits.push((
                    (r_start - fn_start) as usize,
                    (r_end - fn_start) as usize,
                    format!("return {ctx_name}.body(null, 204);"),
                ));
            }
        }
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0));
    let mut patched = source[fn_start as usize..fn_end as usize].to_string();
    for (s, e, rep) in edits {
        patched.replace_range(s..e, &rep);
    }
    Some(patched.trim().to_string())
}

/// Fixed Hono v5 request validation target order for `defineHandler({ ... })`.
const DH_FORM2_TARGETS: [&str; 7] = [
    "param", "query", "header", "cookie", "form", "json", "body",
];

/// Extract `(inputs, response)` from a Hono v5 `defineHandler({ param, query, ... })` options object.
/// Rejects spreads, computed keys, unknown keys, or inline validator functions `(val, c) => ...`
fn collect_safe_ctx_response_calls_expr(
    expr: &Expression<'_>,
    ctx_name: &str,
    source: &str,
    edits: &mut Vec<(usize, usize, String)>,
) {
    match strip_parens(expr) {
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = strip_parens(&call.callee) {
                if let Expression::Identifier(obj) = strip_parens(&mem.object) {
                    if obj.name.as_str() == ctx_name
                        && (1..=2).contains(&call.arguments.len())
                        && call.arguments.iter().all(|a| a.as_expression().is_some())
                    {
                        let method = mem.property.name.as_str();
                        let a0_sp = call.arguments[0].as_expression().unwrap().span();
                        let a0 = source[a0_sp.start as usize..a0_sp.end as usize].trim();
                        let a1 = call.arguments.get(1).and_then(|a| a.as_expression()).map(|e| {
                            let sp = e.span();
                            source[sp.start as usize..sp.end as usize].trim()
                        });
                        if !contains_ident(a0, ctx_name)
                            && a1.is_none_or(|s| !contains_ident(s, ctx_name))
                        {
                            let replacement = match method {
                                "text" => {
                                    let st = a1.unwrap_or("200");
                                    Some(format!(
                                        "new Response(({a0}), {{ status: ({st}), headers: {{ \"content-type\": \"text/plain; charset=UTF-8\" }} }})"
                                    ))
                                }
                                "json" => {
                                    let st = a1.unwrap_or("200");
                                    Some(format!(
                                        "new Response(JSON.stringify({a0}), {{ status: ({st}), headers: {{ \"content-type\": \"application/json; charset=UTF-8\" }} }})"
                                    ))
                                }
                                "html" => {
                                    let st = a1.unwrap_or("200");
                                    Some(format!(
                                        "new Response(({a0}), {{ status: ({st}), headers: {{ \"content-type\": \"text/html; charset=UTF-8\" }} }})"
                                    ))
                                }
                                "body" => {
                                    let st = a1.unwrap_or("200");
                                    Some(format!("new Response(({a0}), {{ status: ({st}) }})"))
                                }
                                "redirect" => {
                                    let st = a1.unwrap_or("302");
                                    Some(format!(
                                        "new Response(null, {{ status: ({st}), headers: {{ location: ({a0}) }} }})"
                                    ))
                                }
                                _ => None,
                            };
                            if let Some(rep) = replacement {
                                let sp = call.span();
                                edits.push((sp.start as usize, sp.end as usize, rep));
                                return;
                            }
                        }
                    }
                }
            }
            for arg in &call.arguments {
                if let Some(e) = arg.as_expression() {
                    collect_safe_ctx_response_calls_expr(e, ctx_name, source, edits);
                }
            }
        }
        Expression::ConditionalExpression(c) => {
            collect_safe_ctx_response_calls_expr(&c.consequent, ctx_name, source, edits);
            collect_safe_ctx_response_calls_expr(&c.alternate, ctx_name, source, edits);
        }
        Expression::LogicalExpression(l) => {
            collect_safe_ctx_response_calls_expr(&l.left, ctx_name, source, edits);
            collect_safe_ctx_response_calls_expr(&l.right, ctx_name, source, edits);
        }
        Expression::SequenceExpression(seq) => {
            for e in &seq.expressions {
                collect_safe_ctx_response_calls_expr(e, ctx_name, source, edits);
            }
        }
        _ => {}
    }
}

fn collect_safe_ctx_response_calls_stmt(
    stmt: &Statement<'_>,
    ctx_name: &str,
    source: &str,
    edits: &mut Vec<(usize, usize, String)>,
) {
    match stmt {
        Statement::BlockStatement(b) => {
            for s in &b.body {
                collect_safe_ctx_response_calls_stmt(s, ctx_name, source, edits);
            }
        }
        Statement::IfStatement(i) => {
            collect_safe_ctx_response_calls_stmt(&i.consequent, ctx_name, source, edits);
            if let Some(alt) = &i.alternate {
                collect_safe_ctx_response_calls_stmt(alt, ctx_name, source, edits);
            }
        }
        Statement::ReturnStatement(r) => {
            if let Some(arg) = &r.argument {
                collect_safe_ctx_response_calls_expr(arg, ctx_name, source, edits);
            }
        }
        Statement::ExpressionStatement(e) => {
            collect_safe_ctx_response_calls_expr(&e.expression, ctx_name, source, edits);
        }
        Statement::VariableDeclaration(vd) => {
            for d in &vd.declarations {
                if let Some(init) = &d.init {
                    collect_safe_ctx_response_calls_expr(init, ctx_name, source, edits);
                }
            }
        }
        Statement::TryStatement(t) => {
            for s in &t.block.body {
                collect_safe_ctx_response_calls_stmt(s, ctx_name, source, edits);
            }
            if let Some(h) = &t.handler {
                for s in &h.body.body {
                    collect_safe_ctx_response_calls_stmt(s, ctx_name, source, edits);
                }
            }
            if let Some(f) = &t.finalizer {
                for s in &f.body {
                    collect_safe_ctx_response_calls_stmt(s, ctx_name, source, edits);
                }
            }
        }
        _ => {}
    }
}

/// Adapt an inline Form 2 validator function `(value, c) => ...` into a Zero-Context-safe
/// 1-arg function expression by rewriting safe `c.text`/`c.json`/`c.html`/`c.body`/`c.redirect`
/// early-return calls to `new Response(...)`. Returns `None` if `c` is used in any other way
/// (or if a `response` transformer uses `c` or constructs a `Response`), preserving safe fallback.
fn adapt_form2_inline_validator_fn(
    val: &Expression<'_>,
    source: &str,
    is_response: bool,
) -> Option<String> {
    let (params, body_expr_opt, body_stmts_opt, body_span, fn_span) = match val {
        Expression::ArrowFunctionExpression(arrow) => {
            let (be, bs, bsp) = match &arrow.body {
                ArrowFunctionBody::FunctionBody(fb) => (None, Some(fb.statements.as_slice()), fb.span),
                other => {
                    let e = other.as_expression()?;
                    (Some(e), None, e.span())
                }
            };
            (&arrow.params, be, bs, bsp, arrow.span())
        }
        Expression::FunctionExpression(func) => {
            if func.generator {
                return None;
            }
            let fb = func.body.as_ref()?;
            (&func.params, None, Some(fb.statements.as_slice()), fb.span, func.span())
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > 2 {
        return None;
    }
    let c_name = match params.items.get(1) {
        None => None,
        Some(p) => match &p.pattern {
            BindingPattern::BindingIdentifier(id) => Some(id.name.as_str()),
            _ => return None,
        },
    };
    if let (Some(cn), Some(p0)) = (c_name, params.items.first()) {
        let p0_sp = p0.span();
        if contains_ident(&source[p0_sp.start as usize..p0_sp.end as usize], cn) {
            return None;
        }
    }

    let fn_start = fn_span.start as usize;
    let fn_end = fn_span.end as usize;
    let b_start = body_span.start as usize;
    let b_end = body_span.end as usize;
    let fn_src = &source[fn_start..fn_end];
    let body_src = &source[b_start..b_end];

    if is_response {
        if contains_ident(body_src, "Response") {
            return None;
        }
        if let Some(cn) = c_name {
            if contains_ident(body_src, cn) {
                return None;
            }
        }
        return Some(fn_src.trim().to_string());
    }

    let Some(cn) = c_name else {
        return Some(fn_src.trim().to_string());
    };
    if !contains_ident(body_src, cn) {
        return Some(fn_src.trim().to_string());
    }

    let mut edits: Vec<(usize, usize, String)> = Vec::new();
    if let Some(be) = body_expr_opt {
        collect_safe_ctx_response_calls_expr(be, cn, source, &mut edits);
    } else if let Some(stmts) = body_stmts_opt {
        for s in stmts {
            collect_safe_ctx_response_calls_stmt(s, cn, source, &mut edits);
        }
    }
    edits.sort_by(|a, b| b.0.cmp(&a.0));
    let mut patched_body = body_src.to_string();
    for (s, e, rep) in edits {
        patched_body.replace_range((s - b_start)..(e - b_start), &rep);
    }
    if contains_ident(&patched_body, cn) {
        return None;
    }

    let mut patched_fn = fn_src.to_string();
    patched_fn.replace_range((b_start - fn_start)..(b_end - fn_start), &patched_body);
    Some(patched_fn.trim().to_string())
}

/// Extract Form 2 options from `defineHandler({ param, query, header, cookie, form, json, body, response })`.
/// Accepts both Standard Schema expressions and Zero-Context-safe inline validator functions `(value, c) => ...`;
/// complex custom validators using unsupported `Context` APIs return `None` to fall back safely.
pub fn extract_define_handler_form2_options(
    expr: &Expression<'_>,
    source: &str,
) -> Option<(Vec<(String, String)>, Vec<String>, Option<String>)> {
    let Expression::ObjectExpression(obj) = strip_parens(expr) else {
        return None;
    };
    let mut raw_inputs: HashMap<String, String> = HashMap::new();
    let mut fn_target_set: HashSet<String> = HashSet::new();
    let mut response_schema: Option<String> = None;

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
        let val = strip_parens(&p.value);
        let is_inline_fn = matches!(
            val,
            Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_)
        );
        let val_src = if is_inline_fn {
            adapt_form2_inline_validator_fn(val, source, key == "response")?
        } else {
            let vsp = val.span();
            source[vsp.start as usize..vsp.end as usize]
                .trim()
                .to_string()
        };
        if key == "response" {
            response_schema = Some(val_src);
        } else if DH_FORM2_TARGETS.contains(&key) {
            if is_inline_fn {
                fn_target_set.insert(key.to_string());
            }
            raw_inputs.insert(key.to_string(), val_src);
        } else {
            return None;
        }
    }

    let mut ordered_inputs = Vec::new();
    let mut fn_targets = Vec::new();
    for target in DH_FORM2_TARGETS {
        if let Some(schema_src) = raw_inputs.remove(target) {
            if fn_target_set.contains(target) {
                fn_targets.push(target.to_string());
            }
            ordered_inputs.push((target.to_string(), schema_src));
        }
    }
    Some((ordered_inputs, fn_targets, response_schema))
}

fn extract_input_binding_src(pat: &BindingPattern<'_>, ctx_name: &str, source: &str) -> Option<String> {
    match pat {
        BindingPattern::BindingIdentifier(id) => {
            if id.name.as_str() == ctx_name {
                return None;
            }
            Some(id.name.as_str().to_string())
        }
        BindingPattern::ObjectPattern(obj) => {
            if obj.rest.is_some() || obj.properties.is_empty() {
                return None;
            }
            for prop in &obj.properties {
                if !matches!(
                    &prop.key,
                    PropertyKey::StaticIdentifier(_)
                        | PropertyKey::StaticStringLiteral(_)
                        | PropertyKey::StringLiteral(_)
                ) {
                    return None;
                }
                match &prop.value {
                    BindingPattern::BindingIdentifier(id) => {
                        if id.name.as_str() == ctx_name {
                            return None;
                        }
                    }
                    _ => return None,
                }
            }
            let sp = obj.span();
            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
        }
        _ => None,
    }
}

/// Adapt the final handler of Hono v5 `defineHandler({ ... })(...mws, (c, input) => ...)` into a
/// standard 1-arg `(c) => ...` handler eligible for Zero-Context AOT inlining:
/// - Binds the 2nd parameter (`input` or `{ param, query, ... }`) from `__pyris_dh_input`.
/// - When `response_schema` is `None`, adapts plain object/string/null returns to `c.json`/`c.html`/`c.body(null, 204)`.
/// - When `response_schema` is `Some(schema)`, wraps non-Response returns in `__pyris_dh_resp(schema, expr)`.
pub fn adapt_define_handler_form2_final(
    expr: &Expression<'_>,
    source: &str,
    response_schema: Option<&str>,
) -> Option<String> {
    let (is_async, params, body_stmts_or_expr, fn_start, fn_end) = match strip_parens(expr) {
        Expression::ArrowFunctionExpression(arrow) => (
            arrow.r#async,
            &arrow.params,
            match &arrow.body {
                ArrowFunctionBody::FunctionBody(fb) => Ok((fb.span.start, fb.span.end, fb.statements.as_slice())),
                other => Err(other.as_expression()?),
            },
            arrow.span().start,
            arrow.span().end,
        ),
        Expression::FunctionExpression(func) => {
            if func.generator {
                return None;
            }
            let body = func.body.as_ref()?;
            (
                func.r#async,
                &func.params,
                Ok((body.span.start, body.span.end, body.statements.as_slice())),
                func.span().start,
                func.span().end,
            )
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > 2 {
        return None;
    }
    let ctx_name = match params.items.first() {
        None => "__pyris_c",
        Some(p) => match &p.pattern {
            BindingPattern::BindingIdentifier(id) => id.name.as_str(),
            _ => return None,
        },
    };
    let input_binding = match params.items.get(1) {
        None => None,
        Some(p) => Some(extract_input_binding_src(&p.pattern, ctx_name, source)?),
    };
    let input_decl = match &input_binding {
        Some(lhs) => format!("const {lhs} = __pyris_dh_input; "),
        None => String::new(),
    };
    let async_kw = if is_async || response_schema.is_some() {
        "async "
    } else {
        ""
    };

    match body_stmts_or_expr {
        Err(body_expr) => {
            let kind = classify_return_expr(body_expr, Some(ctx_name));
            let bsp = body_expr.span();
            let expr_src = source[bsp.start as usize..bsp.end as usize].trim();
            let ret_expr = if let Some(resp_schema) = response_schema {
                if kind == ReturnKind::Response {
                    expr_src.to_string()
                } else {
                    format!("__pyris_dh_resp(({resp_schema}), ({expr_src}))")
                }
            } else {
                if kind == ReturnKind::Unknown {
                    return None;
                }
                wrap_return_expr(kind, expr_src, ctx_name)
            };
            Some(format!("{async_kw}({ctx_name}) => {{ {input_decl}return {ret_expr}; }}"))
        }
        Ok((body_start, body_end, stmts)) => {
            if !block_always_terminates(stmts) {
                return None;
            }
            let mut returns = Vec::new();
            if !collect_returns_in_stmts(
                stmts,
                Some(ctx_name),
                response_schema.is_some(),
                &mut returns,
            ) {
                return None;
            }

            let mut edits: Vec<(usize, usize, String)> = Vec::new();
            for (r_start, r_end, kind, arg_span) in returns {
                if kind == ReturnKind::Response {
                    continue;
                }
                match (response_schema, arg_span) {
                    (Some(resp_schema), Some((a_start, a_end))) => {
                        let expr_src = source[a_start as usize..a_end as usize].trim();
                        edits.push((
                            (a_start - body_start) as usize,
                            (a_end - body_start) as usize,
                            format!("__pyris_dh_resp(({resp_schema}), ({expr_src}))"),
                        ));
                    }
                    (Some(resp_schema), None) => {
                        edits.push((
                            (r_start - body_start) as usize,
                            (r_end - body_start) as usize,
                            format!("return __pyris_dh_resp(({resp_schema}), void 0);"),
                        ));
                    }
                    (None, Some((a_start, a_end))) => {
                        let expr_src = source[a_start as usize..a_end as usize].trim();
                        let wrapped = wrap_return_expr(kind, expr_src, ctx_name);
                        edits.push((
                            (a_start - body_start) as usize,
                            (a_end - body_start) as usize,
                            wrapped,
                        ));
                    }
                    (None, None) => {
                        edits.push((
                            (r_start - body_start) as usize,
                            (r_end - body_start) as usize,
                            format!("return {ctx_name}.body(null, 204);"),
                        ));
                    }
                }
            }
            let _ = (fn_start, fn_end);
            edits.sort_by(|a, b| b.0.cmp(&a.0));
            let mut body_patched = source[body_start as usize..body_end as usize].to_string();
            for (s, e, rep) in edits {
                body_patched.replace_range(s..e, &rep);
            }
            // Inject `const <input> = __pyris_dh_input;` right after opening `{`.
            if !input_decl.is_empty() && body_patched.starts_with('{') {
                body_patched.insert_str(1, &format!(" {input_decl}"));
            }
            Some(format!("{async_kw}({ctx_name}) => {body_patched}"))
        }
    }
}

