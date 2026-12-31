//! Hono v5 `defineHandler` / `composeHandlers` AOT unwrapping and cross-file
//! relative-imported `createFactory` / `createMiddleware` / `defineMiddleware` /
//! `defineHandler` / `createHandlers` resolution.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrowFunctionBody, BindingPattern, CallExpression, Declaration,
    ExportDefaultDeclarationKind, Expression, Function, ImportDeclarationSpecifier,
    ObjectMethodKind, ObjectPropertyKind, PropertyKey, Statement, UnaryOperator,
    VariableDeclarationKind,
};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::analyzer::transpile_to_js;
use crate::ir::{ExternalConstValue, ImportedName};
use crate::jsx_aot::contains_ident;
use crate::project::{module_export_name_str, resolve_module_path};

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

fn strip_parens<'a>(mut expr: &'a Expression<'a>) -> &'a Expression<'a> {
    while let Expression::ParenthesizedExpression(p) = expr {
        expr = &p.expression;
    }
    expr
}

fn is_undefined_expr(expr: &Expression<'_>) -> bool {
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

// ---------------------------------------------------------------------------
// Cross-file relative-imported factory / middleware / handler resolution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExportedBinding {
    Mw(String),
    OfficialMw(String, Vec<(String, String)>),
    HandlerChain(Vec<String>),
    HandlerList(Vec<String>),
    Factory(ImportedFactorySpec),
    Const(ExternalConstValue),
}

#[derive(Debug, Clone, Default)]
struct ModuleExports {
    /// export name ("default" or named) -> binding
    exports: HashMap<String, ExportedBinding>,
    /// Named re-exports: exported_name -> (relative_source, imported_name)
    reexports: HashMap<String, (String, ImportedName)>,
    /// Wildcard re-exports: relative sources (`export * from "./..."`)
    wildcard_reexports: Vec<String>,
}

/// Resolve relative-imported self-contained Hono factory / middleware / handler bindings
/// for a source file located in `base_dir`.
pub fn collect_imported_handler_bindings(
    base_dir: &Path,
    entry_source: &str,
    entry_filename: &str,
) -> (ExternalBindings, HashSet<PathBuf>) {
    let mut out = ExternalBindings::default();
    let mut deps = HashSet::new();
    let mut synthetic_set: BTreeSet<(String, String)> = BTreeSet::new();
    let mut cache: HashMap<PathBuf, ModuleExports> = HashMap::new();

    let allocator = Allocator::default();
    let source_type = SourceType::from_path(entry_filename).unwrap_or_else(|_| SourceType::tsx());
    let parsed = Parser::new(&allocator, entry_source, source_type).parse();
    if !parsed.diagnostics.is_empty() {
        return (out, deps);
    }

    for stmt in &parsed.program.body {
        let Statement::ImportDeclaration(decl) = stmt else {
            continue;
        };
        let Some(src) = decl.source.value.as_str() else {
            continue;
        };
        if !src.starts_with("./") && !src.starts_with("../") {
            continue;
        }
        let Some(specs) = &decl.specifiers else {
            continue;
        };
        let Some(resolved) = resolve_module_path(base_dir, src) else {
            continue;
        };
        for spec in specs {
            let (local, imported) = match spec {
                ImportDeclarationSpecifier::ImportSpecifier(s) => {
                    let imported_name = module_export_name_str(&s.imported).to_string();
                    (s.local.name.to_string(), ImportedName::Named(imported_name))
                }
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    (d.local.name.to_string(), ImportedName::Default)
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => continue,
            };
            let mut visiting = HashSet::new();
            if let Some(binding) =
                resolve_export_recursive(&resolved, &imported, &mut cache, &mut deps, &mut visiting)
            {
                match binding {
                    ExportedBinding::Mw(js) => {
                        out.mw_bindings.insert(local, js);
                    }
                    ExportedBinding::OfficialMw(js, imps) => {
                        out.mw_bindings.insert(local, js);
                        for imp in imps {
                            synthetic_set.insert(imp);
                        }
                    }
                    ExportedBinding::HandlerChain(chain) => {
                        out.handler_chain_bindings.insert(local, chain);
                    }
                    ExportedBinding::HandlerList(list) => {
                        out.handler_list_bindings.insert(local, list);
                    }
                    ExportedBinding::Factory(spec) => {
                        out.factories.insert(local, spec);
                    }
                    ExportedBinding::Const(val) => {
                        out.const_bindings.insert(local, val);
                    }
                }
            }
        }
    }

    out.synthetic_imports = synthetic_set.into_iter().collect();
    (out, deps)
}

fn resolve_export_recursive(
    file_path: &Path,
    target: &ImportedName,
    cache: &mut HashMap<PathBuf, ModuleExports>,
    deps: &mut HashSet<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
) -> Option<ExportedBinding> {
    let canonical = fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    if !visiting.insert(canonical.clone()) {
        return None;
    }

    if !cache.contains_key(&canonical) {
        let Ok(raw_src) = fs::read_to_string(file_path) else {
            return None;
        };
        let filename = file_path.to_string_lossy().to_string();
        let Ok(js_src) = transpile_to_js(&raw_src, &filename) else {
            return None;
        };
        let dir = file_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let seeded_consts =
            collect_module_relative_consts(dir, &js_src, cache, deps, visiting);
        let parsed_exports = extract_module_handler_exports_with_consts(&js_src, &seeded_consts);
        cache.insert(canonical.clone(), parsed_exports);
    }

    let key = match target {
        ImportedName::Default => "default",
        ImportedName::Named(n) => n.as_str(),
    };

    let mod_exports = cache.get(&canonical)?.clone();
    if let Some(binding) = mod_exports.exports.get(key) {
        deps.insert(canonical);
        return Some(binding.clone());
    }

    let dir = file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    if let Some((re_src, re_name)) = mod_exports.reexports.get(key) {
        if let Some(next_path) = resolve_module_path(dir, re_src) {
            if let Some(b) = resolve_export_recursive(&next_path, re_name, cache, deps, visiting) {
                deps.insert(canonical);
                return Some(b);
            }
        }
    }

    if matches!(target, ImportedName::Named(_)) {
        for wild_src in &mod_exports.wildcard_reexports {
            if let Some(next_path) = resolve_module_path(dir, wild_src) {
                if let Some(b) = resolve_export_recursive(&next_path, target, cache, deps, visiting)
                {
                    deps.insert(canonical);
                    return Some(b);
                }
            }
        }
    }

    None
}

fn collect_module_relative_consts(
    base_dir: &Path,
    js_source: &str,
    cache: &mut HashMap<PathBuf, ModuleExports>,
    deps: &mut HashSet<PathBuf>,
    visiting: &mut HashSet<PathBuf>,
) -> HashMap<String, ExternalConstValue> {
    let mut out = HashMap::new();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return out;
    }
    for stmt in &parsed.program.body {
        let Statement::ImportDeclaration(decl) = stmt else {
            continue;
        };
        let Some(src) = decl.source.value.as_str() else {
            continue;
        };
        if !src.starts_with("./") && !src.starts_with("../") {
            continue;
        }
        let Some(specs) = &decl.specifiers else {
            continue;
        };
        let Some(resolved) = resolve_module_path(base_dir, src) else {
            continue;
        };
        for spec in specs {
            let (local, imported) = match spec {
                ImportDeclarationSpecifier::ImportSpecifier(s) => (
                    s.local.name.to_string(),
                    ImportedName::Named(module_export_name_str(&s.imported).to_string()),
                ),
                ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                    (d.local.name.to_string(), ImportedName::Default)
                }
                ImportDeclarationSpecifier::ImportNamespaceSpecifier(_) => continue,
            };
            let mut sub_visiting = visiting.clone();
            if let Some(ExportedBinding::Const(cv)) =
                resolve_export_recursive(&resolved, &imported, cache, deps, &mut sub_visiting)
            {
                out.insert(local, cv);
            }
        }
    }
    out
}

#[cfg(test)]
fn extract_module_handler_exports(js_source: &str) -> ModuleExports {
    extract_module_handler_exports_with_consts(js_source, &HashMap::new())
}

fn extract_module_handler_exports_with_consts(
    js_source: &str,
    seeded_consts: &HashMap<String, ExternalConstValue>,
) -> ModuleExports {
    let mut result = ModuleExports::default();
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, js_source, SourceType::mjs()).parse();
    if !parsed.diagnostics.is_empty() {
        return result;
    }

    let mut factory_ctors: Vec<String> = Vec::new();
    let mut factory_class_ctors: Vec<String> = Vec::new();
    let mut mw_identity_fns: Vec<String> = Vec::new();
    let mut define_handler_fns: Vec<String> = Vec::new();
    let mut compose_handlers_fns: Vec<String> = Vec::new();

    let mut local_factories: HashMap<String, ImportedFactorySpec> = HashMap::new();
    let mut local_mw: HashMap<String, String> = HashMap::new();
    let mut local_chains: HashMap<String, Vec<String>> = HashMap::new();
    let mut local_lists: HashMap<String, Vec<String>> = HashMap::new();
    let mut local_plain_fns: HashMap<String, String> = HashMap::new();
    let mut official_mw_imports: HashMap<String, (String, String)> = HashMap::new();
    let mut local_official_mw: HashMap<String, (String, Vec<(String, String)>)> = HashMap::new();
    let mut local_const_values: HashMap<String, ExternalConstValue> = seeded_consts.clone();
    let mut private_idents: HashSet<String> = HashSet::new();
    let mut has_top_level_side_effect = false;

    // Pass 1: collect imports and top-level non-inlined declarations into `private_idents`.
    for stmt in &parsed.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                let pkg = decl.source.value.as_str().unwrap_or("");
                if let Some(specs) = &decl.specifiers {
                    for spec in specs {
                        match spec {
                            ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                let local = s.local.name.to_string();
                                let imported = module_export_name_str(&s.imported);
                                if pkg == "hono/factory" {
                                    match imported {
                                        "createFactory" => factory_ctors.push(local),
                                        "Factory" => factory_class_ctors.push(local),
                                        "createMiddleware" => mw_identity_fns.push(local),
                                        _ => {
                                            private_idents.insert(local);
                                        }
                                    }
                                } else if pkg == "hono/handler" {
                                    match imported {
                                        "defineMiddleware" => mw_identity_fns.push(local),
                                        "defineHandler" => define_handler_fns.push(local),
                                        "composeHandlers" => compose_handlers_fns.push(local),
                                        _ => {
                                            private_idents.insert(local);
                                        }
                                    }
                                } else {
                                    if crate::analyzer::is_known_pure_mw_pkg(pkg)
                                        && pkg != "hono/context-storage"
                                        && pkg != "@hono/zod-validator"
                                    {
                                        official_mw_imports.insert(
                                            local.clone(),
                                            (pkg.to_string(), imported.to_string()),
                                        );
                                    }
                                    private_idents.insert(local);
                                }
                            }
                            ImportDeclarationSpecifier::ImportDefaultSpecifier(d) => {
                                private_idents.insert(d.local.name.to_string());
                            }
                            ImportDeclarationSpecifier::ImportNamespaceSpecifier(n) => {
                                private_idents.insert(n.local.name.to_string());
                            }
                        }
                    }
                }
            }
            Statement::FunctionDeclaration(fd) => {
                if let Some(id) = &fd.id {
                    let name = id.name.as_str();
                    private_idents.insert(name.to_string());
                    if !crate::analyzer::has_reassignment(js_source, name) {
                        if let Some(fn_js) = extract_plain_function_js(fd, js_source) {
                            local_plain_fns.insert(name.to_string(), fn_js);
                        }
                    }
                }
            }
            Statement::ClassDeclaration(cd) => {
                if let Some(id) = &cd.id {
                    private_idents.insert(id.name.to_string());
                }
            }
            Statement::ExportFromDeclaration(ef) => {
                if let Some(src) = ef.source.value.as_str() {
                    if src.starts_with("./") || src.starts_with("../") {
                        for spec in &ef.specifiers {
                            let local = module_export_name_str(&spec.local);
                            let exported = module_export_name_str(&spec.exported).to_string();
                            let imp = if local == "default" {
                                ImportedName::Default
                            } else {
                                ImportedName::Named(local.to_string())
                            };
                            result.reexports.insert(exported, (src.to_string(), imp));
                        }
                    }
                }
            }
            Statement::ExportAllDeclaration(ea) => {
                if let Some(src) = ea.source.value.as_str() {
                    if src.starts_with("./") || src.starts_with("../") {
                        result.wildcard_reexports.push(src.to_string());
                    }
                }
            }
            Statement::ExpressionStatement(_)
            | Statement::IfStatement(_)
            | Statement::ForStatement(_)
            | Statement::ForInStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
            | Statement::SwitchStatement(_)
            | Statement::TryStatement(_)
            | Statement::ThrowStatement(_)
            | Statement::WithStatement(_)
            | Statement::LabeledStatement(_)
            | Statement::BlockStatement(_) => {
                has_top_level_side_effect = true;
            }
            _ => {}
        }
    }

    // Pass 2: walk variable declarations & exports in order.
    let mut pending_exports: Vec<(String, ExportedBinding)> = Vec::new();
    let mut plain_pending_exports: Vec<(String, ExportedBinding)> = Vec::new();
    for stmt in &parsed.program.body {
        let (var_decl, is_exported) = match stmt {
            Statement::VariableDeclaration(vd) => (vd, false),
            Statement::ExportDeclaration(ed) => match &ed.declaration {
                Declaration::VariableDeclaration(vd) => (vd, true),
                Declaration::FunctionDeclaration(fd) => {
                    if let Some(id) = &fd.id {
                        let name = id.name.as_str();
                        private_idents.insert(name.to_string());
                        if !crate::analyzer::has_reassignment(js_source, name) {
                            if let Some(fn_js) = extract_plain_function_js(fd, js_source) {
                                local_plain_fns.insert(name.to_string(), fn_js.clone());
                                plain_pending_exports
                                    .push((name.to_string(), ExportedBinding::Mw(fn_js)));
                            }
                        }
                    }
                    continue;
                }
                Declaration::ClassDeclaration(cd) => {
                    if let Some(id) = &cd.id {
                        private_idents.insert(id.name.to_string());
                    }
                    continue;
                }
                _ => continue,
            },
            Statement::ExportNamedDeclaration(en) => {
                for spec in &en.specifiers {
                    let local = module_export_name_str(&spec.local);
                    let exported = module_export_name_str(&spec.exported).to_string();
                    if let Some(js) = local_mw.get(local) {
                        pending_exports.push((exported, ExportedBinding::Mw(js.clone())));
                    } else if let Some(ch) = local_chains.get(local) {
                        pending_exports
                            .push((exported, ExportedBinding::HandlerChain(ch.clone())));
                    } else if let Some(ls) = local_lists.get(local) {
                        pending_exports.push((exported, ExportedBinding::HandlerList(ls.clone())));
                    } else if let Some(f) = local_factories.get(local) {
                        pending_exports.push((exported, ExportedBinding::Factory(f.clone())));
                    } else if let Some((js, imps)) = local_official_mw.get(local) {
                        plain_pending_exports.push((
                            exported,
                            ExportedBinding::OfficialMw(js.clone(), imps.clone()),
                        ));
                    } else if let Some(js) = local_plain_fns.get(local) {
                        plain_pending_exports.push((exported, ExportedBinding::Mw(js.clone())));
                    } else if let Some(cv) = local_const_values.get(local) {
                        plain_pending_exports.push((exported, ExportedBinding::Const(cv.clone())));
                    }
                }
                continue;
            }
            Statement::ExportDefaultDeclaration(ed) => {
                match &ed.declaration {
                    ExportDefaultDeclarationKind::Identifier(id) => {
                        let local = id.name.as_str();
                        if let Some(js) = local_mw.get(local) {
                            pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js.clone())));
                        } else if let Some(ch) = local_chains.get(local) {
                            pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::HandlerChain(ch.clone()),
                            ));
                        } else if let Some(ls) = local_lists.get(local) {
                            pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::HandlerList(ls.clone()),
                            ));
                        } else if let Some(f) = local_factories.get(local) {
                            pending_exports
                                .push(("default".to_string(), ExportedBinding::Factory(f.clone())));
                        } else if let Some((js, imps)) = local_official_mw.get(local) {
                            plain_pending_exports.push((
                                "default".to_string(),
                                ExportedBinding::OfficialMw(js.clone(), imps.clone()),
                            ));
                        } else if let Some(js) = local_plain_fns.get(local) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js.clone())));
                        } else if let Some(cv) = local_const_values.get(local) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Const(cv.clone())));
                        }
                    }
                    ExportDefaultDeclarationKind::CallExpression(call) => {
                        if let Some((js, imps)) = try_extract_official_mw_call_from_call(
                            call,
                            js_source,
                            &official_mw_imports,
                            &local_mw,
                            &local_plain_fns,
                            &local_official_mw,
                            &local_const_values,
                        ) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::OfficialMw(js, imps)));
                        }
                    }
                    ExportDefaultDeclarationKind::ArrowFunctionExpression(arrow) => {
                        let span = arrow.span;
                        let js = js_source[span.start as usize..span.end as usize]
                            .trim()
                            .to_string();
                        plain_pending_exports
                            .push(("default".to_string(), ExportedBinding::Mw(js)));
                    }
                    ExportDefaultDeclarationKind::FunctionDeclaration(fd) => {
                        let name_reassigned = fd
                            .id
                            .as_ref()
                            .is_some_and(|id| {
                                private_idents.insert(id.name.to_string());
                                crate::analyzer::has_reassignment(js_source, id.name.as_str())
                            });
                        if !name_reassigned {
                            if let Some(js) = extract_plain_function_js(fd, js_source) {
                                plain_pending_exports
                                    .push(("default".to_string(), ExportedBinding::Mw(js)));
                            }
                        }
                    }
                    ExportDefaultDeclarationKind::FunctionExpression(fe) => {
                        if let Some(js) = extract_plain_function_js(fe, js_source) {
                            plain_pending_exports
                                .push(("default".to_string(), ExportedBinding::Mw(js)));
                        }
                    }
                    other => {
                        if let Some(expr) = other.as_expression() {
                            if let Some(cv) = try_extract_const_value(expr, &local_const_values) {
                                plain_pending_exports
                                    .push(("default".to_string(), ExportedBinding::Const(cv)));
                            }
                        }
                    }
                }
                continue;
            }
            _ => continue,
        };

        if var_decl.kind != VariableDeclarationKind::Const || var_decl.declarations.len() != 1 {
            for decl in &var_decl.declarations {
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    private_idents.insert(id.name.to_string());
                }
                if decl.init.as_ref().is_some_and(expr_may_have_side_effect) {
                    has_top_level_side_effect = true;
                }
            }
            continue;
        }
        let decl = &var_decl.declarations[0];
        let BindingPattern::BindingIdentifier(id) = &decl.id else {
            continue;
        };
        let var_name = id.name.to_string();
        let Some(init) = &decl.init else {
            private_idents.insert(var_name);
            continue;
        };

        // 1. createFactory(...) / new Factory(...)
        if let Some(spec) = try_extract_factory_spec(
            init,
            js_source,
            &factory_ctors,
            &factory_class_ctors,
        ) {
            local_factories.insert(var_name.clone(), spec.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::Factory(spec)));
            }
            continue;
        }

        // 2. createMiddleware(fn) / defineMiddleware(fn) / factory.createMiddleware(fn) / factory.defineMiddleware(fn)
        if let Some(mw_js) = try_unwrap_mw_identity(
            init,
            js_source,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
        ) {
            local_mw.insert(var_name.clone(), mw_js.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::Mw(mw_js)));
            }
            continue;
        }

        // 3. defineHandler(...) / factory.defineHandler(...) / composeHandlers(...)
        if let Some(chain) = try_extract_handler_chain(
            init,
            js_source,
            &define_handler_fns,
            &compose_handlers_fns,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
            &local_chains,
            &local_lists,
        ) {
            local_chains.insert(var_name.clone(), chain.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::HandlerChain(chain)));
            }
            continue;
        }

        // 4. factory.createHandlers(...)
        if let Some(list) = try_extract_create_handlers_list(
            init,
            js_source,
            &define_handler_fns,
            &compose_handlers_fns,
            &mw_identity_fns,
            &local_factories,
            &local_mw,
            &local_chains,
            &local_lists,
        ) {
            local_lists.insert(var_name.clone(), list.clone());
            if is_exported {
                pending_exports.push((var_name, ExportedBinding::HandlerList(list)));
            }
            continue;
        }

        // 4b. Pure official Hono middleware / hono/combine factory calls
        // (rewritten to collision-free `__pyris_ext_<imported>` aliases).
        if let Some((mw_js, imps)) = try_extract_official_mw_call(
            init,
            js_source,
            &official_mw_imports,
            &local_mw,
            &local_plain_fns,
            &local_official_mw,
            &local_const_values,
        ) {
            local_official_mw.insert(var_name.clone(), (mw_js.clone(), imps.clone()));
            if is_exported {
                plain_pending_exports.push((
                    var_name.clone(),
                    ExportedBinding::OfficialMw(mw_js, imps),
                ));
            }
            private_idents.insert(var_name);
            continue;
        }

        // 5. Plain `const fn = (c) => ...` / `const fn = function(c) { ... }`
        // Always record `var_name` in `private_idents` so no other exported function
        // calling this local helper is falsely treated as self-contained.
        if let Some(fn_js) = extract_plain_const_fn_js(init, js_source) {
            local_plain_fns.insert(var_name.clone(), fn_js.clone());
            if is_exported {
                plain_pending_exports.push((var_name.clone(), ExportedBinding::Mw(fn_js)));
            }
        } else if let Some(cv) = try_extract_const_value(init, &local_const_values) {
            let mutated_arr = matches!(cv, ExternalConstValue::StrArray(_))
                && crate::codegen::source_mutates_const_array(js_source, &var_name);
            if !mutated_arr {
                local_const_values.insert(var_name.clone(), cv.clone());
                if is_exported {
                    plain_pending_exports.push((var_name.clone(), ExportedBinding::Const(cv)));
                }
            }
        } else if expr_may_have_side_effect(init) {
            has_top_level_side_effect = true;
        }

        private_idents.insert(var_name);
    }

    if !has_top_level_side_effect {
        pending_exports.extend(plain_pending_exports);
    }

    // Filter out any exported binding that references a module-private identifier
    // (guarantees zero ReferenceError when inlined into another module).
    for (name, binding) in pending_exports {
        let is_clean = match &binding {
            ExportedBinding::Mw(js) | ExportedBinding::OfficialMw(js, _) => {
                !references_any(js, &private_idents)
            }
            ExportedBinding::HandlerChain(xs) | ExportedBinding::HandlerList(xs) => {
                xs.iter().all(|js| !references_any(js, &private_idents))
            }
            ExportedBinding::Factory(spec) => match &spec.init_app_js {
                Some(js) => !references_any(js, &private_idents),
                None => true,
            },
            ExportedBinding::Const(_) => true,
        };
        if is_clean {
            result.exports.insert(name, binding);
        }
    }

    result
}

fn references_any(code: &str, idents: &HashSet<String>) -> bool {
    idents.iter().any(|id| contains_ident(code, id))
}

fn try_extract_const_value(
    expr: &Expression<'_>,
    locals: &HashMap<String, ExternalConstValue>,
) -> Option<ExternalConstValue> {
    use oxc_ast::ast::BinaryOperator;
    match expr {
        Expression::StringLiteral(s) => {
            Some(ExternalConstValue::Str(s.value.as_str()?.to_string()))
        }
        Expression::TemplateLiteral(t) if t.expressions.is_empty() && t.quasis.len() == 1 => {
            Some(ExternalConstValue::Str(
                t.quasis[0].value.cooked.as_ref()?.as_str()?.to_string(),
            ))
        }
        Expression::NumericLiteral(n) => {
            if n.value >= 0.0 && n.value.fract() == 0.0 && n.value <= (u64::MAX as f64) {
                Some(ExternalConstValue::U64(n.value as u64))
            } else {
                None
            }
        }
        Expression::BinaryExpression(b) => {
            let ExternalConstValue::U64(l) = try_extract_const_value(&b.left, locals)? else {
                return None;
            };
            let ExternalConstValue::U64(r) = try_extract_const_value(&b.right, locals)? else {
                return None;
            };
            let val = match b.operator {
                BinaryOperator::Multiplication => l.checked_mul(r)?,
                BinaryOperator::Addition => l.checked_add(r)?,
                BinaryOperator::Subtraction => l.checked_sub(r)?,
                BinaryOperator::Division if r != 0 && l % r == 0 => l / r,
                _ => return None,
            };
            Some(ExternalConstValue::U64(val))
        }
        Expression::ArrayExpression(arr) => {
            let mut items = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let ExternalConstValue::Str(s) =
                    try_extract_const_value(el.as_expression()?, locals)?
                else {
                    return None;
                };
                items.push(s);
            }
            Some(ExternalConstValue::StrArray(items))
        }
        Expression::Identifier(id) => locals.get(id.name.as_str()).cloned(),
        Expression::ParenthesizedExpression(p) => try_extract_const_value(&p.expression, locals),
        Expression::TSAsExpression(t) => try_extract_const_value(&t.expression, locals),
        Expression::TSSatisfiesExpression(t) => try_extract_const_value(&t.expression, locals),
        _ => None,
    }
}

fn extract_plain_function_js(func: &Function<'_>, source: &str) -> Option<String> {
    if func.generator {
        return None;
    }
    let raw = source[func.span.start as usize..func.span.end as usize].trim();
    if let Some(id) = &func.id {
        let name = id.name.as_str();
        let after_id = &source[id.span.end as usize..func.span.end as usize];
        if contains_ident(after_id, name) {
            return None;
        }
        let prefix = if func.r#async { "async function" } else { "function" };
        Some(format!("{prefix}{after_id}"))
    } else {
        Some(raw.to_string())
    }
}

fn extract_plain_const_fn_js(init: &Expression<'_>, source: &str) -> Option<String> {
    match strip_parens(init) {
        Expression::ArrowFunctionExpression(arrow) => {
            let span = arrow.span;
            Some(
                source[span.start as usize..span.end as usize]
                    .trim()
                    .to_string(),
            )
        }
        Expression::FunctionExpression(fe) => extract_plain_function_js(fe, source),
        _ => None,
    }
}

fn expr_may_have_side_effect(expr: &Expression<'_>) -> bool {
    matches!(
        strip_parens(expr),
        Expression::CallExpression(_)
            | Expression::NewExpression(_)
            | Expression::AwaitExpression(_)
            | Expression::TaggedTemplateExpression(_)
            | Expression::AssignmentExpression(_)
            | Expression::UpdateExpression(_)
            | Expression::SequenceExpression(_)
    )
}

fn try_extract_official_mw_call(
    expr: &Expression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    try_extract_official_mw_call_from_call(
        call,
        source,
        official_mw_imports,
        local_mw,
        local_plain_fns,
        local_official_mw,
        local_consts,
    )
}

fn try_extract_official_mw_call_from_call(
    call: &CallExpression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    let Expression::Identifier(callee_id) = strip_parens(&call.callee) else {
        return None;
    };
    let (pkg, imported) = official_mw_imports.get(callee_id.name.as_str())?;
    let mut required = vec![(pkg.clone(), imported.clone())];

    if pkg == "hono/combine" {
        let mut rendered_args = Vec::with_capacity(call.arguments.len());
        for (idx, arg) in call.arguments.iter().enumerate() {
            let expr = arg.as_expression()?;
            if imported == "except" && idx == 0 {
                let cond_js =
                    resolve_combine_cond_arg(expr, source, local_mw, local_plain_fns, local_consts)?;
                rendered_args.push(cond_js);
            } else {
                let (mw_js, sub_imps) = resolve_combine_mw_arg(
                    expr,
                    source,
                    official_mw_imports,
                    local_mw,
                    local_plain_fns,
                    local_official_mw,
                    local_consts,
                )?;
                rendered_args.push(mw_js);
                required.extend(sub_imps);
            }
        }
        return Some((
            format!("__pyris_ext_{imported}({})", rendered_args.join(", ")),
            required,
        ));
    }

    let mut rendered_args = Vec::with_capacity(call.arguments.len());
    for arg in &call.arguments {
        let expr = arg.as_expression()?;
        rendered_args.push(render_official_arg_expr(expr, source, local_consts)?);
    }
    Some((
        format!("__pyris_ext_{imported}({})", rendered_args.join(", ")),
        required,
    ))
}

fn format_const_value_js(val: &ExternalConstValue) -> String {
    match val {
        ExternalConstValue::Str(s) => format!("{s:?}"),
        ExternalConstValue::U64(n) => n.to_string(),
        ExternalConstValue::StrArray(xs) => {
            let elems: Vec<String> = xs.iter().map(|s| format!("{s:?}")).collect();
            format!("[{}]", elems.join(", "))
        }
    }
}

fn render_official_arg_expr(
    expr: &Expression<'_>,
    source: &str,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<String> {
    if let Some(cv) = try_extract_const_value(expr, local_consts) {
        return Some(format_const_value_js(&cv));
    }
    match strip_parens(expr) {
        Expression::ObjectExpression(obj) => {
            let mut props = Vec::with_capacity(obj.properties.len());
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    return None;
                };
                let key_js = if let Some(ke) = p.key.as_expression() {
                    format!("[{}]", render_official_arg_expr(ke, source, local_consts)?)
                } else {
                    let ksp = p.key.span();
                    source[ksp.start as usize..ksp.end as usize].trim().to_string()
                };
                let val_js = render_official_arg_expr(&p.value, source, local_consts)?;
                props.push(format!("{key_js}: {val_js}"));
            }
            Some(format!("{{ {} }}", props.join(", ")))
        }
        Expression::ArrayExpression(arr) => {
            let mut elems = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                elems.push(render_official_arg_expr(el.as_expression()?, source, local_consts)?);
            }
            Some(format!("[{}]", elems.join(", ")))
        }
        _ => {
            if !is_pure_official_arg_expr(expr) {
                return None;
            }
            let sp = expr.span();
            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
        }
    }
}

fn resolve_combine_mw_arg(
    expr: &Expression<'_>,
    source: &str,
    official_mw_imports: &HashMap<String, (String, String)>,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_official_mw: &HashMap<String, (String, Vec<(String, String)>)>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<(String, Vec<(String, String)>)> {
    match strip_parens(expr) {
        Expression::Identifier(id) => {
            let name = id.name.as_str();
            if let Some((js, imps)) = local_official_mw.get(name) {
                return Some((js.clone(), imps.clone()));
            }
            if let Some(js) = local_mw.get(name).or_else(|| local_plain_fns.get(name)) {
                return Some((js.clone(), Vec::new()));
            }
            None
        }
        Expression::CallExpression(call) => try_extract_official_mw_call_from_call(
            call,
            source,
            official_mw_imports,
            local_mw,
            local_plain_fns,
            local_official_mw,
            local_consts,
        ),
        Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_) => {
            let sp = expr.span();
            Some((
                source[sp.start as usize..sp.end as usize].trim().to_string(),
                Vec::new(),
            ))
        }
        _ => None,
    }
}

fn resolve_combine_cond_arg(
    expr: &Expression<'_>,
    source: &str,
    local_mw: &HashMap<String, String>,
    local_plain_fns: &HashMap<String, String>,
    local_consts: &HashMap<String, ExternalConstValue>,
) -> Option<String> {
    match strip_parens(expr) {
        Expression::Identifier(id) => {
            if let Some(ExternalConstValue::Str(s)) = local_consts.get(id.name.as_str()) {
                return Some(format!("{s:?}"));
            }
            local_plain_fns
                .get(id.name.as_str())
                .or_else(|| local_mw.get(id.name.as_str()))
                .cloned()
        }
        Expression::StringLiteral(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::FunctionExpression(_) => {
            let sp = expr.span();
            Some(source[sp.start as usize..sp.end as usize].trim().to_string())
        }
        Expression::ArrayExpression(arr) => {
            let mut elems = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let e = el.as_expression()?;
                elems.push(resolve_combine_cond_arg(
                    e,
                    source,
                    local_mw,
                    local_plain_fns,
                    local_consts,
                )?);
            }
            Some(format!("[{}]", elems.join(", ")))
        }
        _ => None,
    }
}

fn is_pure_official_arg_expr(expr: &Expression<'_>) -> bool {
    match strip_parens(expr) {
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::RegExpLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::Identifier(_)
        | Expression::ArrowFunctionExpression(_)
        | Expression::FunctionExpression(_) => true,
        Expression::TemplateLiteral(tpl) => {
            tpl.expressions.iter().all(is_pure_official_arg_expr)
        }
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .all(|el| el.as_expression().is_some_and(is_pure_official_arg_expr)),
        Expression::ObjectExpression(obj) => obj.properties.iter().all(|prop| {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return false;
            };
            p.key
                .as_expression()
                .is_none_or(is_pure_official_arg_expr)
                && is_pure_official_arg_expr(&p.value)
        }),
        Expression::UnaryExpression(u) => {
            matches!(
                u.operator,
                UnaryOperator::UnaryNegation
                    | UnaryOperator::UnaryPlus
                    | UnaryOperator::LogicalNot
                    | UnaryOperator::Void
            ) && is_pure_official_arg_expr(&u.argument)
        }
        Expression::BinaryExpression(b) => {
            is_pure_official_arg_expr(&b.left) && is_pure_official_arg_expr(&b.right)
        }
        _ => false,
    }
}

fn try_extract_factory_spec(
    expr: &Expression<'_>,
    source: &str,
    factory_ctors: &[String],
    factory_class_ctors: &[String],
) -> Option<ImportedFactorySpec> {
    let args = match strip_parens(expr) {
        Expression::CallExpression(call) => {
            let Expression::Identifier(id) = strip_parens(&call.callee) else {
                return None;
            };
            if !factory_ctors.iter().any(|c| c == id.name.as_str()) {
                return None;
            }
            &call.arguments
        }
        Expression::NewExpression(ne) => {
            let Expression::Identifier(id) = strip_parens(&ne.callee) else {
                return None;
            };
            if !factory_class_ctors.iter().any(|c| c == id.name.as_str()) {
                return None;
            }
            &ne.arguments
        }
        _ => return None,
    };

    if args.is_empty() {
        return Some(ImportedFactorySpec::default());
    }
    if args.len() > 1 {
        return None;
    }
    let arg_expr = args[0].as_expression()?;
    if is_undefined_expr(arg_expr) {
        return Some(ImportedFactorySpec::default());
    }
    let Expression::ObjectExpression(obj) = strip_parens(arg_expr) else {
        return None;
    };
    let mut default_strict = None;
    let mut init_app_js = None;
    for prop in &obj.properties {
        match prop {
            ObjectPropertyKind::ObjectProperty(p) => {
                let key = match &p.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?
                    }
                    _ => return None,
                };
                match key {
                    "defaultAppOptions" => {
                        if let Expression::ObjectExpression(inner) = strip_parens(&p.value) {
                            for ip in &inner.properties {
                                if let ObjectPropertyKind::ObjectProperty(iprop) = ip {
                                    let ikey = match &iprop.key {
                                        PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                        PropertyKey::StaticStringLiteral(s)
                                        | PropertyKey::StringLiteral(s) => match s.value.as_str() {
                                            Some(v) => v,
                                            None => continue,
                                        },
                                        _ => continue,
                                    };
                                    if ikey == "strict" {
                                        if let Expression::BooleanLiteral(b) =
                                            strip_parens(&iprop.value)
                                        {
                                            default_strict = Some(b.value);
                                        }
                                    }
                                }
                            }
                        } else if !is_undefined_expr(&p.value) {
                            return None;
                        }
                    }
                    "initApp" => {
                        if !is_undefined_expr(&p.value) {
                            let sp = p.value.span();
                            init_app_js = Some(
                                source[sp.start as usize..sp.end as usize]
                                    .trim()
                                    .to_string(),
                            );
                        }
                    }
                    _ => return None,
                }
            }
            ObjectPropertyKind::MethodProperty(m) => {
                let key = match &m.key {
                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                    PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                        s.value.as_str()?
                    }
                    _ => return None,
                };
                if key == "initApp" && m.kind == ObjectMethodKind::Method {
                    let func: &Function<'_> = &m.value;
                    let psp = func.params.span;
                    let bsp = func.body.as_ref()?.span;
                    let params_src = source[psp.start as usize..psp.end as usize].trim();
                    let body_src = source[bsp.start as usize..bsp.end as usize].trim();
                    init_app_js = Some(format!("function{params_src} {body_src}"));
                } else {
                    return None;
                }
            }
            ObjectPropertyKind::SpreadProperty(_) => return None,
        }
    }
    Some(ImportedFactorySpec {
        default_strict,
        init_app_js,
    })
}

fn try_unwrap_mw_identity(
    expr: &Expression<'_>,
    source: &str,
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
) -> Option<String> {
    let mut cur = strip_parens(expr);
    let mut unwrapped_any = false;
    for _ in 0..8 {
        let Expression::CallExpression(call) = cur else {
            break;
        };
        if call.arguments.len() != 1 {
            break;
        }
        let Some(inner) = call.arguments[0].as_expression() else {
            break;
        };
        let is_id = match strip_parens(&call.callee) {
            Expression::Identifier(id) => mw_identity_fns.iter().any(|f| f == id.name.as_str()),
            Expression::StaticMemberExpression(member) => {
                matches!(
                    member.property.name.as_str(),
                    "createMiddleware" | "defineMiddleware"
                ) && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
                )
            }
            _ => false,
        };
        if is_id {
            cur = strip_parens(inner);
            unwrapped_any = true;
        } else {
            break;
        }
    }
    if !unwrapped_any {
        return None;
    }
    if let Expression::Identifier(id) = cur {
        if let Some(js) = local_mw.get(id.name.as_str()) {
            return Some(js.clone());
        }
    }
    let sp = cur.span();
    Some(source[sp.start as usize..sp.end as usize].trim().to_string())
}

#[allow(clippy::too_many_arguments)]
fn resolve_single_handler(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    if let Some(chain) = try_extract_handler_chain(
        expr,
        source,
        define_handler_fns,
        compose_handlers_fns,
        mw_identity_fns,
        local_factories,
        local_mw,
        local_chains,
        local_lists,
    ) {
        return chain;
    }
    if let Some(mw) = try_unwrap_mw_identity(expr, source, mw_identity_fns, local_factories, local_mw)
    {
        return vec![mw];
    }
    let stripped = strip_parens(expr);
    if let Expression::Identifier(id) = stripped {
        if let Some(js) = local_mw.get(id.name.as_str()) {
            return vec![js.clone()];
        }
        if let Some(ch) = local_chains.get(id.name.as_str()) {
            return ch.clone();
        }
    }
    let sp = stripped.span();
    vec![source[sp.start as usize..sp.end as usize].trim().to_string()]
}

#[allow(clippy::too_many_arguments)]
fn try_extract_handler_chain(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    if call.arguments.is_empty() {
        return None;
    }
    let is_define = match strip_parens(&call.callee) {
        Expression::Identifier(id) => define_handler_fns.iter().any(|f| f == id.name.as_str()),
        Expression::StaticMemberExpression(member) => {
            member.property.name.as_str() == "defineHandler"
                && matches!(
                    strip_parens(&member.object),
                    Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
                )
        }
        _ => false,
    };
    let is_compose = match strip_parens(&call.callee) {
        Expression::Identifier(id) => compose_handlers_fns.iter().any(|f| f == id.name.as_str()),
        _ => false,
    };
    if !is_define && !is_compose {
        return None;
    }

    if is_define {
        // Form 2 (`defineHandler({ param, query, ... })`) starts with an ObjectExpression — bail out.
        let first_expr = call.arguments[0].as_expression()?;
        if matches!(strip_parens(first_expr), Expression::ObjectExpression(_)) {
            return None;
        }
        let last_idx = call.arguments.len() - 1;
        let final_expr = call.arguments[last_idx].as_expression()?;
        let adapted_final = adapt_define_handler_final(final_expr, source)?;
        let mut out = Vec::new();
        for arg in &call.arguments[..last_idx] {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = local_lists.get(id.name.as_str()) {
                            out.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    return None;
                }
                other => {
                    let e = other.as_expression()?;
                    out.extend(resolve_single_handler(
                        e,
                        source,
                        define_handler_fns,
                        compose_handlers_fns,
                        mw_identity_fns,
                        local_factories,
                        local_mw,
                        local_chains,
                        local_lists,
                    ));
                }
            }
        }
        out.push(adapted_final);
        Some(out)
    } else {
        let mut out = Vec::new();
        for arg in &call.arguments {
            match arg {
                Argument::SpreadElement(spread) => {
                    if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                        if let Some(items) = local_lists.get(id.name.as_str()) {
                            out.extend(items.iter().cloned());
                            continue;
                        }
                    }
                    return None;
                }
                other => {
                    let e = other.as_expression()?;
                    out.extend(resolve_single_handler(
                        e,
                        source,
                        define_handler_fns,
                        compose_handlers_fns,
                        mw_identity_fns,
                        local_factories,
                        local_mw,
                        local_chains,
                        local_lists,
                    ));
                }
            }
        }
        Some(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn try_extract_create_handlers_list(
    expr: &Expression<'_>,
    source: &str,
    define_handler_fns: &[String],
    compose_handlers_fns: &[String],
    mw_identity_fns: &[String],
    local_factories: &HashMap<String, ImportedFactorySpec>,
    local_mw: &HashMap<String, String>,
    local_chains: &HashMap<String, Vec<String>>,
    local_lists: &HashMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let Expression::CallExpression(call) = strip_parens(expr) else {
        return None;
    };
    let Expression::StaticMemberExpression(member) = strip_parens(&call.callee) else {
        return None;
    };
    if member.property.name.as_str() != "createHandlers" {
        return None;
    }
    let is_tracked = matches!(
        strip_parens(&member.object),
        Expression::Identifier(id) if local_factories.contains_key(id.name.as_str())
    );
    if !is_tracked {
        return None;
    }
    let mut out = Vec::new();
    for arg in &call.arguments {
        match arg {
            Argument::SpreadElement(spread) => {
                if let Expression::Identifier(id) = strip_parens(&spread.argument) {
                    if let Some(items) = local_lists.get(id.name.as_str()) {
                        out.extend(items.iter().cloned());
                        continue;
                    }
                }
                return None;
            }
            other => {
                let e = other.as_expression()?;
                if is_undefined_expr(e) {
                    continue;
                }
                out.extend(resolve_single_handler(
                    e,
                    source,
                    define_handler_fns,
                    compose_handlers_fns,
                    mw_identity_fns,
                    local_factories,
                    local_mw,
                    local_chains,
                    local_lists,
                ));
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_pure_plain_exports_and_rejects_unsound_bindings() {
        let src = r#"
const SECRET = "s";
const helper = (x) => x.toUpperCase();
export const pureArrow = (c) => c.text("ok");
export const usesPrivateConst = (c) => c.text(SECRET);
export const usesHelper = (c) => c.text(helper("hi"));
export async function pureFn(c) { return c.json({ ok: true }); }
export function recursiveFn(c) { return recursiveFn(c); }
function hoistedFn(c) { return c.text("hoisted"); }
export { hoistedFn };
export default (c) => c.text("def");
"#;
        let out = extract_module_handler_exports(src);
        assert!(out.exports.contains_key("pureArrow"));
        assert!(out.exports.contains_key("pureFn"));
        assert!(out.exports.contains_key("hoistedFn"));
        assert!(out.exports.contains_key("default"));
        assert!(!out.exports.contains_key("usesPrivateConst"));
        assert!(!out.exports.contains_key("usesHelper"));
        assert!(!out.exports.contains_key("recursiveFn"));
    }

    #[test]
    fn suppresses_plain_exports_when_module_has_top_level_side_effect() {
        let src_stmt = r#"
console.log("init");
export const pureArrow = (c) => c.text("ok");
"#;
        assert!(extract_module_handler_exports(src_stmt).exports.is_empty());

        let src_call_init = r#"
const booted = registerHooks();
export const pureArrow = (c) => c.text("ok");
"#;
        assert!(extract_module_handler_exports(src_call_init).exports.is_empty());
    }

    #[test]
    fn extracts_official_mw_factories_and_rejects_private_const_refs() {
        let src = r#"
import { cors as myCors } from "hono/cors";
import { poweredBy } from "hono/powered-by";
import { bearerAuth } from "hono/bearer-auth";
import { every, except } from "hono/combine";

const SECRET = "private-token";
let DYNAMIC_SECRET = "mutable";
export const apiCors = myCors({ origin: "https://app.example.com" });
const isHealth = (c) => c.req.path === "/health";
export const apiAuth = bearerAuth({ token: "literal-ok" });
export const foldedAuth = bearerAuth({ token: SECRET });
export const unsafeAuth = bearerAuth({ token: DYNAMIC_SECRET });
export const pipeline = every(apiCors, except(isHealth, apiAuth));
export default poweredBy({ serverName: "Pyris" });
"#;
        let out = extract_module_handler_exports(src);
        assert!(out.exports.contains_key("apiCors"));
        assert!(out.exports.contains_key("apiAuth"));
        assert!(out.exports.contains_key("foldedAuth"));
        assert!(out.exports.contains_key("pipeline"));
        assert!(out.exports.contains_key("default"));
        assert!(!out.exports.contains_key("unsafeAuth"));
        match out.exports.get("foldedAuth") {
            Some(ExportedBinding::OfficialMw(js, _)) => {
                assert!(js.contains("\"private-token\""));
                assert!(!js.contains("SECRET"));
            }
            other => panic!("expected OfficialMw for foldedAuth, got {other:?}"),
        }
        match out.exports.get("pipeline") {
            Some(ExportedBinding::OfficialMw(js, imps)) => {
                assert!(js.contains("__pyris_ext_every("));
                assert!(js.contains("__pyris_ext_cors("));
                assert!(js.contains("__pyris_ext_except("));
                assert!(js.contains("__pyris_ext_bearerAuth("));
                assert!(imps.iter().any(|(p, n)| p == "hono/cors" && n == "cors"));
                assert!(imps.iter().any(|(p, n)| p == "hono/combine" && n == "every"));
            }
            other => panic!("expected OfficialMw for pipeline, got {other:?}"),
        }
    }

    #[test]
    fn extracts_cross_file_const_values_and_rejects_mutated_or_side_effectful() {
        let src = r#"
const KB = 1024;
export const MAX_BODY = 2 * KB;
export const API_TOKEN = "secret-c93";
const LOCAL_ORIGINS = ["https://app.example.com", "https://admin.example.com"];
export { LOCAL_ORIGINS as ALLOWED_ORIGINS };
export let MUTABLE = "nope";
export const MUTATED_ARR = ["a"];
export default "Pyris-Realm";
"#;
        let out = extract_module_handler_exports(src);
        assert_eq!(
            out.exports.get("MAX_BODY"),
            Some(&ExportedBinding::Const(ExternalConstValue::U64(2048)))
        );
        assert_eq!(
            out.exports.get("API_TOKEN"),
            Some(&ExportedBinding::Const(ExternalConstValue::Str(
                "secret-c93".to_string()
            )))
        );
        assert_eq!(
            out.exports.get("ALLOWED_ORIGINS"),
            Some(&ExportedBinding::Const(ExternalConstValue::StrArray(vec![
                "https://app.example.com".to_string(),
                "https://admin.example.com".to_string(),
            ])))
        );
        assert_eq!(
            out.exports.get("default"),
            Some(&ExportedBinding::Const(ExternalConstValue::Str(
                "Pyris-Realm".to_string()
            )))
        );
        assert!(!out.exports.contains_key("MUTABLE"));

        let mutated_src = r#"
export const MUTATED = ["a"];
const _ = MUTATED.push("b");
"#;
        assert!(extract_module_handler_exports(mutated_src).exports.is_empty());

        let side_effect_src = r#"
console.log("boot");
export const TOKEN = "secret";
"#;
        assert!(extract_module_handler_exports(side_effect_src).exports.is_empty());
    }
}
