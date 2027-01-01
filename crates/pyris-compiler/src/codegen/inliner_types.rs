//! Core IR types and pure AST query helpers for Zero-Context route handler inlining.

use oxc_span::GetSpan;

use crate::jsx_aot::JsxContext;
use crate::trie::TrieParam;

use super::inliner_ctx::collect_ctx_replacements;
use super::inliner_resp::{
    merge_preceding_headers_into_http_exception, parse_http_exception_throw,
    parse_inline_return_expr,
};
use super::middleware_fusion::OfficialMwBindings;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteIndexMode {
    None,
    Exact(usize),
    Placeholder,
}

#[derive(Clone, Copy)]
pub(super) struct InlineCtx<'a> {
    pub(super) c_name: &'a str,
    pub(super) params: &'a [TrieParam],
    pub(super) allow_await: bool,
    pub(super) valid_targets: &'a [&'a str],
    pub(super) promoted_vars: &'a [(String, String)],
    pub(super) known_string_vars: &'a [String],
    pub(super) local_renames: &'a [(String, String)],
    pub(super) official_mw: Option<&'a OfficialMwBindings>,
    pub(super) route_path: Option<&'a str>,
    pub(super) route_index: RouteIndexMode,
    pub(super) matched_routes: &'a [(String, String, String)],
    pub(super) allow_mw_var_placeholders: bool,
    pub(super) inlined_not_found: Option<&'a InlineResponse>,
    pub(super) post_res_var: Option<&'a str>,
    pub(super) finalized: Option<bool>,
    pub(super) error_expr: Option<&'a str>,
}



pub(super) fn collect_proxy_init_replacements(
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


/// Round 24: Parse an early-return or `throw new HTTPException(...)` inside a custom middleware guard.
/// Returns `(InlineResponse, has_user_call, is_http_exception_throw)`.
pub(super) fn parse_mw_guard_response<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    pre_headers: Vec<(String, String)>,
    pre_dyn_headers: Vec<(String, String, bool)>,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(InlineResponse, bool, bool)> {
    parse_mw_guard_response_inner(
        stmt,
        c_name,
        local_renames,
        pre_headers,
        pre_dyn_headers,
        official_mw,
        wrapped,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_mw_guard_response_inner<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    c_name: &str,
    local_renames: &[(String, String)],
    pre_headers: Vec<(String, String)>,
    pre_dyn_headers: Vec<(String, String, bool)>,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
    allow_await: bool,
) -> Option<(InlineResponse, bool, bool)> {
    use oxc_ast::ast::Statement;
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
        route_index: RouteIndexMode::Placeholder,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: official_mw.and_then(|m| m.inlined_not_found.as_ref()),
        post_res_var: None,
        finalized: Some(false),
        error_expr: Some("undefined"),
    };
    let empty_jsx = JsxContext::default();
    let mut has_user_call = false;
    match stmt {
        Statement::ReturnStatement(rs) => {
            let er_expr = rs.argument.as_ref()?;
            let mut res = parse_inline_return_expr(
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
            if res.is_async && !allow_await {
                return None;
            }
            if !pre_dyn_headers.is_empty() {
                let mut merged = pre_dyn_headers;
                merged.extend(res.dyn_headers);
                res.dyn_headers = merged;
            }
            Some((res, has_user_call, false))
        }
        Statement::ThrowStatement(ts) => {
            let mut res =
                parse_http_exception_throw(&ts.argument, ctx, wrapped, &mut has_user_call)?;
            if res.is_async && !allow_await {
                return None;
            }
            merge_preceding_headers_into_http_exception(&mut res, pre_headers, pre_dyn_headers);
            Some((res, has_user_call, true))
        }
        _ => None,
    }
}

/// Parse an error-response callback `(c) => c.json(...)` / `(c) => { return ...; }` /
/// `(c) => { throw new HTTPException(...); }` / `function(c) { ... }` used by official
/// middleware options such as `bodyLimit({ onError })`.
/// Returns `(InlineResponse, has_user_call, is_http_exception_throw)`.
pub(super) fn parse_mw_error_response_fn<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(InlineResponse, bool, bool)> {
    parse_mw_error_response_fn_with_first_arg(fn_expr, None, false, official_mw, wrapped)
}

/// Parse an official middleware error callback, optionally binding a leading first parameter
/// (e.g. `ipRestriction` 3rd-arg `onError(remote, c)` or `({ addr, type }, c)`) to a sentinel
/// placeholder and optionally permitting `async`/`await`.
pub(super) fn parse_mw_error_response_fn_with_first_arg<'a>(
    fn_expr: &'a oxc_ast::ast::Expression<'a>,
    first_arg_placeholder: Option<&str>,
    allow_async: bool,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(InlineResponse, bool, bool)> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, PropertyKey};
    let inner = fn_expr.get_inner_expression();
    enum FnBodyKind<'b> {
        Stmt(&'b oxc_ast::ast::Statement<'b>),
        Expr(&'b oxc_ast::ast::Expression<'b>),
    }
    let (is_async_fn, params, body_kind) = match inner {
        Expression::ArrowFunctionExpression(af) => {
            if (!allow_async && af.r#async) || af.params.rest.is_some() {
                return None;
            }
            let bk = match &af.body {
                ArrowFunctionBody::FunctionBody(fb) => {
                    if fb.statements.len() != 1 {
                        return None;
                    }
                    FnBodyKind::Stmt(&fb.statements[0])
                }
                other => FnBodyKind::Expr(other.as_expression()?),
            };
            (af.r#async, &af.params.items, bk)
        }
        Expression::FunctionExpression(fe) => {
            if (!allow_async && fe.r#async) || fe.generator || fe.params.rest.is_some() {
                return None;
            }
            let body = fe.body.as_ref()?;
            if body.statements.len() != 1 {
                return None;
            }
            (fe.r#async, &fe.params.items, FnBodyKind::Stmt(&body.statements[0]))
        }
        _ => return None,
    };

    let mut local_renames: Vec<(String, String)> = Vec::new();
    let c_name = if let Some(ph) = first_arg_placeholder {
        if params.len() > 2 {
            return None;
        }
        if let Some(p0) = params.first() {
            match &p0.pattern {
                BindingPattern::BindingIdentifier(id) => {
                    local_renames.push((id.name.to_string(), ph.to_string()));
                }
                BindingPattern::ObjectPattern(obj) => {
                    if obj.rest.is_some() {
                        return None;
                    }
                    for prop in &obj.properties {
                        let key = match &prop.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                            PropertyKey::StringLiteral(s) => s.value.as_str()?,
                            _ => return None,
                        };
                        let BindingPattern::BindingIdentifier(val_id) = &prop.value else {
                            return None;
                        };
                        local_renames.push((val_id.name.to_string(), format!("{ph}.{key}")));
                    }
                }
                _ => return None,
            }
        }
        if let Some(p1) = params.get(1) {
            match &p1.pattern {
                BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                _ => return None,
            }
        } else {
            "__pyris_unused_c"
        }
    } else {
        if params.len() > 1 {
            return None;
        }
        if let Some(p0) = params.first() {
            match &p0.pattern {
                BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                _ => return None,
            }
        } else {
            "__pyris_unused_c"
        }
    };

    let allow_await = allow_async && is_async_fn;
    let (mut res, has_user_call, is_throw) = match body_kind {
        FnBodyKind::Stmt(stmt) => parse_mw_guard_response_inner(
            stmt,
            c_name,
            &local_renames,
            Vec::new(),
            Vec::new(),
            official_mw,
            wrapped,
            allow_await,
        )?,
        FnBodyKind::Expr(expr) => {
            let ctx = InlineCtx {
                c_name,
                params: &[],
                allow_await,
                valid_targets: &[],
                promoted_vars: &[],
                known_string_vars: &[],
                local_renames: &local_renames,
                official_mw,
                route_path: None,
                route_index: RouteIndexMode::Placeholder,
                matched_routes: &[],
                allow_mw_var_placeholders: true,
                inlined_not_found: official_mw.and_then(|m| m.inlined_not_found.as_ref()),
                post_res_var: None,
                finalized: Some(false),
                error_expr: Some("undefined"),
            };
            let empty_jsx = JsxContext::default();
            let mut has_user_call = false;
            let res = parse_inline_return_expr(
                expr,
                ctx,
                wrapped,
                None,
                None,
                Vec::new(),
                Vec::new(),
                &mut has_user_call,
                &empty_jsx,
                None,
                false,
            )?;
            if res.is_async && !allow_await {
                return None;
            }
            (res, has_user_call, false)
        }
    };
    if allow_await
        && (res.body_expr.contains("await ")
            || res
                .status_expr
                .as_deref()
                .is_some_and(|s| s.contains("await "))
            || res
                .dyn_headers
                .iter()
                .any(|(k, v, _)| k.contains("await ") || v.contains("await "))
            || res.preamble.iter().any(|p| p.contains("await ")))
    {
        res.is_async = true;
    }
    Some((res, has_user_call, is_throw))
}

/// Parse the optional 2nd `exception` argument of `timeout(duration, exception)`:
/// either a static `new HTTPException(...)` instance or a synchronous factory
/// `(c) => new HTTPException(...)` / `(c) => { return new HTTPException(...); }` /
/// `function(c) { return new HTTPException(...); }`.
pub(super) fn parse_timeout_exception_arg<'a>(
    arg_expr: &'a oxc_ast::ast::Expression<'a>,
    official_mw: Option<&OfficialMwBindings>,
    wrapped: &str,
) -> Option<(InlineResponse, bool)> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement};
    let inner = arg_expr.get_inner_expression();
    let (c_name, http_ex_expr) = match inner {
        Expression::NewExpression(_) => ("__pyris_unused_c", inner),
        Expression::ArrowFunctionExpression(af) => {
            if af.r#async || af.params.rest.is_some() || af.params.items.len() > 1 {
                return None;
            }
            let c_name = if let Some(p0) = af.params.items.first() {
                match &p0.pattern {
                    BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                    _ => return None,
                }
            } else {
                "__pyris_unused_c"
            };
            let ret_expr = match &af.body {
                ArrowFunctionBody::FunctionBody(fb) => {
                    if fb.statements.len() != 1 {
                        return None;
                    }
                    let Statement::ReturnStatement(ret) = &fb.statements[0] else {
                        return None;
                    };
                    ret.argument.as_ref()?.get_inner_expression()
                }
                other => other.as_expression()?.get_inner_expression(),
            };
            (c_name, ret_expr)
        }
        Expression::FunctionExpression(fe) => {
            if fe.r#async || fe.generator || fe.params.rest.is_some() || fe.params.items.len() > 1 {
                return None;
            }
            let c_name = if let Some(p0) = fe.params.items.first() {
                match &p0.pattern {
                    BindingPattern::BindingIdentifier(id) => id.name.as_str(),
                    _ => return None,
                }
            } else {
                "__pyris_unused_c"
            };
            let body = fe.body.as_ref()?;
            if body.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(ret) = &body.statements[0] else {
                return None;
            };
            (c_name, ret.argument.as_ref()?.get_inner_expression())
        }
        _ => return None,
    };
    let ctx = InlineCtx {
        c_name,
        params: &[],
        allow_await: false,
        valid_targets: &[],
        promoted_vars: &[],
        known_string_vars: &[],
        local_renames: &[],
        official_mw,
        route_path: None,
        route_index: RouteIndexMode::Placeholder,
        matched_routes: &[],
        allow_mw_var_placeholders: true,
        inlined_not_found: official_mw.and_then(|m| m.inlined_not_found.as_ref()),
        post_res_var: None,
        finalized: Some(false),
        error_expr: Some("undefined"),
    };
    let mut has_user_call = false;
    let res = super::inliner_resp::parse_http_exception_throw(
        http_ex_expr,
        ctx,
        wrapped,
        &mut has_user_call,
    )?;
    if res.is_async {
        return None;
    }
    Some((res, has_user_call))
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

pub(super) fn steps_have_early_return(steps: &[InlinedStep]) -> bool {
    steps.iter().any(|s| match s {
        InlinedStep::Stmt(_) => false,
        InlinedStep::EarlyReturn(_)
        | InlinedStep::TryReturn { .. }
        | InlinedStep::TryCatchReturn { .. } => true,
        InlinedStep::Loop { body, .. } => steps_have_early_return(body),
        InlinedStep::Switch { cases, .. } => {
            cases.iter().any(|(_, _, body)| steps_have_early_return(body))
        }
        InlinedStep::IfBranch {
            consequent,
            alternate,
            ..
        } => {
            steps_have_early_return(consequent)
                || alternate
                    .as_deref()
                    .is_some_and(steps_have_early_return)
        }
        InlinedStep::TryBlock {
            try_body,
            catch,
            finally_body,
        } => {
            steps_have_early_return(try_body)
                || catch
                    .as_ref()
                    .is_some_and(|(_, cb)| steps_have_early_return(cb))
                || finally_body
                    .as_deref()
                    .is_some_and(steps_have_early_return)
        }
        InlinedStep::Block(body) => steps_have_early_return(body),
        InlinedStep::Labeled { body, .. } => {
            steps_have_early_return(std::slice::from_ref(body.as_ref()))
        }
    })
}

pub(super) fn steps_definitely_terminate(steps: &[InlinedStep]) -> bool {
    match steps.last() {
        Some(InlinedStep::EarlyReturn(er)) => er.cond.is_empty(),
        Some(InlinedStep::Stmt(s)) => s.starts_with("throw "),
        Some(InlinedStep::IfBranch {
            consequent,
            alternate: Some(alt),
            ..
        }) => steps_definitely_terminate(consequent) && steps_definitely_terminate(alt),
        Some(InlinedStep::TryBlock {
            try_body,
            catch,
            finally_body,
        }) => {
            finally_body
                .as_deref()
                .is_some_and(steps_definitely_terminate)
                || (steps_definitely_terminate(try_body)
                    && catch
                        .as_ref()
                        .is_none_or(|(_, cb)| steps_definitely_terminate(cb)))
        }
        Some(InlinedStep::Block(body)) => steps_definitely_terminate(body),
        _ => false,
    }
}

pub(super) fn steps_any_response(
    steps: &[InlinedStep],
    pred: &dyn Fn(&InlineResponse) -> bool,
) -> bool {
    steps.iter().any(|s| match s {
        InlinedStep::Stmt(_) => false,
        InlinedStep::EarlyReturn(er) => pred(&er.res),
        InlinedStep::TryReturn { res, .. } | InlinedStep::TryCatchReturn { res, .. } => pred(res),
        InlinedStep::Loop { body, .. } => steps_any_response(body, pred),
        InlinedStep::Switch { cases, .. } => {
            cases.iter().any(|(_, _, body)| steps_any_response(body, pred))
        }
        InlinedStep::IfBranch {
            consequent,
            alternate,
            ..
        } => {
            steps_any_response(consequent, pred)
                || alternate
                    .as_deref()
                    .is_some_and(|alt| steps_any_response(alt, pred))
        }
        InlinedStep::TryBlock {
            try_body,
            catch,
            finally_body,
        } => {
            steps_any_response(try_body, pred)
                || catch
                    .as_ref()
                    .is_some_and(|(_, cb)| steps_any_response(cb, pred))
                || finally_body
                    .as_deref()
                    .is_some_and(|fb| steps_any_response(fb, pred))
        }
        InlinedStep::Block(body) => steps_any_response(body, pred),
        InlinedStep::Labeled { body, .. } => {
            steps_any_response(std::slice::from_ref(body.as_ref()), pred)
        }
    })
}

pub(super) fn contains_throw(res: &InlineResponse) -> bool {
    matches!(res.kind, InlineKind::Throw) || steps_any_response(&res.steps, &contains_throw)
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
    Loop {
        header: String,
        do_cond: Option<String>,
        body: Vec<InlinedStep>,
    },
    Switch {
        discriminant: String,
        cases: Vec<(Option<String>, bool, Vec<InlinedStep>)>,
    },
    IfBranch {
        test: String,
        consequent: Vec<InlinedStep>,
        alternate: Option<Vec<InlinedStep>>,
    },
    TryBlock {
        try_body: Vec<InlinedStep>,
        catch: Option<(Option<String>, Vec<InlinedStep>)>,
        finally_body: Option<Vec<InlinedStep>>,
    },
    Block(Vec<InlinedStep>),
    Labeled {
        label: String,
        body: Box<InlinedStep>,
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

pub(super) fn is_safe_binding_pattern(pat: &oxc_ast::ast::BindingPattern<'_>, c_name: &str) -> bool {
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
                && match &ap.right {
                    oxc_ast::ast::Expression::StringLiteral(_)
                    | oxc_ast::ast::Expression::NumericLiteral(_)
                    | oxc_ast::ast::Expression::BooleanLiteral(_)
                    | oxc_ast::ast::Expression::NullLiteral(_) => true,
                    oxc_ast::ast::Expression::ObjectExpression(o) => o.properties.is_empty(),
                    oxc_ast::ast::Expression::ArrayExpression(a) => a.elements.is_empty(),
                    _ => false,
                }
        }
    }
}
