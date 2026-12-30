//! Zero-Context sync/async route handler inliner, early-return compiler, and hmap loop unroller.

use std::collections::{HashMap, HashSet};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::jsx_aot::{JsxContext, JsxRendererMw};
use crate::trie::TrieParam;

use super::inliner_cookie::{serialize_static_cookie, serialize_static_cookie_parts};
use super::inliner_jsx::optimize_inlined_body;
pub(super) use super::inliner_ctx::{apply_span_replacements, collect_ctx_replacements};
pub(super) use super::inliner_lift::collect_stmt_ctx_replacements;
use super::inliner_lift::{
    lift_branch_prefix_stmts, lift_conditional_ctx_if, lift_rewritten_non_returning_stmt,
    lift_simple_block_stmt,
};
use super::middleware_fusion::OfficialMwBindings;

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
    pub(super) matched_routes: &'a [(String, String, String)],
    pub(super) allow_mw_var_placeholders: bool,
    pub(super) inlined_not_found: Option<&'a InlineResponse>,
    pub(super) post_res_var: Option<&'a str>,
}

pub(super) use super::inliner_placeholder::{
    expr_has_await, inline_response_contains_token, resolve_mw_var_placeholders,
    resolve_mw_var_placeholders_in_response, simplify_header_coalesce,
};

pub(super) use super::inliner_mw::{
    MwCallbackExpr, rewrite_mw_callback_fn, rewrite_safe_ctx_expr, rewrite_safe_post_ctx_expr,
};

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
            let mut res =
                parse_http_exception_throw(&ts.argument, ctx, wrapped, &mut has_user_call)?;
            if res.is_async {
                return None;
            }
            if !pre_headers.is_empty() {
                let mut merged = pre_headers;
                merged.extend(res.extra_headers);
                res.extra_headers = merged;
            }
            Some((res, has_user_call, true))
        }
        _ => None,
    }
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

pub(super) use super::inliner_resp::{
    inline_fast_decode_calls, parse_static_status_arg,
};
use super::inliner_resp::{
    PreambleItem, parse_http_exception_throw, parse_inline_return_expr, parse_throw_stmt,
    render_preamble_items,
};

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
            make_ctx!(&active_promoted_vars)
        };
        ($pv:expr) => {
            InlineCtx {
                c_name,
                params,
                allow_await: is_async,
                valid_targets,
                promoted_vars: $pv,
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
                                let rewritten_init =
                                    if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                                        &decl.id,
                                        init_expr,
                                        c_name,
                                        &active_promoted_vars,
                                        false,
                                    ) {
                                        c_var_obj
                                    } else {
                                        let mut reps = Vec::new();
                                        if !collect_ctx_replacements(
                                            init_expr,
                                            make_ctx!(),
                                            &mut reps,
                                            &mut has_user_call,
                                        ) {
                                            return None;
                                        }
                                        apply_span_replacements(&wrapped, init_expr.span(), reps)?
                                    };
                                steps.push(InlinedStep::Stmt(inline_fast_decode_calls(&format!(
                                    "let {lhs_src} = {rewritten_init};"
                                ))));
                            } else {
                                steps.push(InlinedStep::Stmt(format!("let {lhs_src};")));
                            }
                            continue;
                        }
                        let init_expr = decl.init.as_ref()?;
                        let rewritten_init =
                            if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                                &decl.id,
                                init_expr,
                                c_name,
                                &active_promoted_vars,
                                false,
                            ) {
                                c_var_obj
                            } else {
                                let mut reps = Vec::new();
                                if !collect_ctx_replacements(
                                    init_expr,
                                    make_ctx!(),
                                    &mut reps,
                                    &mut has_user_call,
                                ) {
                                    return None;
                                }
                                apply_span_replacements(&wrapped, init_expr.span(), reps)?
                            };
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
                        let step = if let Some(lifted) = lift_rewritten_non_returning_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                        )
                        .or_else(|| {
                            lift_conditional_ctx_if(
                                if_stmt,
                                make_ctx!(&[]),
                                &wrapped,
                                c_name,
                                official_mw,
                                pre_status,
                                &mut pre_status_expr,
                                &mut extra_headers,
                                &mut dyn_headers,
                                &mut active_promoted_vars,
                                &mut handler_ctx_vars,
                                &mut cond_var_counter,
                                &mut has_user_call,
                            )
                        }) {
                            InlinedStep::Stmt(lifted)
                        } else {
                            super::inliner_lift::lift_returning_if_stmt(
                                if_stmt,
                                make_ctx!(),
                                &wrapped,
                                c_name,
                                official_mw,
                                pre_status,
                                &pre_status_expr,
                                &extra_headers,
                                &dyn_headers,
                                &active_promoted_vars,
                                &mut cond_var_counter,
                                &mut has_user_call,
                                jsx_ctx,
                                renderer_mw,
                                false,
                                false,
                                false,
                            )?
                        };
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        steps.push(step);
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
                // Cycle 54: Loops containing early `return c.*` / `throw` lift into `InlinedStep::Loop`.
                Statement::ForStatement(_)
                | Statement::ForOfStatement(_)
                | Statement::ForInStatement(_)
                | Statement::WhileStatement(_)
                | Statement::DoWhileStatement(_) => {
                    let step = if let Some(lifted) = lift_rewritten_non_returning_stmt(
                        stmt,
                        make_ctx!(),
                        &wrapped,
                        &mut has_user_call,
                    ) {
                        InlinedStep::Stmt(lifted)
                    } else {
                        super::inliner_lift::lift_returning_loop_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            c_name,
                            official_mw,
                            pre_status,
                            &pre_status_expr,
                            &extra_headers,
                            &dyn_headers,
                            &active_promoted_vars,
                            &mut cond_var_counter,
                            &mut has_user_call,
                            jsx_ctx,
                            renderer_mw,
                            false,
                        )?
                    };
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(step);
                }
                Statement::SwitchStatement(sw) => {
                    let step = if let Some(lifted) = lift_rewritten_non_returning_stmt(
                        stmt,
                        make_ctx!(),
                        &wrapped,
                        &mut has_user_call,
                    )
                    .or_else(|| {
                        super::inliner_lift::lift_conditional_ctx_switch(
                            sw,
                            make_ctx!(&[]),
                            &wrapped,
                            c_name,
                            official_mw,
                            pre_status,
                            &mut pre_status_expr,
                            &mut extra_headers,
                            &mut dyn_headers,
                            &mut active_promoted_vars,
                            &mut handler_ctx_vars,
                            &mut cond_var_counter,
                            &mut has_user_call,
                        )
                    }) {
                        InlinedStep::Stmt(lifted)
                    } else {
                        super::inliner_lift::lift_returning_switch_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            c_name,
                            official_mw,
                            pre_status,
                            &pre_status_expr,
                            &extra_headers,
                            &dyn_headers,
                            &active_promoted_vars,
                            &mut cond_var_counter,
                            &mut has_user_call,
                            jsx_ctx,
                            renderer_mw,
                            false,
                            false,
                        )?
                    };
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(step);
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
                        let step = if let Some(lifted) = lift_rewritten_non_returning_stmt(
                            stmt,
                            make_ctx!(),
                            &wrapped,
                            &mut has_user_call,
                        )
                        .or_else(|| {
                            super::inliner_lift::lift_conditional_ctx_try(
                                ts,
                                make_ctx!(&[]),
                                &wrapped,
                                c_name,
                                official_mw,
                                pre_status,
                                &mut pre_status_expr,
                                &mut extra_headers,
                                &mut dyn_headers,
                                &mut active_promoted_vars,
                                &mut handler_ctx_vars,
                                &mut cond_var_counter,
                                &mut has_user_call,
                            )
                        }) {
                            InlinedStep::Stmt(lifted)
                        } else {
                            super::inliner_lift::lift_returning_try_stmt(
                                ts,
                                make_ctx!(),
                                &wrapped,
                                c_name,
                                official_mw,
                                pre_status,
                                &pre_status_expr,
                                &extra_headers,
                                &dyn_headers,
                                &active_promoted_vars,
                                &mut cond_var_counter,
                                &mut has_user_call,
                                jsx_ctx,
                                renderer_mw,
                                false,
                                false,
                                false,
                            )?
                        };
                        if steps.is_empty() && !preamble_items.is_empty() {
                            for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                                steps.push(InlinedStep::Stmt(s));
                            }
                        }
                        steps.push(step);
                    }
                }
                Statement::BlockStatement(_) | Statement::LabeledStatement(_) => {
                    let step = super::inliner_lift::lift_control_flow_body_stmt(
                        stmt,
                        make_ctx!(),
                        &wrapped,
                        c_name,
                        official_mw,
                        pre_status,
                        &pre_status_expr,
                        &extra_headers,
                        &dyn_headers,
                        &active_promoted_vars,
                        &mut cond_var_counter,
                        &mut has_user_call,
                        jsx_ctx,
                        renderer_mw,
                        false,
                        false,
                        false,
                    )
                    .or_else(|| {
                        let Statement::BlockStatement(blk) = stmt else {
                            return None;
                        };
                        super::inliner_lift::lift_conditional_ctx_block(
                            blk,
                            make_ctx!(&[]),
                            &wrapped,
                            c_name,
                            official_mw,
                            pre_status,
                            &mut pre_status_expr,
                            &mut extra_headers,
                            &mut dyn_headers,
                            &mut active_promoted_vars,
                            &mut handler_ctx_vars,
                            &mut cond_var_counter,
                            &mut has_user_call,
                        )
                        .map(InlinedStep::Stmt)
                    })?;
                    if steps.is_empty() && !preamble_items.is_empty() {
                        for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                            steps.push(InlinedStep::Stmt(s));
                        }
                    }
                    steps.push(step);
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
            Statement::TryStatement(ts)
                if ts.finalizer.is_none()
                    && ts.handler.as_ref().is_some_and(|h| h.body.body.len() == 1)
                    && matches!(ts.block.body.last(), Some(Statement::ReturnStatement(_)))
                    && ts.block.body[..ts.block.body.len() - 1]
                        .iter()
                        .all(|s| matches!(s, Statement::VariableDeclaration(_))) => {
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
            // Cycle 58: General terminal `try` / `catch` / `finally` where all paths terminate
            Statement::TryStatement(ts) => {
                let try_step = super::inliner_lift::lift_returning_try_stmt(
                    ts,
                    make_ctx!(),
                    &wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    &pre_status_expr,
                    &extra_headers,
                    &dyn_headers,
                    &active_promoted_vars,
                    &mut cond_var_counter,
                    &mut has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    false,
                    false,
                    false,
                )?;
                if !steps_definitely_terminate(std::slice::from_ref(&try_step)) {
                    return None;
                }
                if steps.is_empty() && !preamble_items.is_empty() {
                    for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                        steps.push(InlinedStep::Stmt(s));
                    }
                }
                steps.push(try_step);
                final_throw_res = Some(InlineResponse {
                    kind: InlineKind::Body,
                    body_expr: "null".to_string(),
                    status: 204,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                });
                None
            }
            // Cycle 61: Terminal block scope `{ ... }` where all paths terminate
            Statement::BlockStatement(blk) => {
                let blk_step = super::inliner_lift::lift_returning_block_stmt(
                    blk,
                    make_ctx!(),
                    &wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    &pre_status_expr,
                    &extra_headers,
                    &dyn_headers,
                    &active_promoted_vars,
                    &mut cond_var_counter,
                    &mut has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    false,
                    false,
                    false,
                )?;
                if !steps_definitely_terminate(std::slice::from_ref(&blk_step)) {
                    return None;
                }
                if steps.is_empty() && !preamble_items.is_empty() {
                    for s in render_preamble_items(std::mem::take(&mut preamble_items)) {
                        steps.push(InlinedStep::Stmt(s));
                    }
                }
                steps.push(blk_step);
                final_throw_res = Some(InlineResponse {
                    kind: InlineKind::Body,
                    body_expr: "null".to_string(),
                    status: 204,
                    status_expr: None,
                    extra_headers: Vec::new(),
                    dyn_headers: Vec::new(),
                    preamble: Vec::new(),
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                });
                None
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
    let er_has_user = steps_any_response(&steps, &|r| r.has_user_call);
    let er_is_async = steps_any_response(&steps, &|r| r.is_async);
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


