//! Returning control-flow (`if`, `switch`, `try`, loops, lexical blocks, labeled statements)
//! lifting into `InlinedStep` extracted from `inliner_lift.rs`.

use super::inliner::{
    EarlyReturn, InlineCtx, InlineKind, InlineResponse, InlinedStep, apply_span_replacements,
    collect_ctx_replacements, inline_fast_decode_calls, is_safe_binding_pattern,
};
use super::inliner_lift::{
    lift_branch_prefix_stmts, lift_rewritten_non_returning_stmt, lift_simple_block_stmt,
};
use super::inliner_resp::{parse_inline_return_expr, parse_throw_stmt};
use super::jsx_aot::{JsxContext, JsxRendererMw};
use super::middleware_fusion::OfficialMwBindings;

fn rewrite_loop_expr(
    expr: &oxc_ast::ast::Expression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<String> {
    use oxc_span::GetSpan;
    let mut reps = Vec::new();
    if !collect_ctx_replacements(expr, ctx, &mut reps, has_user_call) {
        return None;
    }
    Some(inline_fast_decode_calls(&apply_span_replacements(
        wrapped,
        expr.span(),
        reps,
    )?))
}

fn parse_route_loop_left(
    left: &oxc_ast::ast::ForStatementLeft<'_>,
    c_name: &str,
    wrapped: &str,
) -> Option<String> {
    use oxc_ast::ast::{AssignmentTarget, ForStatementLeft, VariableDeclarationKind};
    use oxc_span::GetSpan;
    match left {
        ForStatementLeft::VariableDeclaration(vd) => {
            let kw = match vd.kind {
                VariableDeclarationKind::Const => "const",
                VariableDeclarationKind::Let => "let",
                _ => return None,
            };
            if vd.declarations.len() != 1 {
                return None;
            }
            let decl = &vd.declarations[0];
            if decl.init.is_some() || !is_safe_binding_pattern(&decl.id, c_name) {
                return None;
            }
            let sp = decl.id.span();
            let lhs = wrapped.get(sp.start as usize..sp.end as usize)?;
            Some(format!("{kw} {lhs}"))
        }
        other => match other.as_assignment_target()? {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                if name == c_name
                    || name.starts_with("__")
                    || matches!(
                        name,
                        "pathname" | "method" | "request" | "env" | "executionCtx"
                    )
                {
                    return None;
                }
                Some(name.to_string())
            }
            _ => None,
        },
    }
}

fn parse_route_loop_header<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    has_user_call: &mut bool,
) -> Option<(String, Option<String>, &'a oxc_ast::ast::Statement<'a>)> {
    use oxc_ast::ast::{ForStatementInit, Statement, VariableDeclarationKind};
    use oxc_span::GetSpan;
    match stmt {
        Statement::ForStatement(fs) => {
            let init_js = match &fs.init {
                None => String::new(),
                Some(ForStatementInit::VariableDeclaration(vd)) => {
                    let kw = match vd.kind {
                        VariableDeclarationKind::Const => "const",
                        VariableDeclarationKind::Let => "let",
                        _ => return None,
                    };
                    let mut decls = Vec::with_capacity(vd.declarations.len());
                    for decl in &vd.declarations {
                        if !is_safe_binding_pattern(&decl.id, c_name) {
                            return None;
                        }
                        let lhs_sp = decl.id.span();
                        let lhs_src = wrapped.get(lhs_sp.start as usize..lhs_sp.end as usize)?;
                        if let Some(init_e) = decl.init.as_ref() {
                            let val_js = if let Some(c_var_obj) =
                                super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                                    &decl.id,
                                    init_e,
                                    c_name,
                                    ctx.promoted_vars,
                                    ctx.allow_mw_var_placeholders,
                                )
                            {
                                c_var_obj
                            } else {
                                rewrite_loop_expr(init_e, ctx, wrapped, has_user_call)?
                            };
                            decls.push(format!("{lhs_src} = {val_js}"));
                        } else if kw == "let" {
                            decls.push(lhs_src.to_string());
                        } else {
                            return None;
                        }
                    }
                    format!("{kw} {}", decls.join(", "))
                }
                Some(other) => {
                    rewrite_loop_expr(other.as_expression()?, ctx, wrapped, has_user_call)?
                }
            };
            let test_js = match &fs.test {
                None => String::new(),
                Some(e) => rewrite_loop_expr(e, ctx, wrapped, has_user_call)?,
            };
            let upd_js = match &fs.update {
                None => String::new(),
                Some(e) => rewrite_loop_expr(e, ctx, wrapped, has_user_call)?,
            };
            Some((format!("for ({init_js}; {test_js}; {upd_js})"), None, &fs.body))
        }
        Statement::ForOfStatement(fs) => {
            if fs.r#await {
                return None;
            }
            let left_js = parse_route_loop_left(&fs.left, c_name, wrapped)?;
            let right_js = rewrite_loop_expr(&fs.right, ctx, wrapped, has_user_call)?;
            Some((format!("for ({left_js} of {right_js})"), None, &fs.body))
        }
        Statement::ForInStatement(fs) => {
            let left_js = parse_route_loop_left(&fs.left, c_name, wrapped)?;
            let right_js = rewrite_loop_expr(&fs.right, ctx, wrapped, has_user_call)?;
            Some((format!("for ({left_js} in {right_js})"), None, &fs.body))
        }
        Statement::WhileStatement(ws) => {
            let test_js = rewrite_loop_expr(&ws.test, ctx, wrapped, has_user_call)?;
            Some((format!("while ({test_js})"), None, &ws.body))
        }
        Statement::DoWhileStatement(dws) => {
            let test_js = rewrite_loop_expr(&dws.test, ctx, wrapped, has_user_call)?;
            Some(("do".to_string(), Some(test_js), &dws.body))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_loop_branch_terminal(
    term: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    er_status: Option<u16>,
    er_status_expr: Option<String>,
    er_extra_headers: Vec<(String, String)>,
    er_dyn_headers: Vec<(String, String, bool)>,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
) -> Option<InlineResponse> {
    use oxc_ast::ast::Statement;
    match term {
        Statement::ReturnStatement(rs) => {
            let er_expr = rs.argument.as_ref()?;
            let prev_extra_len = er_extra_headers.len();
            let mut r = parse_inline_return_expr(
                er_expr,
                ctx,
                wrapped,
                er_status,
                er_status_expr,
                er_extra_headers,
                Vec::new(),
                has_user_call,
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
            Some(r)
        }
        Statement::ThrowStatement(ts) => {
            let allow_general =
                er_extra_headers.is_empty() && er_dyn_headers.is_empty() && er_status.is_none();
            parse_throw_stmt(
                &ts.argument,
                ctx,
                wrapped,
                er_extra_headers,
                er_dyn_headers,
                has_user_call,
                allow_general,
            )
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lift_control_flow_body_stmt(
    st: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_break: bool,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    use oxc_ast::ast::Statement;
    match st {
        Statement::BreakStatement(bs) => {
            if !allow_break {
                return None;
            }
            let stmt = match &bs.label {
                Some(lbl) => format!("break {};", lbl.name),
                None => "break;".to_string(),
            };
            Some(InlinedStep::Stmt(stmt))
        }
        Statement::ContinueStatement(cs) => {
            if !allow_continue {
                return None;
            }
            let stmt = match &cs.label {
                Some(lbl) => format!("continue {};", lbl.name),
                None => "continue;".to_string(),
            };
            Some(InlinedStep::Stmt(stmt))
        }
        Statement::ThrowStatement(ts) if in_try_with_catch => {
            let arg_js = rewrite_loop_expr(&ts.argument, ctx, wrapped, has_user_call)?;
            *has_user_call = true;
            Some(InlinedStep::Stmt(format!("throw {arg_js};")))
        }
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => {
            let res = parse_loop_branch_terminal(
                st,
                ctx,
                wrapped,
                pre_status,
                pre_status_expr.clone(),
                extra_headers.to_vec(),
                dyn_headers.to_vec(),
                has_user_call,
                jsx_ctx,
                renderer_mw,
            )?;
            Some(InlinedStep::EarlyReturn(EarlyReturn {
                cond: String::new(),
                stmts: Vec::new(),
                res,
            }))
        }
        Statement::IfStatement(ifs) => {
            let is_term = |s: &Statement<'_>| {
                matches!(s, Statement::ReturnStatement(_))
                    || (!in_try_with_catch && matches!(s, Statement::ThrowStatement(_)))
            };
            let returning_branch = if ifs.alternate.is_none() {
                match &ifs.consequent {
                    s if is_term(s) => Some((&[][..], &ifs.consequent)),
                    Statement::BlockStatement(b) => b.body.last().and_then(|last| {
                        is_term(last).then_some((&b.body[..b.body.len() - 1], last))
                    }),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((prefix, term)) = returning_branch {
                let cond_js = rewrite_loop_expr(&ifs.test, ctx, wrapped, has_user_call)?;
                let mut er_stmts: Vec<String> = Vec::with_capacity(prefix.len());
                let mut er_status = pre_status;
                let mut er_status_expr = pre_status_expr.clone();
                let mut er_extra_headers = extra_headers.to_vec();
                let mut er_dyn_headers = dyn_headers.to_vec();
                let mut er_promoted_vars = active_promoted_vars.to_vec();
                let mut er_ctx_vars: Vec<(String, String)> = Vec::new();
                lift_branch_prefix_stmts(
                    prefix,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    &mut er_status,
                    &mut er_status_expr,
                    &mut er_extra_headers,
                    &mut er_dyn_headers,
                    &mut er_promoted_vars,
                    &mut er_ctx_vars,
                    cond_var_counter,
                    &mut er_stmts,
                    has_user_call,
                )?;
                let er_ctx = InlineCtx {
                    promoted_vars: &er_promoted_vars,
                    ..ctx
                };
                let er_res = parse_loop_branch_terminal(
                    term,
                    er_ctx,
                    wrapped,
                    er_status,
                    er_status_expr,
                    er_extra_headers,
                    er_dyn_headers,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                )?;
                Some(InlinedStep::EarlyReturn(EarlyReturn {
                    cond: cond_js,
                    stmts: er_stmts,
                    res: er_res,
                }))
            } else if let Some(lifted) =
                lift_simple_block_stmt(st, ctx, wrapped, c_name, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                lift_returning_if_stmt(
                    ifs,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_break,
                    allow_continue,
                    in_try_with_catch,
                )
            }
        }
        Statement::ForStatement(_)
        | Statement::ForOfStatement(_)
        | Statement::ForInStatement(_)
        | Statement::WhileStatement(_)
        | Statement::DoWhileStatement(_) => {
            if let Some(lifted) = lift_rewritten_non_returning_stmt(st, ctx, wrapped, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                lift_returning_loop_stmt(
                    st,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    in_try_with_catch,
                )
            }
        }
        Statement::SwitchStatement(_) => {
            if let Some(lifted) = lift_rewritten_non_returning_stmt(st, ctx, wrapped, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                lift_returning_switch_stmt(
                    st,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_continue,
                    in_try_with_catch,
                )
            }
        }
        Statement::TryStatement(ts) => {
            if let Some(lifted) = lift_rewritten_non_returning_stmt(st, ctx, wrapped, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                lift_returning_try_stmt(
                    ts,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_break,
                    allow_continue,
                    in_try_with_catch,
                )
            }
        }
        Statement::BlockStatement(blk) => {
            if let Some(lifted) = lift_rewritten_non_returning_stmt(st, ctx, wrapped, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                lift_returning_block_stmt(
                    blk,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_break,
                    allow_continue,
                    in_try_with_catch,
                )
            }
        }
        Statement::LabeledStatement(ls) => {
            if let Some(lifted) = lift_rewritten_non_returning_stmt(st, ctx, wrapped, has_user_call)
            {
                Some(InlinedStep::Stmt(lifted))
            } else {
                let is_loop = matches!(
                    ls.body,
                    Statement::ForStatement(_)
                        | Statement::ForOfStatement(_)
                        | Statement::ForInStatement(_)
                        | Statement::WhileStatement(_)
                        | Statement::DoWhileStatement(_)
                );
                let inner = lift_control_flow_body_stmt(
                    &ls.body,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    true,
                    allow_continue || is_loop,
                    in_try_with_catch,
                )?;
                *has_user_call = true;
                Some(InlinedStep::Labeled {
                    label: ls.label.name.to_string(),
                    body: Box::new(inner),
                })
            }
        }
        _ => {
            let lifted = lift_simple_block_stmt(st, ctx, wrapped, c_name, has_user_call)?;
            Some(InlinedStep::Stmt(lifted))
        }
    }
}

/// Cycle 54: Lift a route-handler loop (`for`, `for..of`, `for..in`, `while`, `do..while`)
/// containing early `return c.*` / `Response.*` / `throw new HTTPException(...)` into `InlinedStep::Loop`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_returning_loop_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    use oxc_ast::ast::Statement;
    let (header, do_cond, body_stmt) =
        parse_route_loop_header(stmt, ctx, wrapped, c_name, has_user_call)?;
    let body_slice: &[Statement<'_>] = match body_stmt {
        Statement::BlockStatement(b) => &b.body,
        other => std::slice::from_ref(other),
    };
    let mut body_steps: Vec<InlinedStep> = Vec::with_capacity(body_slice.len());
    for st in body_slice {
        body_steps.push(lift_control_flow_body_stmt(
            st,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            true,
            true,
            in_try_with_catch,
        )?);
    }
    *has_user_call = true;
    Some(InlinedStep::Loop {
        header,
        do_cond,
        body: body_steps,
    })
}

/// Shared branch-body lifter for `switch` cases and `if`/`else` branches:
/// Rule A handles straight-line terminal branches ending in `return`/`throw` (allowing branch-local
/// `c.header()`/`c.status()`/`c.set()`); Rule B lifts general fall-through or nested control-flow steps.
#[allow(clippy::too_many_arguments)]
fn lift_control_flow_branch_steps(
    stmts_slice: &[oxc_ast::ast::Statement<'_>],
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_break: bool,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<Vec<InlinedStep>> {
    use oxc_ast::ast::Statement;
    if let Some((last, prefix)) = stmts_slice.split_last() {
        let is_term = matches!(last, Statement::ReturnStatement(_))
            || (!in_try_with_catch && matches!(last, Statement::ThrowStatement(_)));
        if is_term {
            let mut er_stmts: Vec<String> = Vec::with_capacity(prefix.len());
            let mut er_status = pre_status;
            let mut er_status_expr = pre_status_expr.clone();
            let mut er_extra_headers = extra_headers.to_vec();
            let mut er_dyn_headers = dyn_headers.to_vec();
            let mut er_promoted_vars = active_promoted_vars.to_vec();
            let mut er_ctx_vars: Vec<(String, String)> = Vec::new();
            if lift_branch_prefix_stmts(
                prefix,
                ctx,
                wrapped,
                c_name,
                official_mw,
                &mut er_status,
                &mut er_status_expr,
                &mut er_extra_headers,
                &mut er_dyn_headers,
                &mut er_promoted_vars,
                &mut er_ctx_vars,
                cond_var_counter,
                &mut er_stmts,
                has_user_call,
            )
            .is_some()
            {
                let er_ctx = InlineCtx {
                    promoted_vars: &er_promoted_vars,
                    ..ctx
                };
                let er_res = parse_loop_branch_terminal(
                    last,
                    er_ctx,
                    wrapped,
                    er_status,
                    er_status_expr,
                    er_extra_headers,
                    er_dyn_headers,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                )?;
                return Some(vec![InlinedStep::EarlyReturn(EarlyReturn {
                    cond: String::new(),
                    stmts: er_stmts,
                    res: er_res,
                })]);
            }
        }
    }
    let mut branch_steps: Vec<InlinedStep> = Vec::with_capacity(stmts_slice.len());
    for st in stmts_slice {
        branch_steps.push(lift_control_flow_body_stmt(
            st,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            allow_break,
            allow_continue,
            in_try_with_catch,
        )?);
    }
    Some(branch_steps)
}

/// Cycle 57: Lift a non-terminal `if`/`else if`/`else` statement (at route top-level or inside a
/// loop/switch) mixing early `return c.*` / `Response.*` / `throw new HTTPException(...)` with
/// fall-through mutations into `InlinedStep::IfBranch`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_returning_if_stmt(
    if_stmt: &oxc_ast::ast::IfStatement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_break: bool,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    use oxc_ast::ast::Statement;
    let test = rewrite_loop_expr(&if_stmt.test, ctx, wrapped, has_user_call)?;
    let cons_slice: &[Statement<'_>] = match &if_stmt.consequent {
        Statement::BlockStatement(b) => &b.body,
        other => std::slice::from_ref(other),
    };
    let consequent = lift_control_flow_branch_steps(
        cons_slice,
        ctx,
        wrapped,
        c_name,
        official_mw,
        pre_status,
        pre_status_expr,
        extra_headers,
        dyn_headers,
        active_promoted_vars,
        cond_var_counter,
        has_user_call,
        jsx_ctx,
        renderer_mw,
        allow_break,
        allow_continue,
        in_try_with_catch,
    )?;
    let alternate = match &if_stmt.alternate {
        None => None,
        Some(Statement::IfStatement(nested_if)) => Some(vec![lift_returning_if_stmt(
            nested_if,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            allow_break,
            allow_continue,
            in_try_with_catch,
        )?]),
        Some(alt) => {
            let alt_slice: &[Statement<'_>] = match alt {
                Statement::BlockStatement(b) => &b.body,
                other => std::slice::from_ref(other),
            };
            Some(lift_control_flow_branch_steps(
                alt_slice,
                ctx,
                wrapped,
                c_name,
                official_mw,
                pre_status,
                pre_status_expr,
                extra_headers,
                dyn_headers,
                active_promoted_vars,
                cond_var_counter,
                has_user_call,
                jsx_ctx,
                renderer_mw,
                allow_break,
                allow_continue,
                in_try_with_catch,
            )?)
        }
    };
    *has_user_call = true;
    Some(InlinedStep::IfBranch {
        test,
        consequent,
        alternate,
    })
}

/// Cycle 55: Lift a non-terminal `switch` statement (at route top-level or inside a loop)
/// containing early `return c.*` / `Response.*` / `throw new HTTPException(...)` alongside
/// `break` / fall-through cases into `InlinedStep::Switch`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_returning_switch_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    use oxc_ast::ast::Statement;
    let Statement::SwitchStatement(sw) = stmt else {
        return None;
    };
    let discriminant = rewrite_loop_expr(&sw.discriminant, ctx, wrapped, has_user_call)?;
    let mut cases: Vec<(Option<String>, bool, Vec<InlinedStep>)> =
        Vec::with_capacity(sw.cases.len());
    for case in &sw.cases {
        let test_js = match &case.test {
            Some(t) => Some(rewrite_loop_expr(t, ctx, wrapped, has_user_call)?),
            None => None,
        };
        let (scoped, stmts_slice): (bool, &[Statement<'_>]) = match case.consequent.as_slice() {
            [Statement::BlockStatement(b)] => (true, &b.body),
            other => (false, other),
        };
        let case_steps = lift_control_flow_branch_steps(
            stmts_slice,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            true,
            allow_continue,
            in_try_with_catch,
        )?;
        cases.push((test_js, scoped, case_steps));
    }
    *has_user_call = true;
    Some(InlinedStep::Switch {
        discriminant,
        cases,
    })
}

/// Cycle 58: Lift a `try` / `catch` / `finally` statement (terminal, non-terminal, or nested
/// inside loops/switches/branches) into `InlinedStep::TryBlock`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_returning_try_stmt(
    ts: &oxc_ast::ast::TryStatement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_break: bool,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    use oxc_ast::ast::BindingPattern;
    let inner_try_caught = in_try_with_catch || ts.handler.is_some();
    let mut try_body: Vec<InlinedStep> = Vec::with_capacity(ts.block.body.len());
    for st in &ts.block.body {
        try_body.push(lift_control_flow_body_stmt(
            st,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            allow_break,
            allow_continue,
            inner_try_caught,
        )?);
    }
    let catch = match &ts.handler {
        None => None,
        Some(h) => {
            let catch_var = match &h.param {
                None => None,
                Some(cp) => match &cp.pattern {
                    BindingPattern::BindingIdentifier(id) if id.name.as_str() != c_name => {
                        Some(id.name.to_string())
                    }
                    _ => return None,
                },
            };
            let mut catch_body: Vec<InlinedStep> = Vec::with_capacity(h.body.body.len());
            for st in &h.body.body {
                catch_body.push(lift_control_flow_body_stmt(
                    st,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_break,
                    allow_continue,
                    in_try_with_catch,
                )?);
            }
            Some((catch_var, catch_body))
        }
    };
    let finally_body = match &ts.finalizer {
        None => None,
        Some(fin) => {
            let mut fin_steps: Vec<InlinedStep> = Vec::with_capacity(fin.body.len());
            for st in &fin.body {
                fin_steps.push(lift_control_flow_body_stmt(
                    st,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    cond_var_counter,
                    has_user_call,
                    jsx_ctx,
                    renderer_mw,
                    allow_break,
                    allow_continue,
                    in_try_with_catch,
                )?);
            }
            Some(fin_steps)
        }
    };
    *has_user_call = true;
    Some(InlinedStep::TryBlock {
        try_body,
        catch,
        finally_body,
    })
}

/// Cycle 61: Lift a lexical block scope `{ ... }` (terminal, non-terminal, or nested
/// inside loops/switches/branches/try) into `InlinedStep::Block`.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_returning_block_stmt(
    blk: &oxc_ast::ast::BlockStatement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &Option<String>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    allow_break: bool,
    allow_continue: bool,
    in_try_with_catch: bool,
) -> Option<InlinedStep> {
    let mut body: Vec<InlinedStep> = Vec::with_capacity(blk.body.len());
    for st in &blk.body {
        body.push(lift_control_flow_body_stmt(
            st,
            ctx,
            wrapped,
            c_name,
            official_mw,
            pre_status,
            pre_status_expr,
            extra_headers,
            dyn_headers,
            active_promoted_vars,
            cond_var_counter,
            has_user_call,
            jsx_ctx,
            renderer_mw,
            allow_break,
            allow_continue,
            in_try_with_catch,
        )?);
    }
    *has_user_call = true;
    Some(InlinedStep::Block(body))
}
