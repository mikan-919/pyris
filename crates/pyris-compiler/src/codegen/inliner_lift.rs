//! Block, guard-branch, and conditional `if` statement lifting for Zero-Context route handlers.

use std::collections::HashMap;

use super::inliner::{
    EarlyReturn, InlineCtx, InlineKind, InlineResponse, InlinedStep, apply_span_replacements,
    collect_ctx_replacements, inline_fast_decode_calls, is_safe_binding_pattern,
    parse_static_status_arg,
};
use super::inliner_cookie::{serialize_static_cookie, serialize_static_cookie_parts};
use super::inliner_resp::{parse_inline_return_expr, parse_throw_stmt};
use super::jsx_aot::{JsxContext, JsxRendererMw};
use super::middleware_fusion::OfficialMwBindings;

/// Round 101 (v0.8.1): Lift a single non-returning statement inside a guard `if` block
/// or `try`/`catch` block, rewriting safe `c.*` expressions via `collect_ctx_replacements`.
pub(super) fn lift_simple_block_stmt(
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
                    let init_js =
                        if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                            &decl.id,
                            init_expr,
                            c_name,
                            ctx.promoted_vars,
                            ctx.allow_mw_var_placeholders,
                        ) {
                            c_var_obj
                        } else {
                            let mut reps = Vec::new();
                            if !collect_ctx_replacements(init_expr, ctx, &mut reps, has_user_call) {
                                return None;
                            }
                            inline_fast_decode_calls(&apply_span_replacements(
                                wrapped,
                                init_expr.span(),
                                reps,
                            )?)
                        };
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
        | Statement::TryStatement(_)
        | Statement::BlockStatement(_)
        | Statement::LabeledStatement(_) => {
            lift_rewritten_non_returning_stmt(stmt, ctx, wrapped, has_user_call)
        }
        _ => None,
    }
}

/// Round 103 (v0.8.3): Recursively collect safe `c.*` span replacements inside a non-returning
/// statement (`if/else`, `for`, `for..of`, `for..in`, `while`, `do..while`, `switch`, `try/catch`).
/// Rejects `return`, `throw`, `c`-shadowing bindings, and unsupported `c.*` mutations.
pub(super) fn collect_stmt_ctx_replacements(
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
                    if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                        &decl.id,
                        init,
                        ctx.c_name,
                        ctx.promoted_vars,
                        ctx.allow_mw_var_placeholders,
                    ) {
                        let sp = oxc_span::GetSpan::span(init);
                        out.push((sp.start as usize, sp.end as usize, c_var_obj));
                    } else if !collect_ctx_replacements(init, ctx, out, has_user_call) {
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
        Statement::LabeledStatement(ls) => {
            collect_stmt_ctx_replacements(&ls.body, ctx, out, has_user_call, allow_return_throw)
        }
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
pub(super) fn lift_rewritten_non_returning_stmt(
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
pub(super) fn lift_branch_prefix_stmts(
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
pub(super) fn lift_conditional_ctx_if(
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
        Statement::ThrowStatement(ts) => parse_throw_stmt(
            &ts.argument,
            ctx,
            wrapped,
            has_user_call,
            er_extra_headers.is_empty() && er_dyn_headers.is_empty() && er_status.is_none(),
        ),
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
