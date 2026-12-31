//! Compile-time AOT fusion for official and custom header, auth, and CORS middlewares.

use std::collections::BTreeMap;

pub(super) use super::middleware_combine::normalize_combine_middlewares;
use super::middleware_custom::{
    PreCondHeaders, parse_custom_post_stmt, parse_custom_pre_if_stmt,
    rewrite_mutable_local_mutation,
};

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

pub(super) use super::middleware_types::*;

pub(super) use super::middleware_bindings::{
    OfficialMwBindings, collect_official_mw_bindings, is_prunable_official_mw_import,
};

/// Detect pure static-header middlewares:
/// 1. Official `poweredBy()` / `poweredBy({ serverName: "..." })` from `hono/powered-by`
/// 2. Official `secureHeaders()` (default options) from `hono/secure-headers`
/// 3. Inline `async (c, next) => { [c.header("k", "v");]* await next(); [c.header("k", "v");]* }`
/// so they can be fused into pre-allocated ResponseInit objects at compile time.
pub(super) fn extract_static_header_middleware(
    js_code: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement};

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

    // Official middleware factory calls: poweredBy(...) / secureHeaders()
    if let Expression::CallExpression(call) = expr {
        return super::middleware_official::extract_official_middleware_call(call, &wrapped, official);
    }

    let (is_async_fn, c_name, next_name, body) = match expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.params.items.len() != 2 {
                return None;
            }
            let ArrowFunctionBody::FunctionBody(body) = &arrow.body else {
                return None;
            };
            let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &arrow.params.items[1].pattern else {
                return None;
            };
            (arrow.r#async, c_id.name.as_str(), next_id.name.as_str(), &**body)
        }
        Expression::FunctionExpression(func) => {
            if func.r#generator || func.params.items.len() != 2 {
                return None;
            }
            let body = func.body.as_deref()?;
            let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                return None;
            };
            let BindingPattern::BindingIdentifier(next_id) = &func.params.items[1].pattern else {
                return None;
            };
            (func.r#async, c_id.name.as_str(), next_id.name.as_str(), body)
        }
        _ => return None,
    };

    let mut pre = Vec::new();
    let mut pre_dyn: Vec<(String, String, bool)> = Vec::new();
    let mut post = Vec::new();
    let mut custom_steps = Vec::new();
    let mut custom_steps_has_user_call = false;
    let mut custom_steps_is_async = false;
    let mut custom_steps_first_async_idx: Option<usize> = None;
    let mut custom_post_steps: Vec<CustomPostStep> = Vec::new();
    let mut custom_post_has_user_call = false;
    let mut custom_post_is_async = false;
    let mut post_local_counter: usize = 0;
    let mut local_renames: Vec<(String, String)> = Vec::new();
    let mut mutable_locals: Vec<String> = Vec::new();
    let mut seen_next = false;

    for s in &body.statements {
        if seen_next {
            // Fast path: keep pure 2-arg literal `c.header("K", "V")` in `post` until a dynamic
            // or non-header post-`next()` statement appears, then flush earlier `post` entries
            // into `custom_post_steps` so sequential order is preserved 100%.
            if custom_post_steps.is_empty() {
                if let Statement::ExpressionStatement(es) = s {
                    if let Expression::CallExpression(call) = &es.expression {
                        if let Expression::StaticMemberExpression(mem) = &call.callee {
                            if let Expression::Identifier(obj) = &mem.object {
                                if obj.name.as_str() == c_name
                                    && mem.property.name.as_str() == "header"
                                    && call.arguments.len() == 2
                                {
                                    if let (
                                        Some(Expression::StringLiteral(k)),
                                        Some(Expression::StringLiteral(v)),
                                    ) = (
                                        call.arguments[0].as_expression(),
                                        call.arguments[1].as_expression(),
                                    ) {
                                        post.push((
                                            k.value.as_str()?.to_string(),
                                            v.value.as_str()?.to_string(),
                                        ));
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                for (pk, pv) in post.drain(..) {
                    custom_post_steps.push(CustomPostStep::SetHeader {
                        key_expr: format!("{pk:?}"),
                        val_expr: format!("{pv:?}"),
                        append: false,
                    });
                }
            }
            parse_custom_post_stmt(
                s,
                false,
                c_name,
                next_name,
                is_async_fn,
                official,
                &wrapped,
                &mut local_renames,
                &mut mutable_locals,
                &mut post_local_counter,
                &mut custom_post_steps,
                &mut custom_post_has_user_call,
                &mut custom_post_is_async,
            )?;
            continue;
        }
        match s {
            // Round 24, 26, Cycle 41 & Cycle 49: Middleware-local `const`/`let <ident | pattern> [= <safe_expr>];` before `await next()`
            Statement::VariableDeclaration(vd) if !seen_next => {
                use oxc_ast::ast::VariableDeclarationKind;
                if !matches!(
                    vd.kind,
                    VariableDeclarationKind::Const | VariableDeclarationKind::Let
                ) || vd.declarations.len() != 1
                {
                    return None;
                }
                let decl = &vd.declarations[0];
                if let BindingPattern::BindingIdentifier(id) = &decl.id {
                    let orig = id.name.as_str();
                    if orig == c_name
                        || orig == next_name
                        || local_renames.iter().any(|(k, _)| k == orig)
                    {
                        return None;
                    }
                    let renamed = format!("__PYRIS_MW_{orig}");
                    if vd.kind == VariableDeclarationKind::Const {
                        let init_expr = decl.init.as_ref()?;
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                &wrapped,
                            )?;
                        if (used_await || (is_async_fn && used_call))
                            && custom_steps_first_async_idx.is_none()
                        {
                            custom_steps_first_async_idx = Some(custom_steps.len());
                        }
                        custom_steps_has_user_call |= used_call;
                        custom_steps_is_async |= used_await;
                        local_renames.push((orig.to_string(), renamed.clone()));
                        custom_steps.push(CustomMwStep::LocalConst {
                            ident: renamed,
                            expr: rewritten,
                        });
                    } else {
                        let stmt_js = if let Some(init_expr) = decl.init.as_ref() {
                            let (rewritten, used_call, used_await) =
                                super::inliner::rewrite_safe_ctx_expr(
                                    init_expr,
                                    c_name,
                                    &local_renames,
                                    is_async_fn,
                                    Some(official),
                                    &wrapped,
                                )?;
                            if (used_await || (is_async_fn && used_call))
                                && custom_steps_first_async_idx.is_none()
                            {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= used_call;
                            custom_steps_is_async |= used_await;
                            format!("let {renamed} = {rewritten};")
                        } else {
                            format!("let {renamed};")
                        };
                        mutable_locals.push(orig.to_string());
                        local_renames.push((orig.to_string(), renamed));
                        custom_steps.push(CustomMwStep::Stmt(stmt_js));
                    }
                } else {
                    let init_expr = decl.init.as_ref()?;
                    let (rewritten, mut used_call, mut used_await) =
                        if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                            &decl.id,
                            init_expr,
                            c_name,
                            &[],
                            true,
                        ) {
                            (c_var_obj, false, false)
                        } else {
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                &wrapped,
                            )?
                        };
                    let (pattern_js, new_bindings) =
                        super::middleware_patterns::rewrite_custom_binding_pattern(
                            &decl.id,
                            false,
                            "",
                            true,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            &wrapped,
                            &local_renames,
                            None,
                            &mut used_call,
                            &mut used_await,
                        )?;
                    if (used_await || (is_async_fn && used_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    let mut idents = Vec::with_capacity(new_bindings.len());
                    for (orig, renamed) in new_bindings {
                        if vd.kind == VariableDeclarationKind::Let {
                            mutable_locals.push(orig.clone());
                        }
                        local_renames.push((orig, renamed.clone()));
                        idents.push(renamed);
                    }
                    custom_steps.push(CustomMwStep::DestructDecl {
                        is_const: vd.kind == VariableDeclarationKind::Const,
                        pattern_js,
                        expr: rewritten,
                        idents,
                    });
                }
            }
            // Round 24, 26 & Cycle 39: Middleware early-return/throw guard or conditional pre-`next()` if/else block
            Statement::IfStatement(ifs) if !seen_next => {
                let mut if_call = false;
                let mut if_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = parse_custom_pre_if_stmt(
                    ifs,
                    false,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut if_call,
                    &mut if_await,
                )?;
                if (if_await || (is_async_fn && if_call))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= if_call;
                custom_steps_is_async |= if_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            // Cycle 42 & 43: `try { await next(); ... } ...` OR pre-`next()` `try { ... } [catch] [finally]`
            Statement::TryStatement(ts) if !seen_next => {
                if ts
                    .block
                    .body
                    .first()
                    .is_some_and(|first| super::middleware_custom::is_await_next_stmt(first, next_name))
                {
                    seen_next = true;
                    super::middleware_custom::parse_custom_post_try_stmt(
                        ts,
                        true,
                        false,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        &wrapped,
                        &local_renames,
                        &mutable_locals,
                        &mut post_local_counter,
                        &mut custom_post_steps,
                        &mut custom_post_has_user_call,
                        &mut custom_post_is_async,
                    )?;
                } else {
                    let mut try_call = false;
                    let mut try_await = false;
                    let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                    let step = super::middleware_custom::parse_custom_pre_try_stmt(
                        ts,
                        false,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        &wrapped,
                        &mut pre_cond,
                        &local_renames,
                        &mutable_locals,
                        &mut post_local_counter,
                        &mut try_call,
                        &mut try_await,
                    )?;
                    if (try_await || (is_async_fn && try_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= try_call;
                    custom_steps_is_async |= try_await;
                    for decl in pre_cond.decls {
                        custom_steps.push(CustomMwStep::Stmt(decl));
                    }
                    custom_steps.push(step);
                }
            }
            Statement::SwitchStatement(sw) if !seen_next => {
                let mut sw_call = false;
                let mut sw_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = super::middleware_custom::parse_custom_pre_switch_stmt(
                    sw,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut sw_call,
                    &mut sw_await,
                )?;
                if (sw_await || (is_async_fn && sw_call)) && custom_steps_first_async_idx.is_none() {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= sw_call;
                custom_steps_is_async |= sw_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            Statement::ForStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::ForInStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_)
                if !seen_next =>
            {
                let mut lp_call = false;
                let mut lp_await = false;
                let mut pre_cond = PreCondHeaders::new(&mut pre, &mut pre_dyn);
                let step = super::middleware_custom::parse_custom_pre_loop_stmt(
                    s,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    &wrapped,
                    &mut pre_cond,
                    &local_renames,
                    &mutable_locals,
                    &mut post_local_counter,
                    &mut lp_call,
                    &mut lp_await,
                )?;
                if (lp_await || (is_async_fn && lp_call))
                    && custom_steps_first_async_idx.is_none()
                {
                    custom_steps_first_async_idx = Some(custom_steps.len());
                }
                custom_steps_has_user_call |= lp_call;
                custom_steps_is_async |= lp_await;
                for decl in pre_cond.decls {
                    custom_steps.push(CustomMwStep::Stmt(decl));
                }
                custom_steps.push(step);
            }
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::AwaitExpression(aw) => {
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Expression::Identifier(id) = &call.callee {
                            if id.name.as_str() == next_name && call.arguments.is_empty() {
                                if seen_next {
                                    return None;
                                }
                                seen_next = true;
                                continue;
                            }
                        }
                    }
                    // Round 26: Standalone `await <safe_expr>;` before `await next()`
                    if seen_next || !is_async_fn {
                        return None;
                    }
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Some(parsed) =
                            super::inliner_cookie::parse_signed_cookie_mutation_call(
                                call, c_name, official,
                            )
                        {
                            let super::inliner_cookie::ParsedSignedCookieCall {
                                final_name,
                                val_expr,
                                sec_expr,
                                attrs_suffix,
                            } = parsed.ok()?;
                            let (v_js, v_call, _) = super::inliner::rewrite_safe_ctx_expr(
                                val_expr,
                                c_name,
                                &local_renames,
                                true,
                                Some(official),
                                &wrapped,
                            )?;
                            let (s_js, s_call, _) = super::inliner::rewrite_safe_ctx_expr(
                                sec_expr,
                                c_name,
                                &local_renames,
                                true,
                                Some(official),
                                &wrapped,
                            )?;
                            if custom_steps_first_async_idx.is_none() {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= v_call | s_call;
                            custom_steps_is_async = true;
                            let ident = format!("__pyris_sc___PYRIS_MW_{post_local_counter}");
                            post_local_counter += 1;
                            custom_steps.push(CustomMwStep::LocalConst {
                                ident: ident.clone(),
                                expr: format!(
                                    "await __pyris_sign_cookie({final_name:?}, {v_js}, {s_js}, {attrs_suffix:?})"
                                ),
                            });
                            pre_dyn.push(("set-cookie".to_string(), ident, true));
                            continue;
                        }
                    }
                    let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                        &es.expression,
                        c_name,
                        &local_renames,
                        true,
                        Some(official),
                        &wrapped,
                    )?;
                    if (used_await || used_call) && custom_steps_first_async_idx.is_none() {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                Expression::CallExpression(call) => {
                    if !seen_next {
                        if let Some(parsed) = super::inliner_cookie::parse_cookie_mutation_call(
                            call, c_name, official,
                        ) {
                            let val_js = match parsed.ok()? {
                                super::inliner_cookie::ParsedCookieCall::Static(cookie) => {
                                    format!("{cookie:?}")
                                }
                                super::inliner_cookie::ParsedCookieCall::Dynamic {
                                    final_name,
                                    val_expr,
                                    attrs_suffix,
                                } => {
                                    let (rewritten, used_call, used_await) =
                                        super::inliner::rewrite_safe_ctx_expr(
                                            val_expr,
                                            c_name,
                                            &local_renames,
                                            is_async_fn,
                                            Some(official),
                                            &wrapped,
                                        )?;
                                    if (used_await || (is_async_fn && used_call))
                                        && custom_steps_first_async_idx.is_none()
                                    {
                                        custom_steps_first_async_idx = Some(custom_steps.len());
                                    }
                                    custom_steps_has_user_call |= used_call;
                                    custom_steps_is_async |= used_await;
                                    format!(
                                        "{final_name:?} + \"=\" + encodeURIComponent({rewritten}) + {attrs_suffix:?}"
                                    )
                                }
                            };
                            pre_dyn.push(("set-cookie".to_string(), val_js, true));
                            continue;
                        }
                    }
                    let Expression::StaticMemberExpression(mem) = &call.callee else {
                        return None;
                    };
                    let Expression::Identifier(obj) = &mem.object else {
                        return None;
                    };
                    if obj.name.as_str() != c_name
                        || !(call.arguments.len() == 2
                            || (call.arguments.len() == 3
                                && mem.property.name.as_str() == "header"))
                    {
                        return None;
                    }
                    match mem.property.name.as_str() {
                        "header" => {
                            let append = if call.arguments.len() == 3 {
                                parse_header_append_arg(&call.arguments[2])?
                            } else {
                                false
                            };
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key_str = k.value.as_str()?.to_string();
                            let low_key = key_str.to_ascii_lowercase();
                            if let Some(Expression::StringLiteral(v)) =
                                call.arguments[1].as_expression()
                            {
                                let val_str = v.value.as_str()?.to_string();
                                if seen_next {
                                    if append {
                                        return None;
                                    }
                                    post.push((key_str, val_str));
                                } else if append {
                                    if low_key != "set-cookie" {
                                        if let Some(pos) = pre
                                            .iter()
                                            .rposition(|(pk, _)| pk.eq_ignore_ascii_case(&low_key))
                                        {
                                            let prev_val = pre[pos].1.clone();
                                            pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                                            pre_dyn.push((low_key.clone(), format!("{prev_val:?}"), false));
                                        }
                                    }
                                    pre_dyn.push((low_key, format!("{val_str:?}"), true));
                                } else {
                                    if low_key != "set-cookie" {
                                        pre_dyn.retain(|(dk, _, _)| dk != &low_key);
                                    }
                                    pre.push((key_str, val_str));
                                }
                            } else if !seen_next {
                                let val_expr = call.arguments[1].as_expression()?;
                                let (rewritten, used_call, used_await) =
                                    super::inliner::rewrite_safe_ctx_expr(
                                        val_expr,
                                        c_name,
                                        &local_renames,
                                        is_async_fn,
                                        Some(official),
                                        &wrapped,
                                    )?;
                                if (used_await || (is_async_fn && used_call))
                                    && custom_steps_first_async_idx.is_none()
                                {
                                    custom_steps_first_async_idx = Some(custom_steps.len());
                                }
                                custom_steps_has_user_call |= used_call;
                                custom_steps_is_async |= used_await;
                                if append {
                                    if low_key != "set-cookie" {
                                        if let Some(pos) = pre
                                            .iter()
                                            .rposition(|(pk, _)| pk.eq_ignore_ascii_case(&low_key))
                                        {
                                            let prev_val = pre[pos].1.clone();
                                            pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                                            pre_dyn.push((low_key.clone(), format!("{prev_val:?}"), false));
                                        }
                                    }
                                    pre_dyn.push((low_key, rewritten, true));
                                } else {
                                    if low_key != "set-cookie" {
                                        pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                                        pre_dyn.retain(|(dk, _, _)| dk != &low_key);
                                    }
                                    let is_sc = low_key == "set-cookie";
                                    pre_dyn.push((low_key, rewritten, is_sc));
                                }
                            } else {
                                return None;
                            }
                        }
                        // Round 23 & 26: Zero-Context `c.set("key", <safe_expr>)` before `await next()`
                        "set" if !seen_next => {
                            let Some(Expression::StringLiteral(k)) =
                                call.arguments[0].as_expression()
                            else {
                                return None;
                            };
                            let key = k.value.as_str()?;
                            if key.is_empty() {
                                return None;
                            }
                            let val_expr = call.arguments[1].as_expression()?;
                            let (rewritten, used_call, used_await) =
                                super::inliner::rewrite_safe_ctx_expr(
                                    val_expr,
                                    c_name,
                                    &local_renames,
                                    is_async_fn,
                                    Some(official),
                                    &wrapped,
                                )?;
                            if (used_await || (is_async_fn && used_call))
                                && custom_steps_first_async_idx.is_none()
                            {
                                custom_steps_first_async_idx = Some(custom_steps.len());
                            }
                            custom_steps_has_user_call |= used_call;
                            custom_steps_is_async |= used_await;
                            custom_steps.push(CustomMwStep::SetVar {
                                key: key.to_string(),
                                expr: rewritten,
                            });
                        }
                        _ => return None,
                    }
                }
                Expression::AssignmentExpression(_) | Expression::UpdateExpression(_)
                    if !seen_next =>
                {
                    let (rewritten, used_call, used_await) = rewrite_mutable_local_mutation(
                        &es.expression,
                        false,
                        c_name,
                        &local_renames,
                        &mutable_locals,
                        is_async_fn,
                        official,
                        &wrapped,
                    )?;
                    if (used_await || (is_async_fn && used_call))
                        && custom_steps_first_async_idx.is_none()
                    {
                        custom_steps_first_async_idx = Some(custom_steps.len());
                    }
                    custom_steps_has_user_call |= used_call;
                    custom_steps_is_async |= used_await;
                    custom_steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                _ => return None,
            },
            _ => return None,
        }
    }

    if !seen_next {
        return None;
    }
    Some(StaticHeaderMw {
        pre,
        pre_dyn,
        post,
        custom_steps,
        custom_steps_has_user_call,
        custom_steps_is_async,
        custom_steps_first_async_idx: if custom_steps_is_async {
            custom_steps_first_async_idx
        } else {
            None
        },
        custom_post_steps,
        custom_post_has_user_call,
        custom_post_is_async,
        ..Default::default()
    })
}

/// Parse the optional 3rd argument of `c.header(key, value, opts)` (`{ append?: boolean }`).
/// Accepts `{ append: true }`, `{ append: false }`, or `{}`. Rejects spreads, unknown keys,
/// or non-boolean literal values so runtime semantics stay sound.
pub(super) fn parse_header_append_arg(arg: &oxc_ast::ast::Argument<'_>) -> Option<bool> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let expr = arg.as_expression()?;
    let Expression::ObjectExpression(obj) = expr else {
        return None;
    };
    let mut append = false;
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        if p.shorthand {
            return None;
        }
        let key_name = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StringLiteral(s) => s.value.as_str()?,
            _ => return None,
        };
        if key_name != "append" {
            return None;
        }
        let Expression::BooleanLiteral(b) = &p.value else {
            return None;
        };
        append = b.value;
    }
    Some(append)
}

pub(super) fn fuse_static_mws_headers(
    mws: &[StaticHeaderMw],
    default_ct: Option<&str>,
) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if let Some(ct) = default_ct {
        headers
            .entry("content-type".to_string())
            .or_insert_with(|| ct.to_string());
    }
    for mw in mws.iter().rev() {
        for (k, v) in &mw.post {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &mw.post_delete {
            headers.remove(&k.to_ascii_lowercase());
        }
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_static_header_mw_rejects_multi_stmt_and_malformed_snippets() {
        let mut official = OfficialMwBindings::default();
        official.powered_by.insert("poweredBy".to_string());

        let valid = extract_static_header_middleware("poweredBy()", &official)
            .expect("valid poweredBy() must fuse");
        assert_eq!(
            valid.post,
            vec![("x-powered-by".to_string(), "Hono".to_string())]
        );

        // Two top-level statements with zero parse diagnostics (`body.len() == 2`) must return None.
        assert!(
            extract_static_header_middleware("poweredBy()); (extra", &official).is_none(),
            "multi-statement snippet must be rejected"
        );
        // Syntax error with non-empty diagnostics must also return None.
        assert!(
            extract_static_header_middleware("poweredBy(", &official).is_none(),
            "syntax-error snippet must be rejected"
        );
    }

    #[test]
    fn extract_static_header_mw_function_expression_arity_and_post_receiver_guard() {
        let official = OfficialMwBindings::default();

        // Valid 2-param non-generator FunctionExpression must fuse.
        let valid_fn = extract_static_header_middleware(
            r#"async function (c, next) { c.header("X-Fn", "1"); await next(); }"#,
            &official,
        )
        .expect("2-param FunctionExpression must fuse");
        assert_eq!(valid_fn.pre, vec![("X-Fn".to_string(), "1".to_string())]);

        // 1-param non-generator FunctionExpression and generator FunctionExpression must be rejected.
        assert!(
            extract_static_header_middleware(
                r#"async function (c) { c.header("X-Fn", "1"); }"#,
                &official,
            )
            .is_none(),
            "1-param FunctionExpression must not fuse"
        );
        assert!(
            extract_static_header_middleware(
                r#"async function* (c, next) { c.header("X-Fn", "1"); await next(); }"#,
                &official,
            )
            .is_none(),
            "generator FunctionExpression must not fuse"
        );

        // Post-next `other.header("K", "V")` on a non-context receiver must never fold into `post`.
        if let Some(mw) = extract_static_header_middleware(
            r#"async (c, next) => { await next(); other.header("X-Other", "val"); }"#,
            &official,
        ) {
            assert!(
                mw.post.is_empty(),
                "non-context receiver other.header(...) must not fold into static post headers: {:?}",
                mw.post
            );
        }
    }
}


