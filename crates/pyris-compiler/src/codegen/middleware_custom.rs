//! Custom post-`next()` middleware statement extraction and `hono/validator` callback parsing.

use super::middleware_fusion::{
    CustomMwStep, CustomPostStep, HonoValidatorGuard, OfficialMwBindings, StaticHeaderMw,
};
use super::middleware_patterns::rewrite_custom_binding_pattern;

pub(super) fn expr_mentions_ident(expr: &oxc_ast::ast::Expression<'_>, target: &str) -> bool {
    use oxc_ast::ast::Expression;
    match expr {
        Expression::Identifier(id) => id.name.as_str() == target,
        Expression::ParenthesizedExpression(p) => expr_mentions_ident(&p.expression, target),
        Expression::AwaitExpression(a) => expr_mentions_ident(&a.argument, target),
        Expression::CallExpression(c) => {
            expr_mentions_ident(&c.callee, target)
                || c.arguments
                    .iter()
                    .any(|a| a.as_expression().is_some_and(|e| expr_mentions_ident(e, target)))
        }
        Expression::StaticMemberExpression(m) => expr_mentions_ident(&m.object, target),
        Expression::ComputedMemberExpression(m) => {
            expr_mentions_ident(&m.object, target) || expr_mentions_ident(&m.expression, target)
        }
        Expression::UnaryExpression(u) => expr_mentions_ident(&u.argument, target),
        Expression::BinaryExpression(b) => {
            expr_mentions_ident(&b.left, target) || expr_mentions_ident(&b.right, target)
        }
        Expression::LogicalExpression(l) => {
            expr_mentions_ident(&l.left, target) || expr_mentions_ident(&l.right, target)
        }
        Expression::ConditionalExpression(c) => {
            expr_mentions_ident(&c.test, target)
                || expr_mentions_ident(&c.consequent, target)
                || expr_mentions_ident(&c.alternate, target)
        }
        Expression::AssignmentExpression(a) => expr_mentions_ident(&a.right, target),
        _ => false,
    }
}

/// Rewrites an assignment (`x = rhs`, `x += rhs`, ...) or update (`x++`, `--x`)
/// targeting a middleware-local mutable `let` variable into alpha-renamed JS.
#[allow(clippy::too_many_arguments)]
pub(super) fn rewrite_mutable_local_mutation(
    expr: &oxc_ast::ast::Expression<'_>,
    is_post: bool,
    c_name: &str,
    local_renames: &[(String, String)],
    mutable_locals: &[String],
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<(String, bool, bool)> {
    use oxc_ast::ast::{AssignmentTarget, Expression, SimpleAssignmentTarget};
    match expr {
        Expression::AssignmentExpression(assign) => {
            let AssignmentTarget::AssignmentTargetIdentifier(id) = &assign.left else {
                return None;
            };
            let orig = id.name.as_str();
            if !mutable_locals.iter().any(|m| m == orig) {
                return None;
            }
            let (_, renamed) = local_renames.iter().rev().find(|(k, _)| k == orig)?;
            let (rhs, used_call, used_await) = if is_post {
                super::inliner::rewrite_safe_post_ctx_expr(
                    &assign.right,
                    c_name,
                    local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?
            } else {
                super::inliner::rewrite_safe_ctx_expr(
                    &assign.right,
                    c_name,
                    local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?
            };
            Some((
                format!("{renamed} {} {rhs}", assign.operator.as_str()),
                used_call,
                used_await,
            ))
        }
        Expression::UpdateExpression(upd) => {
            let SimpleAssignmentTarget::AssignmentTargetIdentifier(id) = &upd.argument else {
                return None;
            };
            let orig = id.name.as_str();
            if !mutable_locals.iter().any(|m| m == orig) {
                return None;
            }
            let (_, renamed) = local_renames.iter().rev().find(|(k, _)| k == orig)?;
            let js = if upd.prefix {
                format!("{}{renamed}", upd.operator.as_str())
            } else {
                format!("{renamed}{}", upd.operator.as_str())
            };
            Some((js, false, false))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_post_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    local_renames: &mut Vec<(String, String)>,
    mutable_locals: &mut Vec<String>,
    post_local_counter: &mut usize,
    out_steps: &mut Vec<CustomPostStep>,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<()> {
    use oxc_ast::ast::{
        BindingPattern, Expression, ObjectPropertyKind, PropertyKey, Statement,
        VariableDeclarationKind,
    };
    match stmt {
        Statement::VariableDeclaration(vd) => {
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
                if orig == c_name || orig == next_name {
                    return None;
                }
                let n = *post_local_counter;
                *post_local_counter += 1;
                let renamed = format!("__PYRIS_MW_p{n}_{orig}");
                if vd.kind == VariableDeclarationKind::Const {
                    let init_expr = decl.init.as_ref()?;
                    if expr_mentions_ident(init_expr, next_name) {
                        return None;
                    }
                    let (rewritten, used_call, used_await) =
                        super::inliner::rewrite_safe_post_ctx_expr(
                            init_expr,
                            c_name,
                            local_renames,
                            is_async_fn,
                            Some(official),
                            wrapped,
                        )?;
                    *has_user_call |= used_call;
                    *is_async |= used_await;
                    mutable_locals.retain(|m| m != orig);
                    local_renames.push((orig.to_string(), renamed.clone()));
                    out_steps.push(CustomPostStep::LocalConst {
                        ident: renamed,
                        expr: rewritten,
                    });
                } else {
                    let stmt_js = if let Some(init_expr) = decl.init.as_ref() {
                        if expr_mentions_ident(init_expr, next_name) {
                            return None;
                        }
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_post_ctx_expr(
                                init_expr,
                                c_name,
                                local_renames,
                                is_async_fn,
                                Some(official),
                                wrapped,
                            )?;
                        *has_user_call |= used_call;
                        *is_async |= used_await;
                        format!("let {renamed} = {rewritten};")
                    } else {
                        format!("let {renamed};")
                    };
                    if !mutable_locals.iter().any(|m| m == orig) {
                        mutable_locals.push(orig.to_string());
                    }
                    local_renames.push((orig.to_string(), renamed));
                    out_steps.push(CustomPostStep::Stmt(stmt_js));
                }
                return Some(());
            }
            let init_expr = decl.init.as_ref()?;
            if expr_mentions_ident(init_expr, next_name) {
                return None;
            }
            let (rewritten, used_call, used_await) =
                if let Some(c_var_obj) = super::inliner_ctx::try_rewrite_c_var_object_destruct_init(
                    &decl.id,
                    init_expr,
                    c_name,
                    &[],
                    true,
                ) {
                    (c_var_obj, false, false)
                } else {
                    super::inliner::rewrite_safe_post_ctx_expr(
                        init_expr,
                        c_name,
                        local_renames,
                        is_async_fn,
                        Some(official),
                        wrapped,
                    )?
                };
            *has_user_call |= used_call;
            *is_async |= used_await;
            let (pat_js, new_bindings) = rewrite_custom_binding_pattern(
                &decl.id,
                true,
                "p",
                false,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                local_renames,
                Some(post_local_counter),
                has_user_call,
                is_async,
            )?;
            for (orig, renamed) in new_bindings {
                if vd.kind == VariableDeclarationKind::Let {
                    if !mutable_locals.iter().any(|m| m == &orig) {
                        mutable_locals.push(orig.clone());
                    }
                } else {
                    mutable_locals.retain(|m| m != &orig);
                }
                local_renames.push((orig, renamed));
            }
            let kw = if vd.kind == VariableDeclarationKind::Const {
                "const"
            } else {
                "let"
            };
            out_steps.push(CustomPostStep::Stmt(format!("{kw} {pat_js} = {rewritten};")));
            Some(())
        }
        Statement::IfStatement(ifs) => {
            if expr_mentions_ident(&ifs.test, next_name) {
                return None;
            }
            let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_post_ctx_expr(
                &ifs.test,
                c_name,
                local_renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?;
            *has_user_call |= cond_call;
            *is_async |= cond_await;

            let mut then_steps = Vec::new();
            let mut then_renames = local_renames.clone();
            let mut then_mutable = mutable_locals.clone();
            match &ifs.consequent {
                Statement::BlockStatement(blk) => {
                    for s in &blk.body {
                        parse_custom_post_stmt(
                            s,
                            in_loop,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            wrapped,
                            &mut then_renames,
                            &mut then_mutable,
                            post_local_counter,
                            &mut then_steps,
                            has_user_call,
                            is_async,
                        )?;
                    }
                }
                other => {
                    parse_custom_post_stmt(
                        other,
                        in_loop,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        wrapped,
                        &mut then_renames,
                        &mut then_mutable,
                        post_local_counter,
                        &mut then_steps,
                        has_user_call,
                        is_async,
                    )?;
                }
            }

            let mut else_steps = Vec::new();
            if let Some(alt) = &ifs.alternate {
                let mut else_renames = local_renames.clone();
                let mut else_mutable = mutable_locals.clone();
                match alt {
                    Statement::BlockStatement(blk) => {
                        for s in &blk.body {
                            parse_custom_post_stmt(
                                s,
                                in_loop,
                                c_name,
                                next_name,
                                is_async_fn,
                                official,
                                wrapped,
                                &mut else_renames,
                                &mut else_mutable,
                                post_local_counter,
                                &mut else_steps,
                                has_user_call,
                                is_async,
                            )?;
                        }
                    }
                    other => {
                        parse_custom_post_stmt(
                            other,
                            in_loop,
                            c_name,
                            next_name,
                            is_async_fn,
                            official,
                            wrapped,
                            &mut else_renames,
                            &mut else_mutable,
                            post_local_counter,
                            &mut else_steps,
                            has_user_call,
                            is_async,
                        )?;
                    }
                }
            }
            out_steps.push(CustomPostStep::If {
                cond: cond_js,
                then_steps,
                else_steps,
            });
            Some(())
        }
        Statement::ExpressionStatement(es) => {
            if expr_mentions_ident(&es.expression, next_name) {
                return None;
            }
            if is_async_fn {
                if let Expression::AwaitExpression(aw) = &es.expression {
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
                            let (v_js, v_call, _) = super::inliner::rewrite_safe_post_ctx_expr(
                                val_expr,
                                c_name,
                                local_renames,
                                true,
                                Some(official),
                                wrapped,
                            )?;
                            let (s_js, s_call, _) = super::inliner::rewrite_safe_post_ctx_expr(
                                sec_expr,
                                c_name,
                                local_renames,
                                true,
                                Some(official),
                                wrapped,
                            )?;
                            *has_user_call |= v_call | s_call;
                            *is_async = true;
                            out_steps.push(CustomPostStep::SetHeader {
                                key_expr: "\"Set-Cookie\"".to_string(),
                                val_expr: format!(
                                    "await __pyris_sign_cookie({final_name:?}, {v_js}, {s_js}, {attrs_suffix:?})"
                                ),
                                append: true,
                            });
                            return Some(());
                        }
                    }
                }
            }
            if let Expression::CallExpression(call) = &es.expression {
                if let Some(parsed) =
                    super::inliner_cookie::parse_cookie_mutation_call(call, c_name, official)
                {
                    let val_expr = match parsed.ok()? {
                        super::inliner_cookie::ParsedCookieCall::Static(cookie) => {
                            format!("{cookie:?}")
                        }
                        super::inliner_cookie::ParsedCookieCall::Dynamic {
                            final_name,
                            val_expr,
                            attrs_suffix,
                        } => {
                            let (v_js, v_call, v_await) =
                                super::inliner::rewrite_safe_post_ctx_expr(
                                    val_expr,
                                    c_name,
                                    local_renames,
                                    is_async_fn,
                                    Some(official),
                                    wrapped,
                                )?;
                            *has_user_call |= v_call;
                            *is_async |= v_await;
                            format!(
                                "{final_name:?} + \"=\" + encodeURIComponent({v_js}) + {attrs_suffix:?}"
                            )
                        }
                    };
                    out_steps.push(CustomPostStep::SetHeader {
                        key_expr: "\"Set-Cookie\"".to_string(),
                        val_expr,
                        append: true,
                    });
                    return Some(());
                }
                if let Expression::StaticMemberExpression(mem) = &call.callee {
                    if matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                    {
                        if mem.property.name.as_str() != "header"
                            || !(2..=3).contains(&call.arguments.len())
                        {
                            return None;
                        }
                        let mut append = false;
                        if let Some(arg2) = call.arguments.get(2) {
                            let Expression::ObjectExpression(obj) = arg2.as_expression()? else {
                                return None;
                            };
                            for prop in &obj.properties {
                                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                                    return None;
                                };
                                let k = match &p.key {
                                    PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                                    PropertyKey::StaticStringLiteral(s)
                                    | PropertyKey::StringLiteral(s) => s.value.as_str()?,
                                    _ => return None,
                                };
                                if k != "append" {
                                    return None;
                                }
                                let Expression::BooleanLiteral(b) = &p.value else {
                                    return None;
                                };
                                append = b.value;
                            }
                        }
                        let (k_js, k_call, k_await) = super::inliner::rewrite_safe_post_ctx_expr(
                            call.arguments[0].as_expression()?,
                            c_name,
                            local_renames,
                            is_async_fn,
                            Some(official),
                            wrapped,
                        )?;
                        let (v_js, v_call, v_await) = super::inliner::rewrite_safe_post_ctx_expr(
                            call.arguments[1].as_expression()?,
                            c_name,
                            local_renames,
                            is_async_fn,
                            Some(official),
                            wrapped,
                        )?;
                        *has_user_call |= k_call | v_call;
                        *is_async |= k_await | v_await;
                        out_steps.push(CustomPostStep::SetHeader {
                            key_expr: k_js,
                            val_expr: v_js,
                            append,
                        });
                        return Some(());
                    }
                    if let Expression::StaticMemberExpression(hdr_mem) = &mem.object {
                        if hdr_mem.property.name.as_str() == "headers" {
                            if let Expression::StaticMemberExpression(res_mem) = &hdr_mem.object {
                                if res_mem.property.name.as_str() == "res"
                                    && matches!(&res_mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                                {
                                    let method = mem.property.name.as_str();
                                    if matches!(method, "set" | "append")
                                        && call.arguments.len() == 2
                                    {
                                        let (k_js, k_call, k_await) =
                                            super::inliner::rewrite_safe_post_ctx_expr(
                                                call.arguments[0].as_expression()?,
                                                c_name,
                                                local_renames,
                                                is_async_fn,
                                                Some(official),
                                                wrapped,
                                            )?;
                                        let val_arg = call.arguments[1].as_expression()?;
                                        let (raw_v_js, v_call, v_await) =
                                            super::inliner::rewrite_safe_post_ctx_expr(
                                                val_arg,
                                                c_name,
                                                local_renames,
                                                is_async_fn,
                                                Some(official),
                                                wrapped,
                                            )?;
                                        // Fetch Headers.set/append stringify `undefined` to `"undefined"`,
                                        // whereas `__pyris_res_hdr` deletes when `v === void 0`.
                                        let v_js = if matches!(
                                            val_arg,
                                            Expression::StringLiteral(_)
                                                | Expression::TemplateLiteral(_)
                                        ) {
                                            raw_v_js
                                        } else {
                                            format!("String({raw_v_js})")
                                        };
                                        *has_user_call |= k_call | v_call;
                                        *is_async |= k_await | v_await;
                                        out_steps.push(CustomPostStep::SetHeader {
                                            key_expr: k_js,
                                            val_expr: v_js,
                                            append: method == "append",
                                        });
                                        return Some(());
                                    }
                                    if method == "delete" && call.arguments.len() == 1 {
                                        let (k_js, k_call, k_await) =
                                            super::inliner::rewrite_safe_post_ctx_expr(
                                                call.arguments[0].as_expression()?,
                                                c_name,
                                                local_renames,
                                                is_async_fn,
                                                Some(official),
                                                wrapped,
                                            )?;
                                        *has_user_call |= k_call;
                                        *is_async |= k_await;
                                        out_steps.push(CustomPostStep::SetHeader {
                                            key_expr: k_js,
                                            val_expr: "void 0".to_string(),
                                            append: false,
                                        });
                                        return Some(());
                                    }
                                    return None;
                                }
                            }
                        }
                    }
                }
            }
            if let Expression::AssignmentExpression(assign) = &es.expression {
                if assign.operator == oxc_ast::ast::AssignmentOperator::Assign {
                    if let oxc_ast::ast::AssignmentTarget::StaticMemberExpression(mem) =
                        &assign.left
                    {
                        if mem.property.name.as_str() == "res"
                            && matches!(&mem.object, Expression::Identifier(id) if id.name.as_str() == c_name)
                        {
                            let (rhs_js, rhs_call, rhs_await) =
                                super::inliner::rewrite_safe_post_ctx_expr(
                                    &assign.right,
                                    c_name,
                                    local_renames,
                                    is_async_fn,
                                    Some(official),
                                    wrapped,
                                )?;
                            *has_user_call |= rhs_call || true;
                            *is_async |= rhs_await;
                            out_steps.push(CustomPostStep::Stmt(format!(
                                "__PYRIS_POST_RES__ = __pyris_set_res(__PYRIS_POST_RES__, {rhs_js});"
                            )));
                            return Some(());
                        }
                    }
                }
            }
            if let Some((rewritten, used_call, used_await)) = rewrite_mutable_local_mutation(
                &es.expression,
                true,
                c_name,
                local_renames,
                mutable_locals,
                is_async_fn,
                official,
                wrapped,
            ) {
                *has_user_call |= used_call;
                *is_async |= used_await;
                out_steps.push(CustomPostStep::Stmt(format!("{rewritten};")));
                return Some(());
            }
            let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_post_ctx_expr(
                &es.expression,
                c_name,
                local_renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?;
            *has_user_call |= used_call;
            *is_async |= used_await;
            out_steps.push(CustomPostStep::Stmt(format!("{rewritten};")));
            Some(())
        }
        Statement::TryStatement(ts) => parse_custom_post_try_stmt(
            ts,
            false,
            in_loop,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            local_renames,
            mutable_locals,
            post_local_counter,
            out_steps,
            has_user_call,
            is_async,
        ),
        Statement::SwitchStatement(sw) => parse_custom_post_switch_stmt(
            sw,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            local_renames,
            mutable_locals,
            post_local_counter,
            out_steps,
            has_user_call,
            is_async,
        ),
        Statement::ForStatement(_)
        | Statement::ForOfStatement(_)
        | Statement::ForInStatement(_)
        | Statement::WhileStatement(_)
        | Statement::DoWhileStatement(_) => parse_custom_post_loop_stmt(
            stmt,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            local_renames,
            mutable_locals,
            post_local_counter,
            out_steps,
            has_user_call,
            is_async,
        ),
        Statement::BreakStatement(b) if in_loop && b.label.is_none() => {
            out_steps.push(CustomPostStep::Stmt("break;".to_string()));
            Some(())
        }
        Statement::ContinueStatement(c) if in_loop && c.label.is_none() => {
            out_steps.push(CustomPostStep::Stmt("continue;".to_string()));
            Some(())
        }
        _ => None,
    }
}

/// Returns true iff `stmt` is an exact `await <next_name>();` expression statement.
pub(super) fn is_await_next_stmt(stmt: &oxc_ast::ast::Statement<'_>, next_name: &str) -> bool {
    use oxc_ast::ast::{Expression, Statement};
    let Statement::ExpressionStatement(es) = stmt else {
        return false;
    };
    let Expression::AwaitExpression(aw) = &es.expression else {
        return false;
    };
    let Expression::CallExpression(call) = &aw.argument else {
        return false;
    };
    matches!(&call.callee, Expression::Identifier(id) if id.name.as_str() == next_name)
        && call.arguments.is_empty()
}

/// Parses a `try { ... } [catch [(param)] { ... }] [finally { ... }]` statement in a custom
/// middleware — either wrapping `await next()` as the first statement of `try`
/// (`skip_first_try_stmt = true`) or appearing after `await next()` (`skip_first_try_stmt = false`).
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_post_try_stmt(
    ts: &oxc_ast::ast::TryStatement<'_>,
    skip_first_try_stmt: bool,
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    local_renames: &[(String, String)],
    mutable_locals: &[String],
    post_local_counter: &mut usize,
    out_steps: &mut Vec<CustomPostStep>,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<()> {
    use oxc_ast::ast::BindingPattern;
    let start_idx = usize::from(skip_first_try_stmt);
    let mut try_steps = Vec::new();
    let mut try_renames = local_renames.to_vec();
    let mut try_mutable = mutable_locals.to_vec();
    for s in ts.block.body.iter().skip(start_idx) {
        parse_custom_post_stmt(
            s,
            in_loop,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            &mut try_renames,
            &mut try_mutable,
            post_local_counter,
            &mut try_steps,
            has_user_call,
            is_async,
        )?;
    }

    let catch_clause = if let Some(handler) = &ts.handler {
        if skip_first_try_stmt {
            let catch_src =
                &wrapped[handler.body.span.start as usize..handler.body.span.end as usize];
            if catch_src.contains(".finalized") || catch_src.contains(".error") {
                return None;
            }
        }
        let mut catch_renames = local_renames.to_vec();
        let mut catch_mutable = mutable_locals.to_vec();
        let param_ident = if let Some(cp) = &handler.param {
            let BindingPattern::BindingIdentifier(id) = &cp.pattern else {
                return None;
            };
            let orig = id.name.as_str();
            if orig == c_name || orig == next_name {
                return None;
            }
            let n = *post_local_counter;
            *post_local_counter += 1;
            let renamed = format!("__PYRIS_MW_p{n}_{orig}");
            catch_renames.push((orig.to_string(), renamed.clone()));
            Some(renamed)
        } else {
            None
        };
        let mut catch_steps = Vec::new();
        for s in &handler.body.body {
            parse_custom_post_stmt(
                s,
                in_loop,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                &mut catch_renames,
                &mut catch_mutable,
                post_local_counter,
                &mut catch_steps,
                has_user_call,
                is_async,
            )?;
        }
        Some((param_ident, catch_steps))
    } else {
        None
    };

    let mut finally_steps = Vec::new();
    if let Some(fin) = &ts.finalizer {
        let mut fin_renames = local_renames.to_vec();
        let mut fin_mutable = mutable_locals.to_vec();
        for s in &fin.body {
            parse_custom_post_stmt(
                s,
                in_loop,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                &mut fin_renames,
                &mut fin_mutable,
                post_local_counter,
                &mut finally_steps,
                has_user_call,
                is_async,
            )?;
        }
    }

    out_steps.push(CustomPostStep::Try {
        try_steps,
        catch_clause,
        finally_steps,
    });
    Some(())
}

pub(super) use super::middleware_custom_ctrl::{
    PreCondHeaders, parse_custom_post_loop_stmt, parse_custom_post_switch_stmt,
    parse_custom_pre_if_stmt, parse_custom_pre_loop_stmt, parse_custom_pre_switch_stmt,
    parse_custom_pre_try_stmt,
};

fn expr_cannot_be_response(e: &oxc_ast::ast::Expression<'_>, value_name: Option<&str>) -> bool {
    use oxc_ast::ast::Expression;
    match e {
        Expression::ParenthesizedExpression(p) => expr_cannot_be_response(&p.expression, value_name),
        Expression::ObjectExpression(_)
        | Expression::ArrayExpression(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral(_)
        | Expression::TemplateLiteral(_) => true,
        Expression::Identifier(id) => value_name.is_some_and(|v| v == id.name.as_str()),
        _ => false,
    }
}

fn is_direct_response_expr(e: &oxc_ast::ast::Expression<'_>, c_name: &str) -> bool {
    use oxc_ast::ast::Expression;
    match e {
        Expression::ParenthesizedExpression(p) => is_direct_response_expr(&p.expression, c_name),
        Expression::NewExpression(ne) => {
            matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = &call.callee {
                if let Expression::Identifier(obj) = &mem.object {
                    return !c_name.is_empty()
                        && obj.name.as_str() == c_name
                        && matches!(
                            mem.property.name.as_str(),
                            "json" | "text" | "html" | "redirect" | "body" | "notFound"
                        );
                }
            }
            false
        }
        _ => false,
    }
}

pub(super) fn parse_hono_validator_fn(
    target: &str,
    fn_expr: &oxc_ast::ast::Expression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<HonoValidatorGuard> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement, VariableDeclarationKind};

    let (is_async_fn, params, arrow_expr_opt, func_body_opt) = match fn_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if let Some(expr) = arrow.body.as_expression() {
                (arrow.r#async, &arrow.params, Some(expr), None)
            } else if let ArrowFunctionBody::FunctionBody(body) = &arrow.body {
                (arrow.r#async, &arrow.params, None, Some(body.as_ref()))
            } else {
                return None;
            }
        }
        Expression::FunctionExpression(func) => {
            let body = func.body.as_ref()?;
            (func.r#async, &func.params, None, Some(body.as_ref()))
        }
        _ => return None,
    };

    if params.rest.is_some() || params.items.len() > 2 {
        return None;
    }
    let value_name = match params.items.first() {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            Some(id.name.as_str())
        }
        None => None,
    };
    let c_name = match params.items.get(1) {
        Some(p) => {
            let BindingPattern::BindingIdentifier(id) = &p.pattern else {
                return None;
            };
            id.name.as_str()
        }
        None => "",
    };
    if let Some(vn) = value_name {
        if vn == c_name {
            return None;
        }
    }

    let mut local_renames: Vec<(String, String)> = Vec::new();
    let value_ident = value_name.map(|vn| {
        let renamed = format!("__PYRIS_MW_{vn}");
        local_renames.push((vn.to_string(), renamed.clone()));
        renamed
    });

    if let Some(expr) = arrow_expr_opt {
        if is_direct_response_expr(expr, c_name) {
            return None;
        }
        let may_return_response = !expr_cannot_be_response(expr, value_name);
        let (return_expr, has_user_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
            expr,
            c_name,
            &local_renames,
            is_async_fn,
            Some(official),
            wrapped,
        )?;
        return Some(HonoValidatorGuard {
            target: target.to_string(),
            value_ident,
            steps: Vec::new(),
            return_expr,
            may_return_response,
            is_async: used_await,
            has_user_call,
        });
    }

    let body = func_body_opt?;
    let (last_stmt, prefix_stmts) = body.statements.split_last()?;
    let Statement::ReturnStatement(ret) = last_stmt else {
        return None;
    };
    let ret_arg = ret.argument.as_ref()?;
    if is_direct_response_expr(ret_arg, c_name) {
        return None;
    }

    let mut steps = Vec::new();
    let mut has_user_call = false;
    let mut is_async = false;

    for s in prefix_stmts {
        match s {
            Statement::VariableDeclaration(vd) => {
                if vd.kind != VariableDeclarationKind::Const || vd.declarations.len() != 1 {
                    return None;
                }
                let decl = &vd.declarations[0];
                let BindingPattern::BindingIdentifier(id) = &decl.id else {
                    return None;
                };
                let orig = id.name.as_str();
                if orig == c_name || local_renames.iter().any(|(k, _)| k == orig) {
                    return None;
                }
                let init_expr = decl.init.as_ref()?;
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    init_expr,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await;
                if value_ident.as_deref() == Some(rewritten.as_str())
                    || local_renames.iter().any(|(_, v)| v == &rewritten)
                {
                    local_renames.push((orig.to_string(), rewritten));
                    continue;
                }
                let renamed = format!("__PYRIS_MW_{orig}");
                local_renames.push((orig.to_string(), renamed.clone()));
                steps.push(CustomMwStep::LocalConst {
                    ident: renamed,
                    expr: rewritten,
                });
            }
            Statement::IfStatement(ifs) => {
                if ifs.alternate.is_some() {
                    return None;
                }
                let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
                    &ifs.test,
                    c_name,
                    &local_renames,
                    is_async_fn,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= cond_call;
                is_async |= cond_await;
                let inner_stmt = match &ifs.consequent {
                    Statement::BlockStatement(blk) if blk.body.len() == 1 => &blk.body[0],
                    other => other,
                };
                let (guard_res, res_call, is_throw) = super::inliner::parse_mw_guard_response(
                    inner_stmt,
                    c_name,
                    &local_renames,
                    Vec::new(),
                    Vec::new(),
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= res_call;
                steps.push(CustomMwStep::Guard {
                    cond: cond_js,
                    res: guard_res,
                    is_throw,
                });
            }
            Statement::ExpressionStatement(es) => {
                if !is_async_fn || !matches!(&es.expression, Expression::AwaitExpression(_)) {
                    return None;
                }
                let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                    &es.expression,
                    c_name,
                    &local_renames,
                    true,
                    Some(official),
                    wrapped,
                )?;
                has_user_call |= used_call;
                is_async |= used_await;
                steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
            }
            _ => return None,
        }
    }

    let may_return_response = !expr_cannot_be_response(ret_arg, value_name);
    let (return_expr, ret_call, ret_await) = super::inliner::rewrite_safe_ctx_expr(
        ret_arg,
        c_name,
        &local_renames,
        is_async_fn,
        Some(official),
        wrapped,
    )?;
    has_user_call |= ret_call;
    is_async |= ret_await;

    Some(HonoValidatorGuard {
        target: target.to_string(),
        value_ident,
        steps,
        return_expr,
        may_return_response,
        is_async,
        has_user_call,
    })
}

fn ssg_not_found_response(extra_headers: Vec<(String, String)>) -> super::inliner::InlineResponse {
    super::inliner::InlineResponse {
        kind: super::inliner::InlineKind::Text,
        body_expr: "\"404 Not Found\"".to_string(),
        status: 404,
        status_expr: None,
        extra_headers,
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    }
}

fn ssg_not_found_response_for(
    official: &OfficialMwBindings,
    mut extra_headers: Vec<(String, String)>,
) -> Option<super::inliner::InlineResponse> {
    if !official.has_custom_not_found {
        return Some(ssg_not_found_response(extra_headers));
    }
    let nf = official.inlined_not_found.as_ref()?;
    if nf
        .body_expr
        .contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
        || nf.status_expr.as_deref().is_some_and(|s| {
            s.contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
        })
        || nf.dyn_headers.iter().any(|(_, v, _)| {
            v.contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
        })
    {
        return None;
    }
    let mut nf_cloned = nf.clone();
    for (k, v) in &nf_cloned.extra_headers {
        if let Some(existing) = extra_headers
            .iter_mut()
            .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
        {
            existing.1 = v.clone();
        } else {
            extra_headers.push((k.clone(), v.clone()));
        }
    }
    nf_cloned.extra_headers = extra_headers;
    Some(nf_cloned)
}

/// Extract Zero-Context AOT guards for `hono/ssg` middlewares:
/// `disableSSG()`, `onlySSG()`, and `ssgParams([...]` / `() => [...]` / `async () => [...]`).
pub(super) fn extract_ssg_middleware(
    name: &str,
    call: &oxc_ast::ast::CallExpression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::Expression;
    if official.disable_ssg.contains(name) {
        if !call.arguments.is_empty() {
            return None;
        }
        let res = ssg_not_found_response_for(
            official,
            vec![("x-hono-disable-ssg".to_string(), "true".to_string())],
        )?;
        return Some(StaticHeaderMw {
            custom_steps: vec![CustomMwStep::Guard {
                cond: "Boolean(env?.HONO_SSG_CONTEXT)".to_string(),
                res,
                is_throw: false,
            }],
            ..Default::default()
        });
    }
    if official.only_ssg.contains(name) {
        if !call.arguments.is_empty() {
            return None;
        }
        let res = ssg_not_found_response_for(official, Vec::new())?;
        return Some(StaticHeaderMw {
            custom_steps: vec![CustomMwStep::Guard {
                cond: "!env?.HONO_SSG_CONTEXT".to_string(),
                res,
                is_throw: false,
            }],
            ..Default::default()
        });
    }
    if official.ssg_params.contains(name) {
        if call.arguments.len() != 1 {
            return None;
        }
        let mut arg_expr = call.arguments[0].as_expression()?;
        loop {
            match arg_expr {
                Expression::ParenthesizedExpression(p) => arg_expr = &p.expression,
                Expression::TSAsExpression(t) => arg_expr = &t.expression,
                Expression::TSSatisfiesExpression(t) => arg_expr = &t.expression,
                _ => break,
            }
        }
        let sp = oxc_span::GetSpan::span(arg_expr);
        let src = wrapped.get(sp.start as usize..sp.end as usize)?;
        let (assign_expr, is_async, has_user_call) = match arg_expr {
            Expression::ArrayExpression(_) => {
                if super::inliner::expr_has_await(arg_expr) {
                    return None;
                }
                (src.to_string(), false, false)
            }
            Expression::ArrowFunctionExpression(arrow) => {
                if !arrow.params.items.is_empty() || arrow.params.rest.is_some() {
                    return None;
                }
                let provably_sync_array = !arrow.r#async
                    && arrow.body.as_expression().is_some_and(|expr| {
                        matches!(expr.without_parentheses(), Expression::ArrayExpression(_))
                    });
                if provably_sync_array {
                    (format!("(({src})())"), false, false)
                } else {
                    (format!("(await ({src})())"), true, true)
                }
            }
            Expression::FunctionExpression(func) => {
                if !func.params.items.is_empty() || func.params.rest.is_some() {
                    return None;
                }
                (format!("(await ({src})())"), true, true)
            }
            _ => return None,
        };
        let cond = format!(
            "((pathname.includes(\":\") || pathname.includes(\"*\")) && pathname.split(\"/\").some((__s) => __s.startsWith(\":\") || __s.includes(\"*\")) && ((request.ssgParams = {assign_expr}), true))"
        );
        return Some(StaticHeaderMw {
            custom_steps: vec![CustomMwStep::Guard {
                cond,
                res: ssg_not_found_response(Vec::new()),
                is_throw: false,
            }],
            custom_steps_is_async: is_async,
            custom_steps_has_user_call: has_user_call,
            custom_steps_first_async_idx: if is_async { Some(0) } else { None },
            ..Default::default()
        });
    }
    None
}
