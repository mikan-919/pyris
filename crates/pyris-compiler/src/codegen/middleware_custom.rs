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

/// Tracks hoisted conditional header/cookie bindings (`let __pyris_chd___PYRIS_MW_N;`) emitted
/// inside pre-`next()` control-flow (`if`, `switch`, `try`, loops) of a custom middleware.
pub(super) struct PreCondHeaders<'a> {
    pub(super) pre: &'a mut Vec<(String, String)>,
    pub(super) pre_dyn: &'a mut Vec<(String, String)>,
    pub(super) decls: Vec<String>,
    pub(super) loop_depth: usize,
}

impl<'a> PreCondHeaders<'a> {
    pub(super) fn new(
        pre: &'a mut Vec<(String, String)>,
        pre_dyn: &'a mut Vec<(String, String)>,
    ) -> Self {
        Self {
            pre,
            pre_dyn,
            decls: Vec::new(),
            loop_depth: 0,
        }
    }

    fn alloc_var(&mut self, local_counter: &mut usize, init: Option<String>) -> String {
        let idx = *local_counter;
        *local_counter += 1;
        let var = format!("__pyris_chd___PYRIS_MW_{idx}");
        if let Some(init_expr) = init {
            self.decls.push(format!("let {var} = {init_expr};"));
        } else {
            self.decls.push(format!("let {var};"));
        }
        var
    }

    fn push_header(
        &mut self,
        low_key: String,
        val_js: String,
        local_counter: &mut usize,
    ) -> Option<String> {
        if low_key == "set-cookie" {
            if self.loop_depth > 0 {
                return None;
            }
            let var = self.alloc_var(local_counter, None);
            self.pre_dyn.push(("set-cookie".to_string(), var.clone()));
            return Some(format!("{var} = {val_js};"));
        }
        if let Some((_, existing)) = self
            .pre_dyn
            .iter()
            .rev()
            .find(|(k, v)| k == &low_key && v.starts_with("__pyris_chd___PYRIS_MW_"))
        {
            return Some(format!("{existing} = {val_js};"));
        }
        let mut init: Option<String> = None;
        if let Some(pos) = self
            .pre
            .iter()
            .rposition(|(pk, _)| pk.eq_ignore_ascii_case(&low_key))
        {
            init = Some(format!("{:?}", self.pre[pos].1));
            self.pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
        }
        if let Some(pos) = self.pre_dyn.iter().rposition(|(dk, _)| dk == &low_key) {
            init = Some(self.pre_dyn[pos].1.clone());
            self.pre_dyn.retain(|(dk, _)| dk != &low_key);
        }
        let var = self.alloc_var(local_counter, init);
        self.pre_dyn.push((low_key, var.clone()));
        Some(format!("{var} = {val_js};"))
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_custom_pre_branch_stmts<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<Vec<CustomMwStep>> {
    use oxc_ast::ast::Statement;
    let slice: &[Statement<'a>] = match stmt {
        Statement::BlockStatement(blk) => blk.body.as_slice(),
        other => std::slice::from_ref(other),
    };
    parse_custom_pre_slice_stmts(
        slice,
        in_loop,
        c_name,
        next_name,
        is_async_fn,
        official,
        wrapped,
        pre_cond,
        parent_renames,
        parent_mutable,
        local_counter,
        has_user_call,
        is_async,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_custom_pre_slice_stmts<'a>(
    slice: &'a [oxc_ast::ast::Statement<'a>],
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<Vec<CustomMwStep>> {
    use oxc_ast::ast::{BindingPattern, Expression, Statement, VariableDeclarationKind};
    let mut local_renames = parent_renames.to_vec();
    let mut mutable_locals = parent_mutable.to_vec();
    let mut steps = Vec::with_capacity(slice.len());
    for s in slice {
        match s {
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
                    if orig == c_name
                        || orig == next_name
                        || local_renames.iter().any(|(k, _)| k == orig)
                    {
                        return None;
                    }
                    let idx = *local_counter;
                    *local_counter += 1;
                    let renamed = format!("__PYRIS_MW_b{idx}_{orig}");
                    if vd.kind == VariableDeclarationKind::Const {
                        let init_expr = decl.init.as_ref()?;
                        let (rewritten, used_call, used_await) =
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                wrapped,
                            )?;
                        *has_user_call |= used_call;
                        *is_async |= used_await;
                        local_renames.push((orig.to_string(), renamed.clone()));
                        steps.push(CustomMwStep::LocalConst {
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
                                    wrapped,
                                )?;
                            *has_user_call |= used_call;
                            *is_async |= used_await;
                            format!("let {renamed} = {rewritten};")
                        } else {
                            format!("let {renamed};")
                        };
                        mutable_locals.push(orig.to_string());
                        local_renames.push((orig.to_string(), renamed));
                        steps.push(CustomMwStep::Stmt(stmt_js));
                    }
                } else {
                    let init_expr = decl.init.as_ref()?;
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
                            super::inliner::rewrite_safe_ctx_expr(
                                init_expr,
                                c_name,
                                &local_renames,
                                is_async_fn,
                                Some(official),
                                wrapped,
                            )?
                        };
                    *has_user_call |= used_call;
                    *is_async |= used_await;
                    let (pat_js, new_bindings) = rewrite_custom_binding_pattern(
                        &decl.id,
                        false,
                        "b",
                        true,
                        c_name,
                        next_name,
                        is_async_fn,
                        official,
                        wrapped,
                        &local_renames,
                        Some(local_counter),
                        has_user_call,
                        is_async,
                    )?;
                    for (orig, renamed) in new_bindings {
                        if vd.kind == VariableDeclarationKind::Let {
                            mutable_locals.push(orig.clone());
                        }
                        local_renames.push((orig, renamed));
                    }
                    let kw = if vd.kind == VariableDeclarationKind::Const {
                        "const"
                    } else {
                        "let"
                    };
                    steps.push(CustomMwStep::Stmt(format!("{kw} {pat_js} = {rewritten};")));
                }
            }
            Statement::IfStatement(ifs) => {
                steps.push(parse_custom_pre_if_stmt(
                    ifs,
                    in_loop,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    wrapped,
                    pre_cond,
                    &local_renames,
                    &mutable_locals,
                    local_counter,
                    has_user_call,
                    is_async,
                )?);
            }
            Statement::TryStatement(ts) => {
                steps.push(parse_custom_pre_try_stmt(
                    ts,
                    in_loop,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    wrapped,
                    pre_cond,
                    &local_renames,
                    &mutable_locals,
                    local_counter,
                    has_user_call,
                    is_async,
                )?);
            }
            Statement::SwitchStatement(sw) => {
                steps.push(parse_custom_pre_switch_stmt(
                    sw,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    wrapped,
                    pre_cond,
                    &local_renames,
                    &mutable_locals,
                    local_counter,
                    has_user_call,
                    is_async,
                )?);
            }
            Statement::ForStatement(_)
            | Statement::ForOfStatement(_)
            | Statement::ForInStatement(_)
            | Statement::WhileStatement(_)
            | Statement::DoWhileStatement(_) => {
                steps.push(parse_custom_pre_loop_stmt(
                    s,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    wrapped,
                    pre_cond,
                    &local_renames,
                    &mutable_locals,
                    local_counter,
                    has_user_call,
                    is_async,
                )?);
            }
            Statement::BreakStatement(b) if in_loop && b.label.is_none() => {
                steps.push(CustomMwStep::Stmt("break;".to_string()));
            }
            Statement::ContinueStatement(c) if in_loop && c.label.is_none() => {
                steps.push(CustomMwStep::Stmt("continue;".to_string()));
            }
            Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => {
                let (guard_res, res_call, is_throw) = super::inliner::parse_mw_guard_response(
                    s,
                    c_name,
                    &local_renames,
                    pre_cond.pre.clone(),
                    Some(official),
                    wrapped,
                )?;
                *has_user_call |= res_call;
                steps.push(CustomMwStep::Guard {
                    cond: "true".to_string(),
                    res: guard_res,
                    is_throw,
                });
            }
            Statement::ExpressionStatement(es) => match &es.expression {
                Expression::AwaitExpression(aw) => {
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Expression::Identifier(id) = &call.callee {
                            if id.name.as_str() == next_name {
                                return None;
                            }
                        }
                    }
                    if !is_async_fn {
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
                    *has_user_call |= used_call;
                    *is_async |= used_await;
                    steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                Expression::CallExpression(call) => {
                    if let Some(parsed_cookie) =
                        super::inliner_cookie::parse_cookie_mutation_call(call, c_name, official)
                    {
                        let val_js = match parsed_cookie.ok()? {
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
                                        wrapped,
                                    )?;
                                *has_user_call |= used_call;
                                *is_async |= used_await;
                                format!(
                                    "{final_name:?} + \"=\" + encodeURIComponent({rewritten}) + {attrs_suffix:?}"
                                )
                            }
                        };
                        let assign_stmt =
                            pre_cond.push_header("set-cookie".to_string(), val_js, local_counter)?;
                        steps.push(CustomMwStep::Stmt(assign_stmt));
                        continue;
                    }
                    if let Expression::StaticMemberExpression(mem) = &call.callee {
                        if let Expression::Identifier(obj) = &mem.object {
                            if obj.name.as_str() == c_name && call.arguments.len() == 2 {
                                match mem.property.name.as_str() {
                                    "set" => {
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
                                                wrapped,
                                            )?;
                                        *has_user_call |= used_call;
                                        *is_async |= used_await;
                                        steps.push(CustomMwStep::SetVar {
                                            key: key.to_string(),
                                            expr: rewritten,
                                        });
                                        continue;
                                    }
                                    "header" => {
                                        let Some(Expression::StringLiteral(k)) =
                                            call.arguments[0].as_expression()
                                        else {
                                            return None;
                                        };
                                        let key = k.value.as_str()?;
                                        if key.is_empty() {
                                            return None;
                                        }
                                        let low_key = key.to_ascii_lowercase();
                                        if low_key == "content-type" {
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
                                                wrapped,
                                            )?;
                                        let trimmed = rewritten.trim();
                                        if trimmed == "undefined" || trimmed == "void 0" {
                                            return None;
                                        }
                                        *has_user_call |= used_call;
                                        *is_async |= used_await;
                                        let assign_stmt = pre_cond.push_header(
                                            low_key,
                                            rewritten,
                                            local_counter,
                                        )?;
                                        steps.push(CustomMwStep::Stmt(assign_stmt));
                                        continue;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                    let (rewritten, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
                        &es.expression,
                        c_name,
                        &local_renames,
                        is_async_fn,
                        Some(official),
                        wrapped,
                    )?;
                    *has_user_call |= used_call;
                    *is_async |= used_await;
                    steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                Expression::AssignmentExpression(_) | Expression::UpdateExpression(_) => {
                    let (rewritten, used_call, used_await) = rewrite_mutable_local_mutation(
                        &es.expression,
                        false,
                        c_name,
                        &local_renames,
                        &mutable_locals,
                        is_async_fn,
                        official,
                        wrapped,
                    )?;
                    *has_user_call |= used_call;
                    *is_async |= used_await;
                    steps.push(CustomMwStep::Stmt(format!("{rewritten};")));
                }
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(steps)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_pre_if_stmt<'a>(
    ifs: &'a oxc_ast::ast::IfStatement<'a>,
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    local_renames: &[(String, String)],
    mutable_locals: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<CustomMwStep> {
    use oxc_ast::ast::Statement;
    let (cond_js, cond_call, cond_await) = super::inliner::rewrite_safe_ctx_expr(
        &ifs.test,
        c_name,
        local_renames,
        is_async_fn,
        Some(official),
        wrapped,
    )?;
    *has_user_call |= cond_call;
    *is_async |= cond_await;
    if ifs.alternate.is_none() {
        let inner_stmt = match &ifs.consequent {
            Statement::BlockStatement(blk) if blk.body.len() == 1 => &blk.body[0],
            other => other,
        };
        if let Some((guard_res, res_call, is_throw)) = super::inliner::parse_mw_guard_response(
            inner_stmt,
            c_name,
            local_renames,
            pre_cond.pre.clone(),
            Some(official),
            wrapped,
        ) {
            *has_user_call |= res_call;
            return Some(CustomMwStep::Guard {
                cond: cond_js,
                res: guard_res,
                is_throw,
            });
        }
    }
    let then_steps = parse_custom_pre_branch_stmts(
        &ifs.consequent,
        in_loop,
        c_name,
        next_name,
        is_async_fn,
        official,
        wrapped,
        pre_cond,
        local_renames,
        mutable_locals,
        local_counter,
        has_user_call,
        is_async,
    )?;
    let else_steps = if let Some(alt) = &ifs.alternate {
        parse_custom_pre_branch_stmts(
            alt,
            in_loop,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            pre_cond,
            local_renames,
            mutable_locals,
            local_counter,
            has_user_call,
            is_async,
        )?
    } else {
        Vec::new()
    };
    Some(CustomMwStep::If {
        cond: cond_js,
        then_steps,
        else_steps,
        hoisted_vars: Vec::new(),
    })
}

/// Parses a pre-`next()` `try { ... } [catch [(param)] { ... }] [finally { ... }]` statement
/// into `CustomMwStep::Try`. Rejects `await next()` anywhere inside and rejects `throw` guards
/// inside `try` when a `catch` clause is present (since AOT lowers `throw new HTTPException` to
/// an early `return`, which would otherwise bypass `catch`).
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_pre_try_stmt(
    ts: &oxc_ast::ast::TryStatement<'_>,
    in_loop: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<CustomMwStep> {
    use oxc_ast::ast::BindingPattern;
    let try_steps = parse_custom_pre_slice_stmts(
        ts.block.body.as_slice(),
        in_loop,
        c_name,
        next_name,
        is_async_fn,
        official,
        wrapped,
        pre_cond,
        parent_renames,
        parent_mutable,
        local_counter,
        has_user_call,
        is_async,
    )?;
    if ts.handler.is_some() && try_steps.iter().any(CustomMwStep::has_throw_guard) {
        return None;
    }

    let catch_clause = if let Some(handler) = &ts.handler {
        let mut catch_renames = parent_renames.to_vec();
        let param_ident = if let Some(cp) = &handler.param {
            let BindingPattern::BindingIdentifier(id) = &cp.pattern else {
                return None;
            };
            let orig = id.name.as_str();
            if orig == c_name || orig == next_name {
                return None;
            }
            let idx = *local_counter;
            *local_counter += 1;
            let renamed = format!("__PYRIS_MW_b{idx}_{orig}");
            catch_renames.push((orig.to_string(), renamed.clone()));
            Some(renamed)
        } else {
            None
        };
        let catch_steps = parse_custom_pre_slice_stmts(
            handler.body.body.as_slice(),
            in_loop,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            pre_cond,
            &catch_renames,
            parent_mutable,
            local_counter,
            has_user_call,
            is_async,
        )?;
        Some((param_ident, catch_steps))
    } else {
        None
    };

    let finally_steps = if let Some(fin) = &ts.finalizer {
        parse_custom_pre_slice_stmts(
            fin.body.as_slice(),
            in_loop,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            pre_cond,
            parent_renames,
            parent_mutable,
            local_counter,
            has_user_call,
            is_async,
        )?
    } else {
        Vec::new()
    };

    Some(CustomMwStep::Try {
        try_steps,
        catch_clause,
        finally_steps,
        hoisted_vars: Vec::new(),
    })
}

/// Unwraps a `switch` case `consequent` (handling single `BlockStatement` arms) and strips a
/// trailing unlabeled `break;`. Rejects labeled `break`.
fn split_switch_case_consequent<'a>(
    consequent: &'a [oxc_ast::ast::Statement<'a>],
) -> Option<(&'a [oxc_ast::ast::Statement<'a>], bool)> {
    use oxc_ast::ast::Statement;
    let slice: &[Statement<'a>] = if consequent.len() == 1 {
        if let Statement::BlockStatement(blk) = &consequent[0] {
            blk.body.as_slice()
        } else {
            consequent
        }
    } else {
        consequent
    };
    if let Some(Statement::BreakStatement(brk)) = slice.last() {
        if brk.label.is_some() {
            return None;
        }
        Some((&slice[..slice.len() - 1], true))
    } else {
        Some((slice, false))
    }
}

/// Shared `switch` discriminant + case-header rewriter for pre-`next()` and post-`next()`
/// custom middlewares.
#[allow(clippy::too_many_arguments)]
fn parse_custom_switch_header<'a, T>(
    sw: &'a oxc_ast::ast::SwitchStatement<'a>,
    is_post: bool,
    c_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    renames: &[(String, String)],
    has_user_call: &mut bool,
    is_async: &mut bool,
    mut parse_case_body: impl FnMut(
        &'a [oxc_ast::ast::Statement<'a>],
        &mut bool,
        &mut bool,
    ) -> Option<Vec<T>>,
) -> Option<(String, Vec<(Option<String>, Vec<T>, bool)>)> {
    let rewrite = |expr: &oxc_ast::ast::Expression<'_>, c: &mut bool, a: &mut bool| -> Option<String> {
        let (js, uc, ua) = if is_post {
            super::inliner::rewrite_safe_post_ctx_expr(
                expr,
                c_name,
                renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?
        } else {
            super::inliner::rewrite_safe_ctx_expr(
                expr,
                c_name,
                renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?
        };
        *c |= uc;
        *a |= ua;
        Some(js)
    };
    let disc_js = rewrite(&sw.discriminant, has_user_call, is_async)?;
    let mut cases = Vec::with_capacity(sw.cases.len());
    for case in &sw.cases {
        let test_js = match &case.test {
            Some(te) => Some(rewrite(te, has_user_call, is_async)?),
            None => None,
        };
        let (slice, ends_with_break) = split_switch_case_consequent(case.consequent.as_slice())?;
        let steps = parse_case_body(slice, has_user_call, is_async)?;
        cases.push((test_js, steps, ends_with_break));
    }
    Some((disc_js, cases))
}

/// Parses a pre-`next()` `switch (expr) { case ...: ... [break;] default: ... }` statement into
/// `CustomMwStep::Switch`. Rejects `await next()`, labeled `break`, and unsafe expressions.
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_pre_switch_stmt(
    sw: &oxc_ast::ast::SwitchStatement<'_>,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<CustomMwStep> {
    let (discriminant, cases) = parse_custom_switch_header(
        sw,
        false,
        c_name,
        is_async_fn,
        official,
        wrapped,
        parent_renames,
        has_user_call,
        is_async,
        |slice, hc, ia| {
            parse_custom_pre_slice_stmts(
                slice,
                false,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                pre_cond,
                parent_renames,
                parent_mutable,
                local_counter,
                hc,
                ia,
            )
        },
    )?;
    Some(CustomMwStep::Switch {
        discriminant,
        cases,
        hoisted_vars: Vec::new(),
    })
}

/// Parses a post-`next()` `switch (expr) { case ...: ... [break;] default: ... }` statement into
/// `CustomPostStep::Switch`.
#[allow(clippy::too_many_arguments)]
fn parse_custom_post_switch_stmt(
    sw: &oxc_ast::ast::SwitchStatement<'_>,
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
    let (discriminant, cases) = parse_custom_switch_header(
        sw,
        true,
        c_name,
        is_async_fn,
        official,
        wrapped,
        local_renames,
        has_user_call,
        is_async,
        |slice, hc, ia| {
            let mut case_renames = local_renames.to_vec();
            let mut case_mutable = mutable_locals.to_vec();
            let mut case_steps = Vec::new();
            for s in slice {
                parse_custom_post_stmt(
                    s,
                    false,
                    c_name,
                    next_name,
                    is_async_fn,
                    official,
                    wrapped,
                    &mut case_renames,
                    &mut case_mutable,
                    post_local_counter,
                    &mut case_steps,
                    hc,
                    ia,
                )?;
            }
            Some(case_steps)
        },
    )?;
    out_steps.push(CustomPostStep::Switch {
        discriminant,
        cases,
    });
    Some(())
}

/// Parses the left-hand side of a `for..of` / `for..in` loop (`const`/`let` binding or mutable
/// outer `let` identifier) and appends any new binding to `loop_renames` / `loop_mutable`.
#[allow(clippy::too_many_arguments)]
fn parse_for_in_of_left(
    left: &oxc_ast::ast::ForStatementLeft<'_>,
    is_post: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    loop_renames: &mut Vec<(String, String)>,
    loop_mutable: &mut Vec<String>,
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<String> {
    use oxc_ast::ast::{ForStatementLeft, VariableDeclarationKind};
    match left {
        ForStatementLeft::VariableDeclaration(vd) => {
            if !matches!(
                vd.kind,
                VariableDeclarationKind::Const | VariableDeclarationKind::Let
            ) || vd.declarations.len() != 1
            {
                return None;
            }
            let decl = &vd.declarations[0];
            if decl.init.is_some() {
                return None;
            }
            let (pat_js, new_bindings) = rewrite_custom_binding_pattern(
                &decl.id,
                is_post,
                "l",
                false,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                loop_renames,
                Some(local_counter),
                has_user_call,
                is_async,
            )?;
            for (orig, renamed) in new_bindings {
                loop_renames.push((orig.clone(), renamed));
                if vd.kind == VariableDeclarationKind::Let {
                    loop_mutable.push(orig);
                }
            }
            let kw = if vd.kind == VariableDeclarationKind::Const {
                "const"
            } else {
                "let"
            };
            Some(format!("{kw} {pat_js}"))
        }
        ForStatementLeft::AssignmentTargetIdentifier(id) => {
            let orig = id.name.as_str();
            if !loop_mutable.iter().any(|m| m == orig) {
                return None;
            }
            let (_, renamed) = loop_renames.iter().rev().find(|(k, _)| k == orig)?;
            Some(renamed.clone())
        }
        _ => None,
    }
}

/// Shared header parser for `for`, `for..of`, `for..in`, `while`, and `do..while` loops in both
/// pre-`next()` (`is_post = false`) and post-`next()` (`is_post = true`) custom middlewares.
#[allow(clippy::too_many_arguments)]
fn parse_custom_loop_header<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    is_post: bool,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<(
    String,
    String,
    Vec<(String, String)>,
    Vec<String>,
    &'a oxc_ast::ast::Statement<'a>,
)> {
    use oxc_ast::ast::{BindingPattern, ForStatementInit, Statement, VariableDeclarationKind};
    let rewrite_expr = |expr: &oxc_ast::ast::Expression<'_>,
                        renames: &[(String, String)],
                        has_call: &mut bool,
                        has_await: &mut bool|
     -> Option<String> {
        if expr_mentions_ident(expr, next_name) {
            return None;
        }
        let (js, c, a) = if is_post {
            super::inliner::rewrite_safe_post_ctx_expr(
                expr,
                c_name,
                renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?
        } else {
            super::inliner::rewrite_safe_ctx_expr(
                expr,
                c_name,
                renames,
                is_async_fn,
                Some(official),
                wrapped,
            )?
        };
        *has_call |= c;
        *has_await |= a;
        Some(js)
    };

    let mut loop_renames = parent_renames.to_vec();
    let mut loop_mutable = parent_mutable.to_vec();
    match stmt {
        Statement::ForStatement(f) => {
            let init_js = match &f.init {
                None => String::new(),
                Some(ForStatementInit::VariableDeclaration(vd)) => {
                    if !matches!(
                        vd.kind,
                        VariableDeclarationKind::Const | VariableDeclarationKind::Let
                    ) || vd.declarations.is_empty()
                    {
                        return None;
                    }
                    let kw = if vd.kind == VariableDeclarationKind::Const {
                        "const"
                    } else {
                        "let"
                    };
                    let mut parts = Vec::with_capacity(vd.declarations.len());
                    for decl in &vd.declarations {
                        let BindingPattern::BindingIdentifier(id) = &decl.id else {
                            return None;
                        };
                        let orig = id.name.as_str();
                        if orig == c_name || orig == next_name {
                            return None;
                        }
                        let init_part = if let Some(ie) = &decl.init {
                            Some(rewrite_expr(ie, &loop_renames, has_user_call, is_async)?)
                        } else if vd.kind == VariableDeclarationKind::Const {
                            return None;
                        } else {
                            None
                        };
                        let idx = *local_counter;
                        *local_counter += 1;
                        let renamed = format!("__PYRIS_MW_l{idx}_{orig}");
                        loop_renames.push((orig.to_string(), renamed.clone()));
                        if vd.kind == VariableDeclarationKind::Let {
                            loop_mutable.push(orig.to_string());
                        }
                        if let Some(iv) = init_part {
                            parts.push(format!("{renamed} = {iv}"));
                        } else {
                            parts.push(renamed);
                        }
                    }
                    format!("{kw} {}", parts.join(", "))
                }
                Some(other) => {
                    let expr = other.as_expression()?;
                    if let Some((js, c, a)) = rewrite_mutable_local_mutation(
                        expr,
                        is_post,
                        c_name,
                        &loop_renames,
                        &loop_mutable,
                        is_async_fn,
                        official,
                        wrapped,
                    ) {
                        *has_user_call |= c;
                        *is_async |= a;
                        js
                    } else {
                        rewrite_expr(expr, &loop_renames, has_user_call, is_async)?
                    }
                }
            };
            let test_js = match &f.test {
                Some(t) => rewrite_expr(t, &loop_renames, has_user_call, is_async)?,
                None => String::new(),
            };
            let upd_js = match &f.update {
                Some(u) => {
                    if let Some((js, c, a)) = rewrite_mutable_local_mutation(
                        u,
                        is_post,
                        c_name,
                        &loop_renames,
                        &loop_mutable,
                        is_async_fn,
                        official,
                        wrapped,
                    ) {
                        *has_user_call |= c;
                        *is_async |= a;
                        js
                    } else {
                        rewrite_expr(u, &loop_renames, has_user_call, is_async)?
                    }
                }
                None => String::new(),
            };
            Some((
                format!("for ({init_js}; {test_js}; {upd_js})"),
                String::new(),
                loop_renames,
                loop_mutable,
                &f.body,
            ))
        }
        Statement::ForOfStatement(f) => {
            if f.r#await {
                return None;
            }
            let right_js = rewrite_expr(&f.right, parent_renames, has_user_call, is_async)?;
            let left_js = parse_for_in_of_left(
                &f.left,
                is_post,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                &mut loop_renames,
                &mut loop_mutable,
                local_counter,
                has_user_call,
                is_async,
            )?;
            Some((
                format!("for ({left_js} of {right_js})"),
                String::new(),
                loop_renames,
                loop_mutable,
                &f.body,
            ))
        }
        Statement::ForInStatement(f) => {
            let right_js = rewrite_expr(&f.right, parent_renames, has_user_call, is_async)?;
            let left_js = parse_for_in_of_left(
                &f.left,
                is_post,
                c_name,
                next_name,
                is_async_fn,
                official,
                wrapped,
                &mut loop_renames,
                &mut loop_mutable,
                local_counter,
                has_user_call,
                is_async,
            )?;
            Some((
                format!("for ({left_js} in {right_js})"),
                String::new(),
                loop_renames,
                loop_mutable,
                &f.body,
            ))
        }
        Statement::WhileStatement(w) => {
            let test_js = rewrite_expr(&w.test, parent_renames, has_user_call, is_async)?;
            Some((
                format!("while ({test_js})"),
                String::new(),
                loop_renames,
                loop_mutable,
                &w.body,
            ))
        }
        Statement::DoWhileStatement(dw) => {
            let test_js = rewrite_expr(&dw.test, parent_renames, has_user_call, is_async)?;
            Some((
                "do".to_string(),
                format!("while ({test_js});"),
                loop_renames,
                loop_mutable,
                &dw.body,
            ))
        }
        _ => None,
    }
}

/// Parses a pre-`next()` loop (`for`, `for..of`, `for..in`, `while`, `do..while`) into
/// `CustomMwStep::Loop`. Rejects `await next()`, `for await`, `var`, and labeled `break`/`continue`.
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_custom_pre_loop_stmt<'a>(
    stmt: &'a oxc_ast::ast::Statement<'a>,
    c_name: &str,
    next_name: &str,
    is_async_fn: bool,
    official: &OfficialMwBindings,
    wrapped: &str,
    pre_cond: &mut PreCondHeaders<'_>,
    parent_renames: &[(String, String)],
    parent_mutable: &[String],
    local_counter: &mut usize,
    has_user_call: &mut bool,
    is_async: &mut bool,
) -> Option<CustomMwStep> {
    let (header_prefix, footer_suffix, loop_renames, loop_mutable, body) =
        parse_custom_loop_header(
            stmt,
            false,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            parent_renames,
            parent_mutable,
            local_counter,
            has_user_call,
            is_async,
        )?;
    pre_cond.loop_depth += 1;
    let body_steps = parse_custom_pre_branch_stmts(
        body,
        true,
        c_name,
        next_name,
        is_async_fn,
        official,
        wrapped,
        pre_cond,
        &loop_renames,
        &loop_mutable,
        local_counter,
        has_user_call,
        is_async,
    );
    pre_cond.loop_depth -= 1;
    let body_steps = body_steps?;
    Some(CustomMwStep::Loop {
        header_prefix,
        body_steps,
        footer_suffix,
        hoisted_vars: Vec::new(),
    })
}

/// Parses a post-`next()` loop (`for`, `for..of`, `for..in`, `while`, `do..while`) into
/// `CustomPostStep::Loop`.
#[allow(clippy::too_many_arguments)]
fn parse_custom_post_loop_stmt(
    stmt: &oxc_ast::ast::Statement<'_>,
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
    use oxc_ast::ast::Statement;
    let (header_prefix, footer_suffix, mut loop_renames, mut loop_mutable, body) =
        parse_custom_loop_header(
            stmt,
            true,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            local_renames,
            mutable_locals,
            post_local_counter,
            has_user_call,
            is_async,
        )?;
    let slice: &[Statement<'_>] = match body {
        Statement::BlockStatement(blk) => blk.body.as_slice(),
        other => std::slice::from_ref(other),
    };
    let mut body_steps = Vec::with_capacity(slice.len());
    for s in slice {
        parse_custom_post_stmt(
            s,
            true,
            c_name,
            next_name,
            is_async_fn,
            official,
            wrapped,
            &mut loop_renames,
            &mut loop_mutable,
            post_local_counter,
            &mut body_steps,
            has_user_call,
            is_async,
        )?;
    }
    out_steps.push(CustomPostStep::Loop {
        header_prefix,
        body_steps,
        footer_suffix,
    });
    Some(())
}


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

/// Extract Zero-Context AOT guards for `hono/ssg` middlewares:
/// `disableSSG()`, `onlySSG()`, and `ssgParams([...]` / `() => [...]` / `async () => [...]`).
pub(super) fn extract_ssg_middleware(
    name: &str,
    call: &oxc_ast::ast::CallExpression<'_>,
    official: &OfficialMwBindings,
    wrapped: &str,
) -> Option<StaticHeaderMw> {
    use oxc_ast::ast::Expression;
    if official.has_custom_not_found {
        return None;
    }
    if official.disable_ssg.contains(name) {
        if !call.arguments.is_empty() {
            return None;
        }
        return Some(StaticHeaderMw {
            custom_steps: vec![CustomMwStep::Guard {
                cond: "Boolean(env?.HONO_SSG_CONTEXT)".to_string(),
                res: ssg_not_found_response(vec![(
                    "x-hono-disable-ssg".to_string(),
                    "true".to_string(),
                )]),
                is_throw: false,
            }],
            ..Default::default()
        });
    }
    if official.only_ssg.contains(name) {
        if !call.arguments.is_empty() {
            return None;
        }
        return Some(StaticHeaderMw {
            custom_steps: vec![CustomMwStep::Guard {
                cond: "!env?.HONO_SSG_CONTEXT".to_string(),
                res: ssg_not_found_response(Vec::new()),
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
