//! Custom middleware control-flow (`if`, `switch`, `try`, loops) and conditional pre-`next()`
//! header/cookie lifting extracted from `middleware_custom.rs`.

use super::middleware_custom::{
    expr_mentions_ident, parse_custom_post_stmt, rewrite_mutable_local_mutation,
};
use super::middleware_fusion::{CustomMwStep, CustomPostStep, OfficialMwBindings};
use super::middleware_patterns::rewrite_custom_binding_pattern;

/// Tracks hoisted conditional header/cookie bindings (`let __pyris_chd___PYRIS_MW_N;`) emitted
/// inside pre-`next()` control-flow (`if`, `switch`, `try`, loops) of a custom middleware.
pub(super) struct PreCondHeaders<'a> {
    pub(super) pre: &'a mut Vec<(String, String)>,
    pub(super) pre_dyn: &'a mut Vec<(String, String, bool)>,
    pub(super) decls: Vec<String>,
    pub(super) loop_depth: usize,
}

impl<'a> PreCondHeaders<'a> {
    pub(super) fn new(
        pre: &'a mut Vec<(String, String)>,
        pre_dyn: &'a mut Vec<(String, String, bool)>,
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
        append: bool,
        local_counter: &mut usize,
    ) -> Option<String> {
        if append || low_key == "set-cookie" {
            if self.loop_depth > 0 {
                return None;
            }
            if low_key != "set-cookie" {
                if let Some(pos) = self
                    .pre
                    .iter()
                    .rposition(|(pk, _)| pk.eq_ignore_ascii_case(&low_key))
                {
                    let prev_val = self.pre[pos].1.clone();
                    self.pre.retain(|(pk, _)| !pk.eq_ignore_ascii_case(&low_key));
                    self.pre_dyn
                        .push((low_key.clone(), format!("{prev_val:?}"), false));
                }
            }
            let var = self.alloc_var(local_counter, None);
            self.pre_dyn.push((low_key, var.clone(), true));
            return Some(format!("{var} = {val_js};"));
        }
        if self
            .pre_dyn
            .iter()
            .any(|(k, _, app)| *app && k == &low_key)
        {
            return None;
        }
        if let Some((_, existing, _)) = self
            .pre_dyn
            .iter()
            .rev()
            .find(|(k, v, app)| !*app && k == &low_key && v.starts_with("__pyris_chd___PYRIS_MW_"))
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
        if let Some(pos) = self.pre_dyn.iter().rposition(|(dk, _, _)| dk == &low_key) {
            init = Some(self.pre_dyn[pos].1.clone());
            self.pre_dyn.retain(|(dk, _, _)| dk != &low_key);
        }
        let var = self.alloc_var(local_counter, init);
        self.pre_dyn.push((low_key, var.clone(), false));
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
                    pre_cond.pre_dyn.clone(),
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
                                wrapped,
                            )?;
                            let (s_js, s_call, _) = super::inliner::rewrite_safe_ctx_expr(
                                sec_expr,
                                c_name,
                                &local_renames,
                                true,
                                Some(official),
                                wrapped,
                            )?;
                            *has_user_call |= v_call | s_call;
                            *is_async = true;
                            let val_js = format!(
                                "await __pyris_sign_cookie({final_name:?}, {v_js}, {s_js}, {attrs_suffix:?})"
                            );
                            let assign_stmt = pre_cond.push_header(
                                "set-cookie".to_string(),
                                val_js,
                                true,
                                local_counter,
                            )?;
                            steps.push(CustomMwStep::Stmt(assign_stmt));
                            continue;
                        }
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
                        let assign_stmt = pre_cond.push_header(
                            "set-cookie".to_string(),
                            val_js,
                            true,
                            local_counter,
                        )?;
                        steps.push(CustomMwStep::Stmt(assign_stmt));
                        continue;
                    }
                    if let Expression::StaticMemberExpression(mem) = &call.callee {
                        if let Expression::Identifier(obj) = &mem.object {
                            if obj.name.as_str() == c_name
                                && (call.arguments.len() == 2
                                    || (call.arguments.len() == 3
                                        && mem.property.name.as_str() == "header"))
                            {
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
                                        let append = if call.arguments.len() == 3 {
                                            super::middleware_fusion::parse_header_append_arg(
                                                &call.arguments[2],
                                            )?
                                        } else {
                                            false
                                        };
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
                                            append,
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
            pre_cond.pre_dyn.clone(),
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
pub(super) fn parse_custom_post_switch_stmt(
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
pub(super) fn parse_custom_post_loop_stmt(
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

