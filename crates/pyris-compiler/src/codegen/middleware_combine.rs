//! Zero-Context AOT compilation and normalization for `hono/combine`
//! (`every`, `some`, `except` with static path, predicate function, mixed-condition array,
//! dynamic-route overlap, and multi-guard support).

use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};

use crate::ir::AppIR;
use super::middleware_fusion::{
    CustomMwStep, OfficialMwBindings, SomeBranch, StaticHeaderMw, collect_official_mw_bindings,
    extract_static_header_middleware,
};

fn extract_pred_expr(
    arg_expr: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<String> {
    use oxc_ast::ast::{ArrowFunctionBody, BindingPattern, Expression, Statement};

    let (c_name, ret_expr) = match arg_expr {
        Expression::ArrowFunctionExpression(arrow) => {
            if arrow.r#async || arrow.params.items.len() != 1 {
                return None;
            }
            let BindingPattern::BindingIdentifier(c_id) = &arrow.params.items[0].pattern else {
                return None;
            };
            let ret = match &arrow.body {
                ArrowFunctionBody::FunctionBody(body) => {
                    if body.statements.len() != 1 {
                        return None;
                    }
                    match &body.statements[0] {
                        Statement::ExpressionStatement(es) => &es.expression,
                        Statement::ReturnStatement(rs) => rs.argument.as_ref()?,
                        _ => return None,
                    }
                }
                other => other.as_expression()?,
            };
            (c_id.name.as_str(), ret)
        }
        Expression::FunctionExpression(func) => {
            if func.r#async || func.r#generator || func.params.items.len() != 1 {
                return None;
            }
            let BindingPattern::BindingIdentifier(c_id) = &func.params.items[0].pattern else {
                return None;
            };
            let body = func.body.as_deref()?;
            if body.statements.len() != 1 {
                return None;
            }
            let Statement::ReturnStatement(rs) = &body.statements[0] else {
                return None;
            };
            let arg = rs.argument.as_ref()?;
            (c_id.name.as_str(), arg)
        }
        _ => return None,
    };

    let (expr_js, used_call, used_await) = super::inliner::rewrite_safe_ctx_expr(
        ret_expr,
        c_name,
        &[],
        false,
        Some(official),
        wrapped,
    )?;
    if used_call || used_await {
        return None;
    }
    Some(expr_js)
}

fn path_literal_to_pred_js(raw: &str) -> Option<String> {
    let parsed = crate::path::parse_path(raw).ok()?;
    if !super::dispatch::is_simple_static_mw_path(&parsed.raw) {
        return None;
    }
    let norm = parsed.raw.as_str();
    if norm == "*" || norm == "/*" {
        return Some("true".to_string());
    }
    if let Some(prefix) = norm.strip_suffix("/*") {
        let prefix_slash = format!("{prefix}/");
        return Some(format!(
            "(pathname === {prefix:?} || pathname.startsWith({prefix_slash:?}))"
        ));
    }
    Some(format!("pathname === {norm:?}"))
}

fn extract_except_condition_pred(
    cond_expr: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<String> {
    use oxc_ast::ast::Expression;

    match cond_expr {
        Expression::StringLiteral(s) => {
            let raw = s.value.as_str()?;
            path_literal_to_pred_js(raw)
        }
        Expression::ArrayExpression(arr) => {
            if arr.elements.is_empty() {
                return None;
            }
            let mut parts = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let expr = el.as_expression()?;
                let p = match expr {
                    Expression::StringLiteral(s) => path_literal_to_pred_js(s.value.as_str()?)?,
                    _ => format!("Boolean({})", extract_pred_expr(expr, wrapped, official)?),
                };
                parts.push(p);
            }
            if parts.len() == 1 {
                Some(parts.into_iter().next()?)
            } else {
                Some(format!("({})", parts.join(" || ")))
            }
        }
        _ => Some(format!(
            "Boolean({})",
            extract_pred_expr(cond_expr, wrapped, official)?
        )),
    }
}

pub(super) fn extract_some_branch(
    arg_expr: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<SomeBranch> {
    use oxc_ast::ast::Expression;

    if let Expression::CallExpression(call) = arg_expr {
        if let Expression::Identifier(callee) = &call.callee {
            let cname = callee.name.as_str();
            if official.combine_every.contains(cname) && !call.arguments.is_empty() {
                let mut inner = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    inner.push(extract_some_branch(arg.as_expression()?, wrapped, official)?);
                }
                return Some(if inner.len() == 1 {
                    inner.into_iter().next()?
                } else {
                    SomeBranch::All(inner)
                });
            }
            if official.combine_some.contains(cname) && !call.arguments.is_empty() {
                let mut inner = Vec::with_capacity(call.arguments.len());
                for arg in &call.arguments {
                    inner.push(extract_some_branch(arg.as_expression()?, wrapped, official)?);
                }
                return Some(if inner.len() == 1 {
                    inner.into_iter().next()?
                } else {
                    SomeBranch::Any(inner)
                });
            }
            if official.combine_except.contains(cname) && call.arguments.len() >= 2 {
                let cond_expr = call.arguments[0].as_expression()?;
                let pred_js = extract_except_condition_pred(cond_expr, wrapped, official)?;
                let mut guards = Vec::with_capacity(call.arguments.len() - 1);
                for arg in &call.arguments[1..] {
                    guards.push(extract_some_branch(arg.as_expression()?, wrapped, official)?);
                }
                return Some(SomeBranch::Any(build_except_some_branches(pred_js, guards)?));
            }
        }
    }

    let span = arg_expr.span();
    let arg_src = &wrapped[span.start as usize..span.end as usize];
    if let Some(m) = extract_static_header_middleware(arg_src, official) {
        let base_empty = m.pre.is_empty()
            && m.pre_dyn.is_empty()
            && m.post.is_empty()
            && m.post_delete.is_empty()
            && m.cors.is_none()
            && m.z_validators.is_empty()
            && m.hono_validators.is_empty()
            && m.define_handler_form2.is_none()
            && m.request_ids.is_empty()
            && m.trailing_slashes.is_empty()
            && m.loggers.is_empty()
            && m.timeouts.is_empty()
            && m.timings.is_empty()
            && m.etags.is_empty()
            && m.compresses.is_empty()
            && m.pretty_jsons.is_empty()
            && m.language_detectors.is_empty()
            && !m.has_method_not_allowed
            && m.some_guards.is_empty()
            && m.method_overrides.is_empty()
            && m.caches.is_empty()
            && m.mounts.is_empty()
            && m.custom_post_steps.is_empty()
            && m.custom_steps_skip_cond.is_none();
        if base_empty && m.custom_steps.is_empty() {
            if m.bearer_tokens.len() == 1
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
                && m.jwt_auths.is_empty()
                && m.body_limits.is_empty()
            {
                return Some(SomeBranch::Bearer(m.bearer_tokens.into_iter().next()?));
            }
            if m.basic_auths.len() == 1
                && m.bearer_tokens.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
                && m.jwt_auths.is_empty()
                && m.body_limits.is_empty()
            {
                return Some(SomeBranch::Basic(m.basic_auths.into_iter().next()?));
            }
            if m.ip_restrictions.len() == 1
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.csrf_guards.is_empty()
                && m.jwt_auths.is_empty()
                && m.body_limits.is_empty()
            {
                return Some(SomeBranch::Ip(m.ip_restrictions.into_iter().next()?));
            }
            if m.csrf_guards.len() == 1
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
                && m.jwt_auths.is_empty()
                && m.body_limits.is_empty()
            {
                return Some(SomeBranch::Csrf(m.csrf_guards.into_iter().next()?));
            }
            if m.jwt_auths.len() == 1
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
                && m.body_limits.is_empty()
            {
                return Some(SomeBranch::Jwt(m.jwt_auths.into_iter().next()?));
            }
            if m.body_limits.len() == 1
                && m.bearer_tokens.is_empty()
                && m.basic_auths.is_empty()
                && m.ip_restrictions.is_empty()
                && m.csrf_guards.is_empty()
                && m.jwt_auths.is_empty()
            {
                return Some(SomeBranch::BodyLimit(m.body_limits.into_iter().next()?));
            }
        } else if base_empty
            && !m.custom_steps.is_empty()
            && m.bearer_tokens.is_empty()
            && m.basic_auths.is_empty()
            && m.ip_restrictions.is_empty()
            && m.csrf_guards.is_empty()
            && m.jwt_auths.is_empty()
            && m.body_limits.is_empty()
            && m.custom_steps.iter().all(CustomMwStep::all_guards_simple)
        {
            return Some(SomeBranch::CustomSteps {
                steps: m.custom_steps,
                is_async: m.custom_steps_is_async,
                has_user_call: m.custom_steps_has_user_call,
            });
        }
        return None;
    }

    // Also support sync predicate functions: `(c) => <bool_expr>` or `(c) => { return <bool_expr>; }`
    Some(SomeBranch::Pred(extract_pred_expr(arg_expr, wrapped, official)?))
}

/// Lower `except(condition, ...guards)` into a Zero-Context `some_guards` entry when
/// `condition` is a predicate function, mixed array of predicates/static paths, or a static path
/// that overlapped a dynamic route during static normalization, and all inner middlewares are
/// pure sync guards (including nested `some(...)` / `every(...)`).
pub(super) fn extract_except_guard_mw(
    call: &oxc_ast::ast::CallExpression<'_>,
    wrapped: &str,
    official: &OfficialMwBindings,
) -> Option<StaticHeaderMw> {
    if call.arguments.len() < 2 {
        return None;
    }
    let cond_expr = call.arguments[0].as_expression()?;
    let pred_js = extract_except_condition_pred(cond_expr, wrapped, official)?;
    if call.arguments.len() == 2 {
        if let Some(arg_expr) = call.arguments[1].as_expression() {
            let span = arg_expr.span();
            let arg_src = &wrapped[span.start as usize..span.end as usize];
            if let Some(mut m) = extract_static_header_middleware(arg_src, official) {
                let core_base_empty = m.pre.is_empty()
                    && m.pre_dyn.is_empty()
                    && m.bearer_tokens.is_empty()
                    && m.basic_auths.is_empty()
                    && m.ip_restrictions.is_empty()
                    && m.csrf_guards.is_empty()
                    && m.jwt_auths.is_empty()
                    && m.body_limits.is_empty()
                    && m.z_validators.is_empty()
                    && m.hono_validators.is_empty()
                    && !m.has_method_not_allowed
                    && m.some_guards.is_empty()
                    && m.mounts.is_empty()
                    && m.custom_steps.is_empty();
                let core_no_cors_empty =
                    core_base_empty && m.method_overrides.is_empty() && m.caches.is_empty();
                let core_empty = core_no_cors_empty && m.cors.is_none();
                let post_empty =
                    m.post.is_empty() && m.post_delete.is_empty() && m.custom_post_steps.is_empty();
                let post_count = m.timeouts.len()
                    + m.etags.len()
                    + m.compresses.len()
                    + m.loggers.len()
                    + m.timings.len()
                    + m.pretty_jsons.len();
                if core_no_cors_empty
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && post_empty
                    && m.request_ids.is_empty()
                    && post_count == 0
                {
                    if let Some(cm) = m.cors.as_mut().filter(|c| c.skip_cond.is_none()) {
                        cm.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                }
                if core_empty
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && post_empty
                    && m.request_ids.is_empty()
                    && post_count == 1
                {
                    if let Some(to) = m.timeouts.first_mut().filter(|x| x.skip_cond.is_none()) {
                        to.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                    if let Some(et) = m.etags.first_mut().filter(|x| x.skip_cond.is_none()) {
                        et.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                    if let Some(cp) = m.compresses.first_mut().filter(|x| x.skip_cond.is_none()) {
                        cp.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                    if let Some(lg) = m.loggers.first_mut().filter(|x| x.skip_cond.is_none()) {
                        lg.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                    if let Some(tm) = m.timings.first_mut().filter(|x| x.skip_cond.is_none()) {
                        tm.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                    if let Some(pj) = m.pretty_jsons.first_mut().filter(|x| x.skip_cond.is_none()) {
                        pj.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                }
                if core_empty
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && post_empty
                    && post_count == 0
                    && m.request_ids.len() == 1
                {
                    if let Some(rid) = m.request_ids.first_mut().filter(|x| x.skip_cond.is_none()) {
                        rid.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                }
                if core_empty
                    && m.language_detectors.is_empty()
                    && post_empty
                    && post_count == 0
                    && m.request_ids.is_empty()
                    && m.trailing_slashes.len() == 1
                {
                    if let Some(ts) = m
                        .trailing_slashes
                        .first_mut()
                        .filter(|x| x.skip_cond.is_none())
                    {
                        ts.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                }
                if core_empty
                    && m.trailing_slashes.is_empty()
                    && post_empty
                    && post_count == 0
                    && m.request_ids.is_empty()
                    && m.language_detectors.len() == 1
                {
                    if let Some(ld) = m
                        .language_detectors
                        .first_mut()
                        .filter(|x| x.skip_cond.is_none())
                    {
                        ld.skip_cond = Some(pred_js);
                        return Some(m);
                    }
                }
                if core_base_empty
                    && m.cors.is_none()
                    && m.method_overrides.is_empty()
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && post_empty
                    && m.request_ids.is_empty()
                    && post_count == 0
                    && m.caches.len() == 1
                {
                    if let Some(ca) = m.caches.first_mut() {
                        ca.skip_cond = Some(match ca.skip_cond.take() {
                            Some(prev) => format!("(({pred_js}) === true || ({prev}) === true)"),
                            None => pred_js,
                        });
                        return Some(m);
                    }
                }
                if core_base_empty
                    && m.cors.is_none()
                    && m.caches.is_empty()
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && post_empty
                    && m.request_ids.is_empty()
                    && post_count == 0
                    && m.method_overrides.len() == 1
                {
                    if let Some(mo) = m.method_overrides.first_mut() {
                        mo.skip_cond = Some(match mo.skip_cond.take() {
                            Some(prev) => format!("(({pred_js}) === true || ({prev}) === true)"),
                            None => pred_js,
                        });
                        return Some(m);
                    }
                }
                if core_empty
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && m.request_ids.is_empty()
                    && post_count == 0
                    && !post_empty
                {
                    wrap_post_steps_with_skip_cond(&mut m, &pred_js);
                    return Some(m);
                }
                let core_only_custom = m.cors.is_none()
                    && m.bearer_tokens.is_empty()
                    && m.basic_auths.is_empty()
                    && m.ip_restrictions.is_empty()
                    && m.csrf_guards.is_empty()
                    && m.jwt_auths.is_empty()
                    && m.body_limits.is_empty()
                    && m.z_validators.is_empty()
                    && m.hono_validators.is_empty()
                    && !m.has_method_not_allowed
                    && m.some_guards.is_empty()
                    && m.method_overrides.is_empty()
                    && m.caches.is_empty()
                    && m.mounts.is_empty()
                    && m.trailing_slashes.is_empty()
                    && m.language_detectors.is_empty()
                    && m.request_ids.is_empty()
                    && post_count == 0
                    && (!m.custom_steps.is_empty()
                        || !m.pre.is_empty()
                        || !m.pre_dyn.is_empty());
                if core_only_custom {
                    if !m.pre.is_empty() || !m.pre_dyn.is_empty() {
                        lift_pre_headers_into_custom_steps(&mut m);
                    }
                    m.custom_steps_skip_cond = Some(match m.custom_steps_skip_cond.take() {
                        Some(prev) => format!("(({pred_js}) === true || ({prev}) === true)"),
                        None => pred_js.clone(),
                    });
                    if !post_empty {
                        wrap_post_steps_with_skip_cond(&mut m, &pred_js);
                    }
                    return Some(m);
                }
            }
        }
    }
    let mut guards = Vec::with_capacity(call.arguments.len() - 1);
    for arg in &call.arguments[1..] {
        guards.push(extract_some_branch(arg.as_expression()?, wrapped, official)?);
    }
    Some(StaticHeaderMw {
        some_guards: vec![build_except_some_branches(pred_js, guards)?],
        ..Default::default()
    })
}

fn lift_pre_headers_into_custom_steps(m: &mut StaticHeaderMw) {
    let mut new_pre_dyn: Vec<(String, String, bool)> =
        Vec::with_capacity(m.pre.len() + m.pre_dyn.len());
    let mut lift_idx = 0usize;
    for (k, v) in m.pre.drain(..) {
        let var = format!("__pyris_chd___PYRIS_MW_exc_{lift_idx}");
        lift_idx += 1;
        m.custom_steps
            .push(super::middleware_types::CustomMwStep::Stmt(format!(
                "let {var} = {v:?};"
            )));
        new_pre_dyn.push((k.to_ascii_lowercase(), var, false));
    }
    for (k, v_expr, append) in m.pre_dyn.drain(..) {
        if v_expr.starts_with("__pyris_chd") {
            new_pre_dyn.push((k, v_expr, append));
        } else {
            let var = format!("__pyris_chd___PYRIS_MW_exc_{lift_idx}");
            lift_idx += 1;
            m.custom_steps
                .push(super::middleware_types::CustomMwStep::Stmt(format!(
                    "let {var} = {v_expr};"
                )));
            new_pre_dyn.push((k, var, append));
        }
    }
    m.pre_dyn = new_pre_dyn;
}

fn wrap_post_steps_with_skip_cond(m: &mut StaticHeaderMw, pred_js: &str) {
    let mut then_steps = Vec::with_capacity(
        m.post.len() + m.post_delete.len() + m.custom_post_steps.len(),
    );
    for (k, v) in m.post.drain(..) {
        then_steps.push(super::middleware_types::CustomPostStep::SetHeader {
            key_expr: format!("{:?}", k.to_ascii_lowercase()),
            val_expr: format!("{v:?}"),
            append: false,
        });
    }
    for k in m.post_delete.drain(..) {
        then_steps.push(super::middleware_types::CustomPostStep::SetHeader {
            key_expr: format!("{:?}", k.to_ascii_lowercase()),
            val_expr: "void 0".to_string(),
            append: false,
        });
    }
    then_steps.append(&mut m.custom_post_steps);
    m.custom_post_steps.push(super::middleware_types::CustomPostStep::If {
        cond: format!("!(({pred_js}) === true)"),
        then_steps,
        else_steps: Vec::new(),
    });
}

fn build_except_some_branches(
    pred_js: String,
    guards: Vec<SomeBranch>,
) -> Option<Vec<SomeBranch>> {
    let mut branches = Vec::with_capacity(2);
    branches.push(SomeBranch::Pred(pred_js));
    if guards.len() == 1 {
        match guards.into_iter().next()? {
            SomeBranch::Any(inner) => branches.extend(inner),
            other => branches.push(other),
        }
    } else {
        branches.push(SomeBranch::All(guards));
    }
    Some(branches)
}

fn unwrap_combine_exprs(
    expr: &oxc_ast::ast::Expression<'_>,
    current_excepts: &[crate::path::ParsedPath],
    mw_path: &crate::path::ParsedPath,
    routes: &[crate::ir::RouteEntry],
    wrapped: &str,
    official: &OfficialMwBindings,
    out: &mut Vec<(Vec<crate::path::ParsedPath>, String)>,
) -> bool {
    use oxc_ast::ast::Expression;
    if let Expression::CallExpression(call) = expr {
        if let Expression::Identifier(callee) = &call.callee {
            let cname = callee.name.as_str();
            if official.combine_every.contains(cname) {
                if call.arguments.is_empty() {
                    return false;
                }
                for arg in &call.arguments {
                    let Some(arg_expr) = arg.as_expression() else {
                        return false;
                    };
                    if !unwrap_combine_exprs(
                        arg_expr,
                        current_excepts,
                        mw_path,
                        routes,
                        wrapped,
                        official,
                        out,
                    ) {
                        return false;
                    }
                }
                return true;
            }
            if official.combine_except.contains(cname) && call.arguments.len() >= 2 {
                let Some(cond_expr) = call.arguments[0].as_expression() else {
                    return false;
                };
                if let Some(ep) = parse_except_condition_paths(cond_expr) {
                    let overlaps_dynamic_route = routes.iter().any(|r| {
                        !r.path.is_static()
                            && mw_path.matches_route_pattern(&r.path)
                            && ep.iter().any(|p| {
                                p.matches_route_pattern(&r.path) || r.path.matches_route_pattern(p)
                            })
                    });
                    if !overlaps_dynamic_route {
                        let mut combined_ep = current_excepts.to_vec();
                        combined_ep.extend(ep);
                        for arg in &call.arguments[1..] {
                            let Some(arg_expr) = arg.as_expression() else {
                                return false;
                            };
                            if !unwrap_combine_exprs(
                                arg_expr,
                                &combined_ep,
                                mw_path,
                                routes,
                                wrapped,
                                official,
                                out,
                            ) {
                                return false;
                            }
                        }
                        return true;
                    }
                }

                // Predicate, mixed `[path, pred]`, or dynamic-route-overlapping static-path `except(...)`:
                // 1) Keep directly fusable single-middleware or multi-guard `except(...)` intact.
                let whole_span = expr.span();
                let whole_js = wrapped[whole_span.start as usize..whole_span.end as usize].to_string();
                if extract_static_header_middleware(&whole_js, official).is_some() {
                    out.push((current_excepts.to_vec(), whole_js));
                    return true;
                }

                // 2) Otherwise, flatten multi-middleware `except(cond, mw1, mw2, ...)`, nested
                //    `except(cond, every(mw1, mw2, ...))`, and nested
                //    `except(cond1, except(cond2, mw))` into sequential `except([...conds], leaf_mw)`
                //    items when every condition is supported and every leaf is fusable.
                if extract_except_condition_pred(cond_expr, wrapped, official).is_some() {
                    let mut base_conds = Vec::new();
                    if !push_except_cond_srcs(cond_expr, wrapped, &mut base_conds) {
                        return false;
                    }
                    let mut leaves = Vec::new();
                    for arg in &call.arguments[1..] {
                        let Some(arg_expr) = arg.as_expression() else {
                            return false;
                        };
                        if !collect_except_leaves(
                            arg_expr,
                            &base_conds,
                            wrapped,
                            official,
                            &mut leaves,
                        ) {
                            return false;
                        }
                    }
                    if leaves.is_empty() {
                        return false;
                    }
                    let mut rewritten_items = Vec::with_capacity(leaves.len());
                    for (leaf_conds, leaf_span) in leaves {
                        let cond_arg = if leaf_conds.len() == 1 {
                            leaf_conds[0].clone()
                        } else {
                            format!("[{}]", leaf_conds.join(", "))
                        };
                        let leaf_js = &wrapped[leaf_span.start as usize..leaf_span.end as usize];
                        let rewritten = format!("{cname}({cond_arg}, {leaf_js})");
                        if extract_static_header_middleware(&rewritten, official).is_none() {
                            return false;
                        }
                        rewritten_items.push((current_excepts.to_vec(), rewritten));
                    }
                    out.extend(rewritten_items);
                    return true;
                }
                return false;
            }
        }
    }
    let span = expr.span();
    let js = wrapped[span.start as usize..span.end as usize].to_string();
    if extract_static_header_middleware(&js, official).is_some() {
        out.push((current_excepts.to_vec(), js));
        true
    } else {
        false
    }
}

fn push_except_cond_srcs(
    cond_expr: &oxc_ast::ast::Expression<'_>,
    wrapped: &str,
    out: &mut Vec<String>,
) -> bool {
    use oxc_ast::ast::Expression;
    use oxc_span::GetSpan;
    let cond_expr = match cond_expr {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };
    if let Expression::ArrayExpression(arr) = cond_expr {
        if arr.elements.is_empty() {
            return false;
        }
        for el in &arr.elements {
            let Some(el_expr) = el.as_expression() else {
                return false;
            };
            let span = el_expr.span();
            out.push(wrapped[span.start as usize..span.end as usize].to_string());
        }
        return true;
    }
    let span = cond_expr.span();
    out.push(wrapped[span.start as usize..span.end as usize].to_string());
    true
}

fn collect_except_leaves(
    expr: &oxc_ast::ast::Expression<'_>,
    current_conds: &[String],
    wrapped: &str,
    official: &OfficialMwBindings,
    out: &mut Vec<(Vec<String>, oxc_span::Span)>,
) -> bool {
    use oxc_ast::ast::Expression;
    use oxc_span::GetSpan;
    let expr = match expr {
        Expression::ParenthesizedExpression(p) => &p.expression,
        other => other,
    };
    if let Expression::CallExpression(call) = expr {
        if let Expression::Identifier(callee) = &call.callee {
            let cname = callee.name.as_str();
            if official.combine_every.contains(cname) {
                if call.arguments.is_empty() {
                    return false;
                }
                for arg in &call.arguments {
                    let Some(arg_expr) = arg.as_expression() else {
                        return false;
                    };
                    if !collect_except_leaves(arg_expr, current_conds, wrapped, official, out) {
                        return false;
                    }
                }
                return true;
            }
            if official.combine_except.contains(cname) && call.arguments.len() >= 2 {
                let Some(inner_cond) = call.arguments[0].as_expression() else {
                    return false;
                };
                if extract_except_condition_pred(inner_cond, wrapped, official).is_none() {
                    return false;
                }
                let mut next_conds = current_conds.to_vec();
                if !push_except_cond_srcs(inner_cond, wrapped, &mut next_conds) {
                    return false;
                }
                for arg in &call.arguments[1..] {
                    let Some(arg_expr) = arg.as_expression() else {
                        return false;
                    };
                    if !collect_except_leaves(arg_expr, &next_conds, wrapped, official, out) {
                        return false;
                    }
                }
                return true;
            }
        }
    }
    out.push((current_conds.to_vec(), expr.span()));
    true
}

fn parse_except_condition_paths(
    expr: &oxc_ast::ast::Expression<'_>,
) -> Option<Vec<crate::path::ParsedPath>> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression};
    match expr {
        Expression::StringLiteral(s) => {
            let raw = s.value.as_str()?;
            let parsed = crate::path::parse_path(raw).ok()?;
            if !super::dispatch::is_simple_static_mw_path(&parsed.raw) {
                return None;
            }
            Some(vec![parsed])
        }
        Expression::ArrayExpression(arr) => {
            if arr.elements.is_empty() {
                return None;
            }
            let mut out = Vec::with_capacity(arr.elements.len());
            for el in &arr.elements {
                let ArrayExpressionElement::StringLiteral(s) = el else {
                    return None;
                };
                let raw = s.value.as_str()?;
                let parsed = crate::path::parse_path(raw).ok()?;
                if !super::dispatch::is_simple_static_mw_path(&parsed.raw) {
                    return None;
                }
                out.push(parsed);
            }
            Some(out)
        }
        _ => None,
    }
}

pub(super) fn normalize_combine_middlewares(app: &AppIR) -> std::borrow::Cow<'_, AppIR> {
    use oxc_ast::ast::{Expression, Statement};

    let official = collect_official_mw_bindings(app);
    if official.combine_every.is_empty() && official.combine_except.is_empty() {
        return std::borrow::Cow::Borrowed(app);
    }

    let mut changed = false;
    let mut new_middlewares = Vec::with_capacity(app.middlewares.len());

    for mw in &app.middlewares {
        if mw.handlers.is_empty() {
            new_middlewares.push(mw.clone());
            continue;
        }
        let mut segments: Vec<(Vec<crate::path::ParsedPath>, Vec<crate::ir::HandlerExpr>)> =
            Vec::new();

        for h in &mw.handlers {
            if h.from_module_scope {
                if let Some((ep, list)) = segments.last_mut().filter(|(ep, _)| ep.is_empty()) {
                    let _ = ep;
                    list.push(h.clone());
                } else {
                    segments.push((Vec::new(), vec![h.clone()]));
                }
                continue;
            }
            let wrapped = format!("({});", h.js_code);
            let allocator = Allocator::default();
            let parsed = Parser::new(&allocator, &wrapped, SourceType::mjs()).parse();
            let unwrapped_kind = if parsed.diagnostics.is_empty() && parsed.program.body.len() == 1
            {
                if let Statement::ExpressionStatement(stmt) = &parsed.program.body[0] {
                    let expr = match &stmt.expression {
                        Expression::ParenthesizedExpression(p) => &p.expression,
                        other => other,
                    };
                    if let Expression::CallExpression(call) = expr {
                        if let Expression::Identifier(callee) = &call.callee {
                            let cname = callee.name.as_str();
                            if official.combine_every.contains(cname)
                                || official.combine_except.contains(cname)
                            {
                                let mut flat = Vec::new();
                                if unwrap_combine_exprs(
                                    expr,
                                    &[],
                                    &mw.path,
                                    &app.routes,
                                    &wrapped,
                                    &official,
                                    &mut flat,
                                ) && !flat.is_empty()
                                {
                                    // Hono's `every()`/`except()` uses `compose()` without `onError`,
                                    // so an inner middleware throwing HTTPException skips outer
                                    // post-next() headers/hooks inside the same `every()`/`except()`.
                                    // Likewise, `cors()` preflight (OPTIONS 204) only replays static
                                    // outer post headers, not dynamic/conditional post hooks.
                                    let mut saw_static_post = false;
                                    let mut saw_dynamic_post = false;
                                    let mut post_before_throw = false;
                                    for (_, js) in &flat {
                                        if let Some(m) =
                                            extract_static_header_middleware(js, &official)
                                        {
                                            let can_throw = !m.bearer_tokens.is_empty()
                                                || !m.basic_auths.is_empty()
                                                || !m.ip_restrictions.is_empty()
                                                || !m.csrf_guards.is_empty()
                                                || !m.jwt_auths.is_empty()
                                                || !m.body_limits.is_empty()
                                                || !m.some_guards.is_empty()
                                                || !m.z_validators.is_empty()
                                                || !m.hono_validators.is_empty()
                                                || m.custom_steps.iter().any(|s| {
                                                    matches!(
                                                        s,
                                                        CustomMwStep::Guard { is_throw: true, .. }
                                                    )
                                                });
                                            if (saw_static_post || saw_dynamic_post) && can_throw {
                                                post_before_throw = true;
                                                break;
                                            }
                                            if saw_dynamic_post && m.cors.is_some() {
                                                post_before_throw = true;
                                                break;
                                            }
                                            if !m.post.is_empty() || !m.post_delete.is_empty() {
                                                saw_static_post = true;
                                            }
                                            if !m.custom_post_steps.is_empty()
                                                || !m.loggers.is_empty()
                                                || !m.timings.is_empty()
                                                || !m.etags.is_empty()
                                                || !m.compresses.is_empty()
                                                || !m.caches.is_empty()
                                                || !m.pretty_jsons.is_empty()
                                            {
                                                saw_dynamic_post = true;
                                            }
                                        }
                                    }
                                    if post_before_throw {
                                        None
                                    } else {
                                        Some(flat)
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(flat_items) = unwrapped_kind {
                changed = true;
                for (idx, (ep, js_code)) in flat_items.into_iter().enumerate() {
                    let expanded_h = crate::ir::HandlerExpr {
                        id: format!("{}__c{idx}", h.id),
                        js_code,
                        from_module_scope: false,
                        form2: None,
                    };
                    if let Some((_, list)) = segments.last_mut().filter(|(p, _)| *p == ep) {
                        list.push(expanded_h);
                    } else {
                        segments.push((ep, vec![expanded_h]));
                    }
                }
            } else if let Some((_, list)) = segments.last_mut().filter(|(p, _)| p.is_empty()) {
                list.push(h.clone());
            } else {
                segments.push((Vec::new(), vec![h.clone()]));
            }
        }

        for (ep, handlers) in segments {
            new_middlewares.push(crate::ir::MiddlewareEntry {
                order: mw.order,
                path: mw.path.clone(),
                base_path: mw.base_path.clone(),
                except_paths: ep,
                handlers,
            });
        }
    }

    if !changed {
        return std::borrow::Cow::Borrowed(app);
    }
    let mut cloned = app.clone();
    cloned.middlewares = new_middlewares;
    std::borrow::Cow::Owned(cloned)
}
