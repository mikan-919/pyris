//! Cycle 67 (v1.1.65): Zero-Context AOT lifting for non-returning route-handler loops
//! (`for`, `for..of`, `for..in`, `while`, `do..while`) and labeled statements (`label: { ... }` /
//! `label: for/while/...`) that mutate `c.header(...)` (overwrite & `{ append: true }`),
//! `c.status(...)`, `c.set(...)`, `setCookie(...)`, or `deleteCookie(...)`.

use std::collections::HashMap;

use oxc_ast::ast::{Expression, ForStatementInit, ForStatementLeft, Statement, VariableDeclarationKind};
use oxc_span::GetSpan;

use super::inliner_cookie::{ParsedCookieCall, parse_cookie_mutation_call};
use super::inliner_ctx::{apply_span_replacements, collect_ctx_replacements};
use super::inliner_lift::lift_simple_block_stmt;
use super::inliner_resp::inline_fast_decode_calls;
use super::inliner_types::{InlineCtx, is_safe_binding_pattern};
use super::middleware_fusion::OfficialMwBindings;

struct LoopCtxState {
    decls: Vec<String>,
    status_var: Option<String>,
    set_header_vars: Vec<(String, String)>,
    append_header_vars: Vec<(String, String)>,
    ctx_set_vars: Vec<(String, String)>,
    promoted_static_keys: Vec<String>,
    counter: usize,
    any_mutation: bool,
}

impl LoopCtxState {
    fn new(start_counter: usize) -> Self {
        Self {
            decls: Vec::new(),
            status_var: None,
            set_header_vars: Vec::new(),
            append_header_vars: Vec::new(),
            ctx_set_vars: Vec::new(),
            promoted_static_keys: Vec::new(),
            counter: start_counter,
            any_mutation: false,
        }
    }

    fn alloc_status_var(&mut self, pre_status: Option<u16>, pre_status_expr: Option<&str>) -> String {
        if let Some(v) = &self.status_var {
            return v.clone();
        }
        let id = self.counter;
        self.counter += 1;
        let var = format!("__pyris_st{id}");
        let init = pre_status_expr
            .map(str::to_string)
            .unwrap_or_else(|| pre_status.unwrap_or(200).to_string());
        self.decls.push(format!("let {var} = {init};"));
        self.status_var = Some(var.clone());
        self.any_mutation = true;
        var
    }

    fn alloc_set_header_var(
        &mut self,
        low_key: &str,
        extra_headers: &[(String, String)],
        dyn_headers: &[(String, String, bool)],
    ) -> Option<String> {
        if self.append_header_vars.iter().any(|(k, _)| k == low_key) {
            return None;
        }
        if dyn_headers
            .iter()
            .any(|(dk, _, app)| dk.starts_with('\0') || (*app && dk == low_key))
        {
            return None;
        }
        if let Some((_, v)) = self.set_header_vars.iter().find(|(k, _)| k == low_key) {
            return Some(v.clone());
        }
        let id = self.counter;
        self.counter += 1;
        let var = format!("__pyris_chd{id}");
        let prev_static = extra_headers
            .iter()
            .rev()
            .find(|(ek, _)| ek.eq_ignore_ascii_case(low_key))
            .map(|(_, v)| v.clone());
        if let Some(prev_val) = prev_static {
            self.promoted_static_keys.push(low_key.to_string());
            self.decls.push(format!("let {var} = {prev_val:?};"));
        } else {
            self.decls.push(format!("let {var};"));
        }
        self.set_header_vars.push((low_key.to_string(), var.clone()));
        self.any_mutation = true;
        Some(var)
    }

    fn alloc_append_header_var(&mut self, low_key: &str) -> Option<String> {
        if self.set_header_vars.iter().any(|(k, _)| k == low_key) {
            return None;
        }
        if let Some((_, v)) = self.append_header_vars.iter().find(|(k, _)| k == low_key) {
            return Some(v.clone());
        }
        let id = self.counter;
        self.counter += 1;
        let var = format!("__pyris_cha{id}");
        self.decls.push(format!("const {var} = [];"));
        self.append_header_vars.push((low_key.to_string(), var.clone()));
        self.any_mutation = true;
        Some(var)
    }

    fn alloc_ctx_set_var(
        &mut self,
        key: &str,
        handler_ctx_vars: &HashMap<String, String>,
        active_promoted_vars: &[(String, String)],
    ) -> String {
        if let Some((_, v)) = self.ctx_set_vars.iter().find(|(k, _)| k == key) {
            return v.clone();
        }
        let var = if let Some(existing) = handler_ctx_vars.get(key) {
            existing.clone()
        } else {
            let id = self.counter;
            self.counter += 1;
            let v = format!("__pyris_cv{id}");
            if let Some((_, prev_ident)) = active_promoted_vars.iter().rev().find(|(k, _)| k == key)
            {
                self.decls.push(format!("let {v} = {prev_ident};"));
            } else {
                self.decls.push(format!("let {v};"));
            }
            v
        };
        self.ctx_set_vars.push((key.to_string(), var.clone()));
        self.any_mutation = true;
        var
    }
}

fn rewrite_expr(
    expr: &Expression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<String> {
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

fn is_undefined_expr(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::Identifier(id) => id.name.as_str() == "undefined",
        Expression::UnaryExpression(u) => {
            matches!(u.operator, oxc_ast::ast::UnaryOperator::Void)
        }
        _ => false,
    }
}

fn parse_header_append_opt(arg: &oxc_ast::ast::Argument<'_>) -> Option<bool> {
    let Expression::ObjectExpression(obj) = arg.as_expression()? else {
        return None;
    };
    let mut append = false;
    for prop in &obj.properties {
        let oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let k = match &p.key {
            oxc_ast::ast::PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            oxc_ast::ast::PropertyKey::StringLiteral(s) => s.value.as_str()?,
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
    Some(append)
}

#[allow(clippy::too_many_arguments)]
fn try_rewrite_ctx_call_stmt(
    call: &oxc_ast::ast::CallExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: Option<&str>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    handler_ctx_vars: &HashMap<String, String>,
    state: &mut LoopCtxState,
    has_user_call: &mut bool,
) -> Option<Option<String>> {
    // 1. `setCookie(c, ...)` / `deleteCookie(c, ...)`
    if let Some(official) = official_mw {
        if let Some(cookie_res) = parse_cookie_mutation_call(call, c_name, official) {
            let parsed = cookie_res.ok()?;
            let arr = state.alloc_append_header_var("set-cookie")?;
            let stmt_js = match parsed {
                ParsedCookieCall::Static(cookie) => format!("{arr}.push({cookie:?});"),
                ParsedCookieCall::Dynamic {
                    final_name,
                    val_expr,
                    attrs_suffix,
                } => {
                    let val_js = rewrite_expr(val_expr, ctx, wrapped, has_user_call)?;
                    format!(
                        "{arr}.push({final_name:?} + \"=\" + encodeURIComponent({val_js}) + {attrs_suffix:?});"
                    )
                }
            };
            return Some(Some(stmt_js));
        }
    }

    // 2. `c.header(...)` / `c.status(...)` / `c.set(...)`
    let Expression::StaticMemberExpression(sm) = &call.callee else {
        return Some(None);
    };
    let Expression::Identifier(obj) = &sm.object else {
        return Some(None);
    };
    if obj.name.as_str() != c_name {
        return Some(None);
    }

    match sm.property.name.as_str() {
        "status" if call.arguments.len() == 1 => {
            let arg_expr = call.arguments[0].as_expression()?;
            let expr_js = rewrite_expr(arg_expr, ctx, wrapped, has_user_call)?;
            let var = state.alloc_status_var(pre_status, pre_status_expr);
            Some(Some(format!("{var} = {expr_js};")))
        }
        "set" if call.arguments.len() == 2 => {
            let Some(Expression::StringLiteral(k)) = call.arguments[0].as_expression() else {
                return None;
            };
            let key = k.value.as_str()?;
            let val_expr = call.arguments[1].as_expression()?;
            let val_js = rewrite_expr(val_expr, ctx, wrapped, has_user_call)?;
            let var = state.alloc_ctx_set_var(key, handler_ctx_vars, active_promoted_vars);
            Some(Some(format!("{var} = {val_js};")))
        }
        "header" if (2..=3).contains(&call.arguments.len()) => {
            let Some(Expression::StringLiteral(k)) = call.arguments[0].as_expression() else {
                return None;
            };
            let low = k.value.as_str()?.to_ascii_lowercase();
            if low == "content-type" {
                return None;
            }
            let val_expr = call.arguments[1].as_expression()?;
            if is_undefined_expr(val_expr) {
                return None;
            }
            let append = if call.arguments.len() == 3 {
                parse_header_append_opt(&call.arguments[2])?
            } else {
                false
            };
            let val_js = rewrite_expr(val_expr, ctx, wrapped, has_user_call)?;
            if append || low == "set-cookie" {
                let arr = state.alloc_append_header_var(&low)?;
                if matches!(val_expr, Expression::StringLiteral(_) | Expression::TemplateLiteral(_)) {
                    Some(Some(format!("{arr}.push({val_js});")))
                } else {
                    let id = state.counter;
                    state.counter += 1;
                    let tmp = format!("__pyris_av{id}");
                    Some(Some(format!(
                        "{{ const {tmp} = {val_js}; if ({tmp} !== undefined) {arr}.push({tmp}); }}"
                    )))
                }
            } else {
                let var = state.alloc_set_header_var(&low, extra_headers, dyn_headers)?;
                Some(Some(format!("{var} = {val_js};")))
            }
        }
        _ => Some(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_stmt(
    stmt: &Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: Option<&str>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    handler_ctx_vars: &HashMap<String, String>,
    state: &mut LoopCtxState,
    has_user_call: &mut bool,
) -> Option<String> {
    macro_rules! rec {
        ($s:expr) => {
            rewrite_stmt(
                $s,
                ctx,
                wrapped,
                c_name,
                official_mw,
                pre_status,
                pre_status_expr,
                extra_headers,
                dyn_headers,
                active_promoted_vars,
                handler_ctx_vars,
                state,
                has_user_call,
            )?
        };
    }

    match stmt {
        Statement::EmptyStatement(_) => Some(";".to_string()),
        Statement::BreakStatement(bs) => Some(match &bs.label {
            Some(l) => format!("break {};", l.name.as_str()),
            None => "break;".to_string(),
        }),
        Statement::ContinueStatement(cs) => Some(match &cs.label {
            Some(l) => format!("continue {};", l.name.as_str()),
            None => "continue;".to_string(),
        }),
        Statement::BlockStatement(blk) => {
            let mut parts = Vec::with_capacity(blk.body.len());
            for s in &blk.body {
                parts.push(rec!(s));
            }
            Some(format!("{{ {} }}", parts.join(" ")))
        }
        Statement::LabeledStatement(ls) => {
            let body_js = rec!(&ls.body);
            Some(format!("{}: {body_js}", ls.label.name.as_str()))
        }
        Statement::IfStatement(ifs) => {
            let test_js = rewrite_expr(&ifs.test, ctx, wrapped, has_user_call)?;
            let cons_js = rec!(&ifs.consequent);
            if let Some(alt) = &ifs.alternate {
                let alt_js = rec!(alt);
                Some(format!("if ({test_js}) {cons_js} else {alt_js}"))
            } else {
                Some(format!("if ({test_js}) {cons_js}"))
            }
        }
        Statement::WhileStatement(ws) => {
            let test_js = rewrite_expr(&ws.test, ctx, wrapped, has_user_call)?;
            let body_js = rec!(&ws.body);
            Some(format!("while ({test_js}) {body_js}"))
        }
        Statement::DoWhileStatement(dw) => {
            let body_js = rec!(&dw.body);
            let test_js = rewrite_expr(&dw.test, ctx, wrapped, has_user_call)?;
            Some(format!("do {body_js} while ({test_js});"))
        }
        Statement::ForStatement(fs) => {
            let init_js = match &fs.init {
                None => String::new(),
                Some(ForStatementInit::VariableDeclaration(vd)) => {
                    if vd.kind == VariableDeclarationKind::Var {
                        return None;
                    }
                    let mut reps = Vec::new();
                    for d in &vd.declarations {
                        if !is_safe_binding_pattern(&d.id, c_name) {
                            return None;
                        }
                        if let Some(init) = &d.init {
                            if !collect_ctx_replacements(init, ctx, &mut reps, has_user_call) {
                                return None;
                            }
                        }
                    }
                    let raw = inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        vd.span(),
                        reps,
                    )?);
                    raw.trim_end_matches(';').to_string()
                }
                Some(init_expr) => {
                    let expr = init_expr.as_expression()?;
                    rewrite_expr(expr, ctx, wrapped, has_user_call)?
                }
            };
            let test_js = match &fs.test {
                Some(t) => rewrite_expr(t, ctx, wrapped, has_user_call)?,
                None => String::new(),
            };
            let update_js = match &fs.update {
                Some(u) => rewrite_expr(u, ctx, wrapped, has_user_call)?,
                None => String::new(),
            };
            let body_js = rec!(&fs.body);
            Some(format!("for ({init_js}; {test_js}; {update_js}) {body_js}"))
        }
        Statement::ForOfStatement(fo) => {
            let left_js = rewrite_for_left(&fo.left, ctx, wrapped, c_name, has_user_call)?;
            let right_js = rewrite_expr(&fo.right, ctx, wrapped, has_user_call)?;
            let body_js = rec!(&fo.body);
            let kw = if fo.r#await { "for await" } else { "for" };
            Some(format!("{kw} ({left_js} of {right_js}) {body_js}"))
        }
        Statement::ForInStatement(fi) => {
            let left_js = rewrite_for_left(&fi.left, ctx, wrapped, c_name, has_user_call)?;
            let right_js = rewrite_expr(&fi.right, ctx, wrapped, has_user_call)?;
            let body_js = rec!(&fi.body);
            Some(format!("for ({left_js} in {right_js}) {body_js}"))
        }
        Statement::SwitchStatement(sw) => {
            let disc_js = rewrite_expr(&sw.discriminant, ctx, wrapped, has_user_call)?;
            let mut cases_js = Vec::with_capacity(sw.cases.len());
            for case in &sw.cases {
                let head = if let Some(test) = &case.test {
                    let t = rewrite_expr(test, ctx, wrapped, has_user_call)?;
                    format!("case {t}:")
                } else {
                    "default:".to_string()
                };
                let mut body = Vec::with_capacity(case.consequent.len());
                for cs in &case.consequent {
                    body.push(rec!(cs));
                }
                cases_js.push(format!("{head} {}", body.join(" ")));
            }
            Some(format!("switch ({disc_js}) {{ {} }}", cases_js.join(" ")))
        }
        Statement::TryStatement(ts) => rewrite_try_stmt(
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
            handler_ctx_vars,
            state,
            has_user_call,
        ),
        Statement::ExpressionStatement(es) => {
            if ctx.allow_await {
                if let Expression::AwaitExpression(aw) = &es.expression {
                    if let Expression::CallExpression(call) = &aw.argument {
                        if let Some(parsed) = official_mw.and_then(|official| {
                            super::inliner_cookie::parse_signed_cookie_mutation_call(
                                call, c_name, official,
                            )
                        }) {
                            let super::inliner_cookie::ParsedSignedCookieCall {
                                final_name,
                                val_expr,
                                sec_expr,
                                attrs_suffix,
                            } = parsed.ok()?;
                            let val_js = rewrite_expr(val_expr, ctx, wrapped, has_user_call)?;
                            let sec_js = rewrite_expr(sec_expr, ctx, wrapped, has_user_call)?;
                            let arr = state.alloc_append_header_var("set-cookie")?;
                            return Some(format!(
                                "{arr}.push(await __pyris_sign_cookie({final_name:?}, {val_js}, {sec_js}, {attrs_suffix:?}));"
                            ));
                        }
                    }
                }
            }
            if let Expression::CallExpression(call) = &es.expression {
                if let Some(rewritten) = try_rewrite_ctx_call_stmt(
                    call,
                    ctx,
                    wrapped,
                    c_name,
                    official_mw,
                    pre_status,
                    pre_status_expr,
                    extra_headers,
                    dyn_headers,
                    active_promoted_vars,
                    handler_ctx_vars,
                    state,
                    has_user_call,
                )? {
                    return Some(rewritten);
                }
            }
            lift_simple_block_stmt(stmt, ctx, wrapped, c_name, has_user_call)
        }
        Statement::VariableDeclaration(vd) => {
            if vd.kind == VariableDeclarationKind::Var {
                return None;
            }
            lift_simple_block_stmt(stmt, ctx, wrapped, c_name, has_user_call)
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_try_stmt(
    ts: &oxc_ast::ast::TryStatement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: Option<&str>,
    extra_headers: &[(String, String)],
    dyn_headers: &[(String, String, bool)],
    active_promoted_vars: &[(String, String)],
    handler_ctx_vars: &HashMap<String, String>,
    state: &mut LoopCtxState,
    has_user_call: &mut bool,
) -> Option<String> {
    let mut rewrite_slice = |stmts: &[Statement<'_>]| -> Option<String> {
        let mut parts = Vec::with_capacity(stmts.len());
        for s in stmts {
            parts.push(rewrite_stmt(
                s,
                ctx,
                wrapped,
                c_name,
                official_mw,
                pre_status,
                pre_status_expr,
                extra_headers,
                dyn_headers,
                active_promoted_vars,
                handler_ctx_vars,
                state,
                has_user_call,
            )?);
        }
        Some(format!("{{ {} }}", parts.join(" ")))
    };
    let try_js = rewrite_slice(&ts.block.body)?;
    let mut out = format!("try {try_js}");
    if let Some(h) = &ts.handler {
        let param_js = match &h.param {
            None => String::new(),
            Some(p) => {
                if !is_safe_binding_pattern(&p.pattern, c_name) {
                    return None;
                }
                format!(" ({})", &wrapped[p.pattern.span().start as usize..p.pattern.span().end as usize])
            }
        };
        let catch_js = rewrite_slice(&h.body.body)?;
        out.push_str(&format!(" catch{param_js} {catch_js}"));
    }
    if let Some(f) = &ts.finalizer {
        let fin_js = rewrite_slice(&f.body)?;
        out.push_str(&format!(" finally {fin_js}"));
    }
    Some(out)
}

fn rewrite_for_left(
    left: &ForStatementLeft<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    has_user_call: &mut bool,
) -> Option<String> {
    match left {
        ForStatementLeft::VariableDeclaration(vd) => {
            if vd.kind == VariableDeclarationKind::Var {
                return None;
            }
            for d in &vd.declarations {
                if !is_safe_binding_pattern(&d.id, c_name) {
                    return None;
                }
            }
            let raw = &wrapped[vd.span().start as usize..vd.span().end as usize];
            Some(raw.trim_end_matches(';').to_string())
        }
        _ => {
            let span = left.span();
            let raw = &wrapped[span.start as usize..span.end as usize];
            if raw.trim() == c_name {
                return None;
            }
            let _ = (ctx, has_user_call);
            Some(raw.to_string())
        }
    }
}

/// Lift a non-returning loop or labeled statement mutating `c.header(...)`, `c.status(...)`,
/// `c.set(...)`, `setCookie(...)`, or `deleteCookie(...)` into Zero-Context JS.
#[allow(clippy::too_many_arguments)]
pub(super) fn lift_conditional_ctx_loop_or_labeled(
    stmt: &Statement<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    c_name: &str,
    official_mw: Option<&OfficialMwBindings>,
    pre_status: Option<u16>,
    pre_status_expr: &mut Option<String>,
    extra_headers: &mut Vec<(String, String)>,
    dyn_headers: &mut Vec<(String, String, bool)>,
    active_promoted_vars: &mut Vec<(String, String)>,
    handler_ctx_vars: &mut HashMap<String, String>,
    cond_var_counter: &mut usize,
    has_user_call: &mut bool,
) -> Option<String> {
    let cur_ctx = InlineCtx {
        promoted_vars: active_promoted_vars.as_slice(),
        ..ctx
    };
    let mut state = LoopCtxState::new(*cond_var_counter);
    let mut local_has_user_call = *has_user_call;
    let body_js = rewrite_stmt(
        stmt,
        cur_ctx,
        wrapped,
        c_name,
        official_mw,
        pre_status,
        pre_status_expr.as_deref(),
        extra_headers,
        dyn_headers,
        active_promoted_vars,
        handler_ctx_vars,
        &mut state,
        &mut local_has_user_call,
    )?;

    if !state.any_mutation {
        return None;
    }

    // Soundness: if this loop/labeled stmt mutates `c.set(key, ...)` AND also reads `c.get`/`c.var`
    // for that same key inside the statement, fall back so iteration-visible reads remain exact.
    if !state.ctx_set_vars.is_empty() {
        let span = stmt.span();
        let slice = &wrapped[span.start as usize..span.end as usize];
        let reads_any_ctx =
            slice.contains(&format!("{c_name}.get(")) || slice.contains(&format!("{c_name}.var"));
        if reads_any_ctx {
            for (k, _) in &state.ctx_set_vars {
                if slice.contains(&format!("\"{k}\""))
                    || slice.contains(&format!("'{k}'"))
                    || slice.contains(&format!(".{k}"))
                {
                    return None;
                }
            }
        }
    }

    // Commit transactional mutations
    *cond_var_counter = state.counter;
    *has_user_call = local_has_user_call;
    if let Some(st_var) = state.status_var {
        *pre_status_expr = Some(st_var);
    }
    for pk in &state.promoted_static_keys {
        extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(pk));
    }
    for (k, var) in state.set_header_vars {
        dyn_headers.push((k, var, false));
    }
    for (k, var) in state.append_header_vars {
        dyn_headers.push((k, var, true));
    }
    for (k, var) in state.ctx_set_vars {
        if !handler_ctx_vars.contains_key(&k) {
            handler_ctx_vars.insert(k.clone(), var.clone());
            active_promoted_vars.push((k, var));
        }
    }

    let mut out = String::new();
    for d in state.decls {
        out.push_str(&d);
        out.push(' ');
    }
    out.push_str(&body_js);
    Some(out)
}
