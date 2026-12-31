//! Response expression, status/headers init, and `throw` parsing for the Zero-Context handler inliner.

use std::collections::{HashMap, HashSet};

use oxc_span::GetSpan;

use crate::jsx_aot::{self, JsxContext, JsxRendererMw};

use super::inliner::{
    InlineCtx, InlineKind, InlineResponse, collect_proxy_init_replacements,
};
use super::inliner_ctx::{apply_span_replacements, collect_ctx_replacements, js_has_free_ident};
use super::inliner_placeholder::simplify_header_coalesce;
use super::json_aot::{try_compile_fast_json_template, try_pre_serialize_json_expr};

/// Cycle 83: Parse Hono `HeaderRecord` (`Record<string, string | string[]>`) for the 3rd argument
/// of `c.text` / `c.json` / `c.html` / `c.body` / `c.newResponse`.
/// Unlike Web Standards `HeadersInit`, Hono's 3rd-arg `HeaderRecord`:
/// - expands `string[]` values by deleting any prior value for the key and appending each element;
/// - replaces any prior value (including `Set-Cookie`) on static/array/string entries;
/// - skips `undefined` entries without clearing prior values;
/// - folds all-static arrays into `static_hdrs` (zero runtime overhead) when no prior dynamic
///   headers can collide with `Set-Cookie`.
pub(super) fn parse_header_record_object_expr(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
    has_prior_dyn_headers: bool,
) -> Option<(Vec<(String, String)>, Vec<(String, String, bool)>, Vec<String>)> {
    use oxc_ast::ast::{BinaryOperator, Expression, ObjectPropertyKind, PropertyKey, UnaryOperator};
    let mut static_hdrs = Vec::new();
    let mut dyn_hdrs = Vec::new();
    let mut clear_static_keys = Vec::new();

    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        let low = key.to_ascii_lowercase();

        match &p.value {
            Expression::Identifier(id) if id.name.as_str() == "undefined" => {
                continue;
            }
            Expression::UnaryExpression(ue) if ue.operator == UnaryOperator::Void => {
                continue;
            }
            Expression::StringLiteral(v) => {
                let s = v.value.as_str()?.to_string();
                clear_static_keys.push(low.clone());
                if low == "set-cookie" && has_prior_dyn_headers {
                    dyn_hdrs.push((low, format!("{s:?}"), false));
                } else {
                    static_hdrs.push((low, s));
                }
            }
            Expression::ArrayExpression(arr) => {
                clear_static_keys.push(low.clone());
                if arr.elements.is_empty() {
                    dyn_hdrs.push((low, "undefined".to_string(), false));
                    continue;
                }
                let mut static_vals: Option<Vec<String>> = Some(Vec::with_capacity(arr.elements.len()));
                let mut exprs = Vec::with_capacity(arr.elements.len());
                for el in &arr.elements {
                    let el_expr = el.as_expression()?;
                    exprs.push(el_expr);
                    if let (Some(svs), Expression::StringLiteral(s)) = (&mut static_vals, el_expr) {
                        svs.push(s.value.as_str()?.to_string());
                    } else {
                        static_vals = None;
                    }
                }
                if let Some(svs) = static_vals
                    && (low != "set-cookie" || !has_prior_dyn_headers)
                {
                    if low == "set-cookie" {
                        for sv in svs {
                            static_hdrs.push((low.clone(), sv));
                        }
                    } else {
                        static_hdrs.push((low, svs.join(", ")));
                    }
                } else {
                    for (i, el_expr) in exprs.into_iter().enumerate() {
                        let elem_js = if let Expression::StringLiteral(s) = el_expr {
                            format!("{:?}", s.value.as_str()?)
                        } else {
                            let mut reps = Vec::new();
                            if !collect_ctx_replacements(el_expr, ctx, &mut reps, has_user_call) {
                                return None;
                            }
                            inline_fast_decode_calls(&apply_span_replacements(
                                wrapped,
                                el_expr.span(),
                                reps,
                            )?)
                        };
                        dyn_hdrs.push((low.clone(), elem_js, i > 0));
                    }
                }
            }
            _ => {
                let mut reps = Vec::new();
                if !collect_ctx_replacements(&p.value, ctx, &mut reps, has_user_call) {
                    return None;
                }
                let val_js = inline_fast_decode_calls(&apply_span_replacements(
                    wrapped,
                    p.value.span(),
                    reps,
                )?);
                let provably_string = matches!(&p.value, Expression::TemplateLiteral(_))
                    || matches!(
                        &p.value,
                        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition
                    )
                    || matches!(
                        &p.value,
                        Expression::LogicalExpression(l)
                            if matches!(&l.right, Expression::StringLiteral(_) | Expression::TemplateLiteral(_))
                    );
                if provably_string {
                    clear_static_keys.push(low.clone());
                    dyn_hdrs.push((low, val_js, false));
                } else {
                    dyn_hdrs.push((low, format!("\x01{val_js}"), false));
                }
            }
        }
    }
    Some((static_hdrs, dyn_hdrs, clear_static_keys))
}

pub(super) fn parse_headers_object_expr(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut static_hdrs = Vec::new();
    let mut dyn_hdrs = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        let low = key.to_ascii_lowercase();
        if let Expression::StringLiteral(v) = &p.value {
            static_hdrs.push((low, v.value.as_str()?.to_string()));
        } else {
            let mut reps = Vec::new();
            if !collect_ctx_replacements(&p.value, ctx, &mut reps, has_user_call) {
                return None;
            }
            let val_js = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                p.value.span(),
                reps,
            )?);
            dyn_hdrs.push((low, val_js, false));
        }
    }
    Some((static_hdrs, dyn_hdrs))
}

/// Cycle 82: Parse Web Standards `HeadersInit` (`{ k: v }`, `[[k, v], ...]`, or `new Headers(init?)`).
/// Unique static entries (and all-static `Set-Cookie` entries) fold into `static_hdrs` for zero-cost
/// compile-time `__HDR_N` pooling; duplicate or dynamic tuple entries emit into `dyn_hdrs` with
/// `append = true` to preserve exact Web Standards `Headers` ordering and comma-joining.
pub(super) fn parse_headers_init_expr(
    expr: &oxc_ast::ast::Expression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::{ArrayExpressionElement, Expression};
    match expr {
        Expression::ObjectExpression(hobj) => {
            parse_headers_object_expr(hobj, ctx, wrapped, has_user_call)
        }
        Expression::NewExpression(ne) => {
            if !matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Headers") {
                return None;
            }
            match ne.arguments.len() {
                0 => Some((Vec::new(), Vec::new())),
                1 => parse_headers_init_expr(
                    ne.arguments[0].as_expression()?,
                    ctx,
                    wrapped,
                    has_user_call,
                ),
                _ => None,
            }
        }
        Expression::ArrayExpression(arr) => {
            let mut entries: Vec<(Option<String>, String, Option<String>, String)> =
                Vec::with_capacity(arr.elements.len());
            let mut key_counts: HashMap<String, usize> = HashMap::new();
            let mut key_has_dyn_val: HashSet<String> = HashSet::new();
            let mut has_dyn_key = false;

            for el in &arr.elements {
                let ArrayExpressionElement::ArrayExpression(pair) = el else {
                    return None;
                };
                if pair.elements.len() != 2 {
                    return None;
                }
                let k_expr = pair.elements[0].as_expression()?;
                let v_expr = pair.elements[1].as_expression()?;

                let (static_k, k_js) = if let Expression::StringLiteral(ks) = k_expr {
                    let low = ks.value.as_str()?.to_ascii_lowercase();
                    *key_counts.entry(low.clone()).or_insert(0) += 1;
                    (Some(low), String::new())
                } else {
                    has_dyn_key = true;
                    let mut kreps = Vec::new();
                    if !collect_ctx_replacements(k_expr, ctx, &mut kreps, has_user_call) {
                        return None;
                    }
                    let kj = inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        k_expr.span(),
                        kreps,
                    )?);
                    (None, format!("\0{kj}"))
                };

                let (static_v, v_js) = if let Expression::StringLiteral(vs) = v_expr {
                    let raw = vs.value.as_str()?.to_string();
                    let quoted = format!("{raw:?}");
                    (Some(raw), quoted)
                } else {
                    if let Some(ref low) = static_k {
                        key_has_dyn_val.insert(low.clone());
                    }
                    let mut vreps = Vec::new();
                    if !collect_ctx_replacements(v_expr, ctx, &mut vreps, has_user_call) {
                        return None;
                    }
                    let vj = inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        v_expr.span(),
                        vreps,
                    )?);
                    (None, vj)
                };

                entries.push((static_k, k_js, static_v, v_js));
            }

            let mut static_hdrs = Vec::new();
            let mut dyn_hdrs = Vec::new();
            for (static_k, k_js, static_v, v_js) in entries {
                if !has_dyn_key
                    && let (Some(low), Some(sv)) = (&static_k, &static_v)
                    && !key_has_dyn_val.contains(low)
                    && (key_counts.get(low).copied().unwrap_or(0) == 1 || low == "set-cookie")
                {
                    static_hdrs.push((low.clone(), sv.clone()));
                } else {
                    let dk = static_k.unwrap_or(k_js);
                    dyn_hdrs.push((dk, v_js, true));
                }
            }
            Some((static_hdrs, dyn_hdrs))
        }
        _ => None,
    }
}

pub(super) fn parse_response_init_expr(
    obj: &oxc_ast::ast::ObjectExpression<'_>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(u16, Option<String>, Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let mut status = 200u16;
    let mut status_expr: Option<String> = None;
    let mut static_hdrs = Vec::new();
    let mut dyn_hdrs = Vec::new();
    for prop in &obj.properties {
        let ObjectPropertyKind::ObjectProperty(p) = prop else {
            return None;
        };
        let key = match &p.key {
            PropertyKey::StaticIdentifier(id) => id.name.as_str(),
            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                s.value.as_str()?
            }
            _ => return None,
        };
        match key {
            "status" => {
                if let Expression::NumericLiteral(n) = &p.value {
                    let v = n.value;
                    if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
                        status = v as u16;
                        status_expr = None;
                    } else {
                        return None;
                    }
                } else {
                    let mut reps = Vec::new();
                    if !collect_ctx_replacements(&p.value, ctx, &mut reps, has_user_call) {
                        return None;
                    }
                    status_expr = Some(inline_fast_decode_calls(&apply_span_replacements(
                        wrapped,
                        p.value.span(),
                        reps,
                    )?));
                }
            }
            "headers" => {
                let (sh, dh) = parse_headers_init_expr(&p.value, ctx, wrapped, has_user_call)?;
                static_hdrs.extend(sh);
                dyn_hdrs.extend(dh);
            }
            _ => return None,
        }
    }
    Some((status, status_expr, static_hdrs, dyn_hdrs))
}

/// Optimization 11: Inline `%` fast check around `__pyris_decode(__sN)` so non-encoded
/// dynamic params avoid a JS function call frame on the hot path.
pub(super) fn inline_fast_decode_calls(src: &str) -> String {
    const PAT: &str = "__pyris_decode(";
    let mut out = String::with_capacity(src.len() + 32);
    let mut rest = src;
    while let Some(idx) = rest.find(PAT) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + PAT.len()..];
        if let Some(close) = after.find(')') {
            let arg = &after[..close];
            if arg.starts_with("__s")
                && arg.len() > 3
                && arg[3..].bytes().all(|b| b.is_ascii_digit())
            {
                let after_close = &after[close + 1..];
                if (out.ends_with('(') && after_close.starts_with(')'))
                    || (out.ends_with("${") && after_close.starts_with('}'))
                    || (out.ends_with("= ") && after_close.starts_with(';'))
                {
                    out.push_str(&format!(
                        "{arg}.indexOf(\"%\") === -1 ? {arg} : __pyris_decode({arg})"
                    ));
                } else {
                    out.push_str(&format!(
                        "({arg}.indexOf(\"%\") === -1 ? {arg} : __pyris_decode({arg}))"
                    ));
                }
                rest = after_close;
                continue;
            }
        }
        out.push_str(PAT);
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(super) fn parse_static_status_arg(arg: &oxc_ast::ast::Argument<'_>) -> Option<u16> {
    use oxc_ast::ast::Expression;
    if let Some(Expression::NumericLiteral(n)) = arg.as_expression() {
        let v = n.value;
        if v.fract() == 0.0 && (100.0..=599.0).contains(&v) {
            return Some(v as u16);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub(super) enum PreambleItem {
    Const { lhs: String, init: String },
    Stmt(String),
}

pub(super) fn render_preamble_items(items: Vec<PreambleItem>) -> Vec<String> {
    items
        .into_iter()
        .map(|item| match item {
            PreambleItem::Const { lhs, init } => {
                inline_fast_decode_calls(&format!("const {lhs} = {init};"))
            }
            PreambleItem::Stmt(s) => format!("{};", inline_fast_decode_calls(&s)),
        })
        .collect()
}

fn unwrap_ts_expr<'a>(mut expr: &'a oxc_ast::ast::Expression<'a>) -> &'a oxc_ast::ast::Expression<'a> {
    use oxc_ast::ast::Expression;
    loop {
        match expr {
            Expression::TSAsExpression(e) => expr = &e.expression,
            Expression::TSSatisfiesExpression(e) => expr = &e.expression,
            Expression::TSNonNullExpression(e) => expr = &e.expression,
            Expression::ParenthesizedExpression(e) => expr = &e.expression,
            _ => return expr,
        }
    }
}

/// Cycle 79 + Cycle 81: Parse `new Response(body?, init?)` or `Response.json(data, init?)` inside
/// `new HTTPException(status, { res })`. Returns `(body_expr, res_static_headers, res_dyn_headers)`
/// where `Response.json(...)` adds `"content-type": "application/json;charset=utf-8"` unless overridden.
fn parse_http_exception_res_expr<'a>(
    expr: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<(String, Vec<(String, String)>, Vec<(String, String, bool)>)> {
    use oxc_ast::ast::Expression;
    use std::collections::HashSet;

    let parse_init_headers = |arg: &'a oxc_ast::ast::Argument<'a>,
                              has_user_call: &mut bool|
     -> Option<(Vec<(String, String)>, Vec<(String, String, bool)>)> {
        let Expression::ObjectExpression(init_obj) = arg.as_expression()? else {
            return None;
        };
        let (_, res_status_expr, static_hdrs, mut dyn_hdrs) =
            parse_response_init_expr(init_obj, ctx, wrapped, has_user_call)?;
        // HTTPException ignores `res.status`; bail if `res` init has a dynamic status expression
        // so dropping it cannot skip side effects.
        if res_status_expr.is_some() {
            return None;
        }
        // Hono's `c.newResponse(res.body, res)` appends `Set-Cookie` headers rather than
        // replacing preceding `c.header("Set-Cookie", ...)` values.
        for (k, _, append) in &mut dyn_hdrs {
            if k.eq_ignore_ascii_case("set-cookie") {
                *append = true;
            }
        }
        Some((static_hdrs, dyn_hdrs))
    };

    if let Expression::NewExpression(ne) = expr {
        if matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
            && ne.arguments.len() <= 2
        {
            let (res_static_hdrs, res_dyn_hdrs) = if ne.arguments.len() == 2 {
                parse_init_headers(&ne.arguments[1], has_user_call)?
            } else {
                (Vec::new(), Vec::new())
            };
            let body_expr = if ne.arguments.is_empty() {
                "null".to_string()
            } else {
                let arg_expr = ne.arguments[0].as_expression()?;
                let mut reps = Vec::new();
                if !collect_ctx_replacements(arg_expr, ctx, &mut reps, has_user_call) {
                    return None;
                }
                inline_fast_decode_calls(&apply_span_replacements(wrapped, arg_expr.span(), reps)?)
            };
            return Some((body_expr, res_static_hdrs, res_dyn_hdrs));
        }
        return None;
    }

    if let Expression::CallExpression(call) = expr {
        let Expression::StaticMemberExpression(mem) = &call.callee else {
            return None;
        };
        let Expression::Identifier(obj) = &mem.object else {
            return None;
        };
        if obj.name.as_str() == "Response"
            && mem.property.name.as_str() == "json"
            && (1..=2).contains(&call.arguments.len())
        {
            let (mut res_static_hdrs, res_dyn_hdrs) = if call.arguments.len() == 2 {
                parse_init_headers(&call.arguments[1], has_user_call)?
            } else {
                (Vec::new(), Vec::new())
            };
            let has_ct = res_static_hdrs
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                || res_dyn_hdrs
                    .iter()
                    .any(|(k, _, _)| k.eq_ignore_ascii_case("content-type"));
            if !has_ct {
                res_static_hdrs.push((
                    "content-type".to_string(),
                    "application/json;charset=utf-8".to_string(),
                ));
            }
            let arg_expr = call.arguments[0].as_expression()?;
            let mut reps = Vec::new();
            if !collect_ctx_replacements(arg_expr, ctx, &mut reps, has_user_call) {
                return None;
            }
            let rewritten = apply_span_replacements(wrapped, arg_expr.span(), reps)?;
            let mut safe_raw_vars: HashSet<&str> = ctx
                .params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if ctx
                .promoted_vars
                .iter()
                .any(|(_, v)| v == "__pyris_req_id")
            {
                safe_raw_vars.insert("__pyris_req_id");
            }
            let known_string_vars: HashSet<&str> =
                ctx.known_string_vars.iter().map(|s| s.as_str()).collect();
            let body_expr = if let Some(pre) = try_pre_serialize_json_expr(&rewritten) {
                format!("{pre:?}")
            } else if let Some(fast_tpl) =
                try_compile_fast_json_template(&rewritten, &safe_raw_vars, &known_string_vars)
            {
                simplify_header_coalesce(&inline_fast_decode_calls(&fast_tpl))
            } else {
                format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
            };
            return Some((body_expr, res_static_hdrs, res_dyn_hdrs));
        }
    }

    None
}

/// Merge preceding `c.header()` / `Set-Cookie` mutations under an `HTTPException` response's
/// own `res.headers` (matching Hono's `c.newResponse(res.body, res)`: `res.headers` overrides
/// colliding keys while `set-cookie` appends).
pub(super) fn merge_preceding_headers_into_http_exception(
    res: &mut InlineResponse,
    mut pre_extra: Vec<(String, String)>,
    pre_dyn: Vec<(String, String, bool)>,
) {
    let res_hdrs = std::mem::take(&mut res.extra_headers);
    let res_dyn = std::mem::take(&mut res.dyn_headers);
    let overrides_key = |key: &str| {
        !key.eq_ignore_ascii_case("set-cookie")
            && (res_hdrs
                .iter()
                .any(|(rk, _)| !rk.eq_ignore_ascii_case("set-cookie") && rk.eq_ignore_ascii_case(key))
                || res_dyn.iter().any(|(rk, _, append)| {
                    !*append
                        && !rk.starts_with('\0')
                        && !rk.eq_ignore_ascii_case("set-cookie")
                        && rk.eq_ignore_ascii_case(key)
                }))
    };
    pre_extra.retain(|(ek, _)| !overrides_key(ek));
    let has_dyn_key = pre_dyn.iter().any(|(dk, _, _)| dk.starts_with('\0'));
    let mut merged_dyn: Vec<(String, String, bool)> = pre_dyn
        .into_iter()
        .filter(|(dk, _, append)| *append || dk.starts_with('\0') || !overrides_key(dk))
        .collect();
    if has_dyn_key {
        for (k, v) in res_hdrs {
            let is_sc = k.eq_ignore_ascii_case("set-cookie");
            merged_dyn.push((k, format!("{v:?}"), is_sc));
        }
    } else {
        pre_extra.extend(res_hdrs);
    }
    merged_dyn.extend(res_dyn);
    res.extra_headers = pre_extra;
    res.dyn_headers = merged_dyn;
}

/// Round 20 + Cycle 79 + Cycle 81: Lower `new HTTPException(status?, { message?, res?, cause? })`
/// (from `hono/http-exception`) directly to a Zero-Context `InlineKind::Body` response when no
/// custom `app.onError` is registered. Supports dynamic `status`, `res: new Response(...)`, and
/// `res: Response.json(...)` with static or dynamic `headers`.
pub(super) fn parse_http_exception_throw<'a>(
    arg: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    has_user_call: &mut bool,
) -> Option<InlineResponse> {
    use oxc_ast::ast::{Expression, ObjectPropertyKind, PropertyKey};
    let Expression::NewExpression(ne) = arg else {
        return None;
    };
    let Expression::Identifier(callee_id) = &ne.callee else {
        return None;
    };
    if !ctx
        .official_mw
        .is_some_and(|m| m.http_exception.contains(callee_id.name.as_str()))
    {
        return None;
    }
    if ne.arguments.len() > 2 {
        return None;
    }
    let (status, status_expr) = if ne.arguments.is_empty() {
        (500, None)
    } else if let Some(s) = parse_static_status_arg(&ne.arguments[0]) {
        (s, None)
    } else {
        let status_arg = unwrap_ts_expr(ne.arguments[0].as_expression()?);
        let mut reps = Vec::new();
        if !collect_ctx_replacements(status_arg, ctx, &mut reps, has_user_call) {
            return None;
        }
        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            status_arg.span(),
            reps,
        )?);
        (500, Some(format!("(({rewritten}) ?? 500)")))
    };
    let mut body_expr = "\"\"".to_string();
    let mut res_override: Option<(String, Vec<(String, String)>, Vec<(String, String, bool)>)> =
        None;
    let mut has_non_pure_message = false;
    if ne.arguments.len() == 2 {
        let Some(Expression::ObjectExpression(obj)) = ne.arguments[1].as_expression() else {
            return None;
        };
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                return None;
            };
            let key = match &p.key {
                PropertyKey::StaticIdentifier(id) => id.name.as_str(),
                PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                    s.value.as_str()?
                }
                _ => return None,
            };
            match key {
                "message" => match &p.value {
                    Expression::StringLiteral(s) => {
                        let raw = s.value.as_str()?;
                        body_expr = format!("{raw:?}");
                    }
                    other => {
                        has_non_pure_message = !matches!(
                            other,
                            Expression::Identifier(_)
                                | Expression::NumericLiteral(_)
                                | Expression::BooleanLiteral(_)
                                | Expression::NullLiteral(_)
                        );
                        let mut reps = Vec::new();
                        if !collect_ctx_replacements(other, ctx, &mut reps, has_user_call) {
                            return None;
                        }
                        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
                            wrapped,
                            other.span(),
                            reps,
                        )?);
                        body_expr = if matches!(other, Expression::TemplateLiteral(_)) {
                            rewritten
                        } else {
                            format!("(({rewritten}) ?? \"\")")
                        };
                    }
                },
                "res" => {
                    res_override = Some(parse_http_exception_res_expr(
                        &p.value,
                        ctx,
                        wrapped,
                        has_user_call,
                    )?);
                }
                "cause" => {
                    // `cause` does not affect HTTPException.getResponse(); allow only pure
                    // literals/identifiers so dropping it cannot skip side effects.
                    if !matches!(
                        &p.value,
                        Expression::Identifier(_)
                            | Expression::StringLiteral(_)
                            | Expression::NumericLiteral(_)
                            | Expression::BooleanLiteral(_)
                            | Expression::NullLiteral(_)
                    ) {
                        return None;
                    }
                }
                // Unknown options fall back to runtime HTTPException
                _ => return None,
            }
        }
    }
    let (extra_headers, dyn_headers) =
        if let Some((res_body, res_static_hdrs, res_dyn_hdrs)) = res_override {
            if has_non_pure_message {
                return None;
            }
            body_expr = res_body;
            (res_static_hdrs, res_dyn_hdrs)
        } else {
            (Vec::new(), Vec::new())
        };
    Some(InlineResponse {
        kind: InlineKind::Body,
        body_expr,
        status,
        status_expr,
        extra_headers,
        dyn_headers,
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: *has_user_call,
        is_async: false,
    })
}

/// Round 52: Lower general `throw <expr>;` statements inside Zero-Context route handlers
/// when no header/status mutations precede the throw. Tries fast-path `HTTPException`
/// lowering first (preserving preceding `c.header()`/`Set-Cookie` mutations via `InlineKind::Body`
/// to match Hono's `c.newResponse(res.body, res)` error handler), then falls back to
/// `InlineKind::Throw` with `has_user_call = true` so the outer/async `try { ... } catch (err)`
/// always routes the error to `onError`.
#[allow(clippy::too_many_arguments)]
pub(super) fn parse_throw_stmt<'a>(
    arg: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    extra_headers: Vec<(String, String)>,
    dyn_headers: Vec<(String, String, bool)>,
    has_user_call: &mut bool,
    allow_general_throw: bool,
) -> Option<InlineResponse> {
    if let Some(mut res) = parse_http_exception_throw(arg, ctx, wrapped, has_user_call) {
        merge_preceding_headers_into_http_exception(&mut res, extra_headers, dyn_headers);
        return Some(res);
    }
    if !allow_general_throw {
        return None;
    }
    let mut reps = Vec::new();
    if !collect_ctx_replacements(arg, ctx, &mut reps, has_user_call) {
        return None;
    }
    let body_expr = inline_fast_decode_calls(&apply_span_replacements(wrapped, arg.span(), reps)?);
    *has_user_call = true;
    Some(InlineResponse {
        kind: InlineKind::Throw,
        body_expr,
        status: 500,
        status_expr: None,
        extra_headers: Vec::new(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: true,
        is_async: false,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_inline_return_expr<'a>(
    ret_expr: &'a oxc_ast::ast::Expression<'a>,
    ctx: InlineCtx<'_>,
    wrapped: &str,
    pre_status: Option<u16>,
    pre_status_expr: Option<String>,
    mut extra_headers: Vec<(String, String)>,
    mut preamble_items: Vec<PreambleItem>,
    has_user_call: &mut bool,
    jsx_ctx: &JsxContext,
    renderer_mw: Option<&JsxRendererMw>,
    has_early_returns: bool,
) -> Option<InlineResponse> {
    use oxc_ast::ast::Expression;
    let c_name = ctx.c_name;
    let params = ctx.params;

    // Optimization 48 + Cycle 82: Support `new Response(body, init?)` (static/dynamic status & HeadersInit)
    if let Expression::NewExpression(ne) = ret_expr {
        if matches!(&ne.callee, Expression::Identifier(id) if id.name.as_str() == "Response")
            && ne.arguments.len() <= 2
            && extra_headers.is_empty()
            && pre_status.is_none()
        {
            let mut status = 200;
            let mut status_expr = None;
            let mut dyn_headers = Vec::new();
            if ne.arguments.len() == 2 {
                let Expression::ObjectExpression(init_obj) = ne.arguments[1].as_expression()?
                else {
                    return None;
                };
                let (st, st_expr, hdrs, dhdrs) =
                    parse_response_init_expr(init_obj, ctx, wrapped, has_user_call)?;
                status = st;
                status_expr = st_expr;
                extra_headers.extend(hdrs);
                dyn_headers = dhdrs;
            }
            let body_expr = if ne.arguments.is_empty() {
                "null".to_string()
            } else {
                let arg_expr = ne.arguments[0].as_expression()?;
                let mut replacements = Vec::new();
                if !collect_ctx_replacements(
                    arg_expr,
                    ctx,
                    &mut replacements,
                    has_user_call,
                ) {
                    return None;
                }
                inline_fast_decode_calls(&apply_span_replacements(
                    wrapped,
                    arg_expr.span(),
                    replacements,
                )?)
            };
            let preamble = render_preamble_items(preamble_items);
            return Some(InlineResponse {
                kind: InlineKind::Body,
                body_expr,
                status,
                status_expr,
                extra_headers,
                dyn_headers,
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            });
        }
    }

    let Expression::CallExpression(call) = ret_expr else {
        return None;
    };

    // Round 95 (v0.7.10): Zero-Context AOT fusion for `hono/streaming` (`stream`, `streamText`, `streamSSE`).
    // Replaces Hono's double-buffered TransformStream + ReadableStream + per-request TextEncoder + WeakMap
    // with a single direct ReadableStream + shared TextEncoder + prebuilt static headers!
    if let (Expression::Identifier(callee_id), Some(omw)) = (&call.callee, ctx.official_mw) {
        let name = callee_id.name.as_str();
        let is_stream = omw.stream_fn.contains(name);
        let is_stream_text = omw.stream_text_fn.contains(name);
        let is_stream_sse = omw.stream_sse_fn.contains(name);
        if (is_stream || is_stream_text || is_stream_sse)
            && (2..=3).contains(&call.arguments.len())
            && matches!(
                call.arguments[0].as_expression(),
                Some(Expression::Identifier(id)) if id.name.as_str() == c_name
            )
        {
            let cb_expr = call.arguments[1].as_expression()?;
            let cb_src = &wrapped[cb_expr.span().start as usize..cb_expr.span().end as usize];
            if !js_has_free_ident(cb_src, c_name) {
                let err_src = if call.arguments.len() == 3 {
                    let err_expr = call.arguments[2].as_expression()?;
                    let s = &wrapped[err_expr.span().start as usize..err_expr.span().end as usize];
                    if js_has_free_ident(s, c_name) {
                        return None;
                    }
                    Some(s)
                } else {
                    None
                };
                let set_hdr = |hdrs: &mut Vec<(String, String)>, k: &str, v: &str| {
                    hdrs.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
                    hdrs.push((k.to_string(), v.to_string()));
                };
                if is_stream_text {
                    set_hdr(&mut extra_headers, "Content-Type", "text/plain; charset=UTF-8");
                    set_hdr(&mut extra_headers, "X-Content-Type-Options", "nosniff");
                    set_hdr(&mut extra_headers, "Transfer-Encoding", "chunked");
                } else if is_stream_sse {
                    set_hdr(&mut extra_headers, "Transfer-Encoding", "chunked");
                    set_hdr(&mut extra_headers, "Content-Type", "text/event-stream");
                    set_hdr(&mut extra_headers, "Cache-Control", "no-cache");
                    set_hdr(&mut extra_headers, "Connection", "keep-alive");
                }
                let helper = if is_stream_sse {
                    "__pyris_stream_sse"
                } else {
                    "__pyris_stream"
                };
                let body_expr = match err_src {
                    Some(es) => format!("{helper}({cb_src}, {es})"),
                    None => format!("{helper}({cb_src})"),
                };
                let preamble = render_preamble_items(preamble_items);
                *has_user_call = true;
                return Some(InlineResponse {
                    kind: InlineKind::Body,
                    body_expr,
                    status: pre_status.unwrap_or(200),
                    status_expr: None,
                    extra_headers,
                    dyn_headers: Vec::new(),
                    preamble,
                    steps: Vec::new(),
                    has_user_call: true,
                    is_async: false,
                });
            }
        }
        // Round 96 (v0.7.11): Zero-Context AOT fusion for `return proxy(input, init?)` from `hono/proxy`
        if omw.proxy_fn.contains(name)
            && (1..=2).contains(&call.arguments.len())
            && extra_headers.is_empty()
            && pre_status.is_none()
        {
            let mut replacements = Vec::new();
            let fn_sp = callee_id.span();
            replacements.push((
                fn_sp.start as usize,
                fn_sp.end as usize,
                "__pyris_proxy".to_string(),
            ));
            let arg0 = call.arguments[0].as_expression()?;
            if !collect_ctx_replacements(arg0, ctx, &mut replacements, has_user_call) {
                return None;
            }
            if call.arguments.len() == 2 {
                let arg1 = call.arguments[1].as_expression()?;
                if !collect_proxy_init_replacements(arg1, ctx, &mut replacements, has_user_call) {
                    return None;
                }
            }
            let body_expr = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                call.span(),
                replacements,
            )?);
            let preamble = render_preamble_items(preamble_items);
            *has_user_call = true;
            return Some(InlineResponse {
                kind: InlineKind::RawResponse,
                body_expr: format!("await {body_expr}"),
                status: 200,
                status_expr: None,
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: true,
                is_async: true,
            });
        }
        if name == "__pyris_dh_resp" && call.arguments.len() == 2 {
            let mut replacements = Vec::new();
            let arg0 = call.arguments[0].as_expression()?;
            let arg1 = call.arguments[1].as_expression()?;
            if !collect_ctx_replacements(arg0, ctx, &mut replacements, has_user_call)
                || !collect_ctx_replacements(arg1, ctx, &mut replacements, has_user_call)
            {
                return None;
            }
            let call_js = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                call.span(),
                replacements,
            )?);
            let mut preamble = render_preamble_items(preamble_items);
            preamble.push(format!("const __dh_r = await {call_js};"));
            *has_user_call = true;
            return Some(InlineResponse {
                kind: InlineKind::Json,
                body_expr: "__dh_r[0]".to_string(),
                status: 200,
                status_expr: Some("__dh_r[1]".to_string()),
                extra_headers: Vec::new(),
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: true,
                is_async: true,
            });
        }
    }

    let Expression::StaticMemberExpression(mem) = &call.callee else {
        return None;
    };
    let Expression::Identifier(obj) = &mem.object else {
        return None;
    };

    if obj.name.as_str() == "err"
        && mem.property.name.as_str() == "getResponse"
        && call.arguments.is_empty()
        && extra_headers.is_empty()
        && pre_status.is_none()
    {
        *has_user_call = true;
        return Some(InlineResponse {
            kind: InlineKind::RawResponse,
            body_expr: "err.getResponse()".to_string(),
            status: 200,
            status_expr: None,
            extra_headers,
            dyn_headers: Vec::new(),
            preamble: render_preamble_items(preamble_items),
            steps: Vec::new(),
            has_user_call: true,
            is_async: false,
        });
    }

    if obj.name.as_str() == "Response"
        && mem.property.name.as_str() == "json"
        && (1..=2).contains(&call.arguments.len())
        && extra_headers.is_empty()
        && pre_status.is_none()
    {
        let mut status = 200;
        let mut status_expr = None;
        let mut dyn_headers = Vec::new();
        if call.arguments.len() == 2 {
            let Expression::ObjectExpression(init_obj) = call.arguments[1].as_expression()? else {
                return None;
            };
            let (st, st_expr, hdrs, dhdrs) =
                parse_response_init_expr(init_obj, ctx, wrapped, has_user_call)?;
            status = st;
            status_expr = st_expr;
            extra_headers.extend(hdrs);
            dyn_headers = dhdrs;
        }
        let arg_expr = call.arguments[0].as_expression()?;
        let mut replacements = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rewritten = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let mut safe_raw_vars: HashSet<&str> = params
            .iter()
            .filter(|p| p.safe_raw)
            .map(|p| p.expr.as_str())
            .collect();
        if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
            safe_raw_vars.insert("__pyris_req_id");
        }
        let known_string_vars: HashSet<&str> =
            ctx.known_string_vars.iter().map(|s| s.as_str()).collect();
        let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
            format!("{pre_serialized:?}")
        } else if let Some(fast_tpl) =
            try_compile_fast_json_template(&rewritten, &safe_raw_vars, &known_string_vars)
        {
            simplify_header_coalesce(&inline_fast_decode_calls(&fast_tpl))
        } else {
            format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
        };
        let preamble = render_preamble_items(preamble_items);
        return Some(InlineResponse {
            kind: InlineKind::Json,
            body_expr: body,
            status,
            status_expr,
            extra_headers,
            dyn_headers,
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    if obj.name.as_str() == "Response"
        && mem.property.name.as_str() == "redirect"
        && (1..=2).contains(&call.arguments.len())
        && extra_headers.is_empty()
        && pre_status.is_none()
    {
        let url_expr = call.arguments[0].as_expression()?;
        let mut url_repls = Vec::new();
        if !collect_ctx_replacements(url_expr, ctx, &mut url_repls, has_user_call) {
            return None;
        }
        let url_js = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            url_expr.span(),
            url_repls,
        )?);
        let body_expr = if call.arguments.len() == 2 {
            let st_expr = call.arguments[1].as_expression()?;
            let mut st_repls = Vec::new();
            if !collect_ctx_replacements(st_expr, ctx, &mut st_repls, has_user_call) {
                return None;
            }
            let st_js = inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                st_expr.span(),
                st_repls,
            )?);
            format!("Response.redirect({url_js}, {st_js})")
        } else {
            format!("Response.redirect({url_js})")
        };
        let preamble = render_preamble_items(preamble_items);
        return Some(InlineResponse {
            kind: InlineKind::RawResponse,
            body_expr,
            status: 302,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    if obj.name.as_str() == "Response"
        && mem.property.name.as_str() == "error"
        && call.arguments.is_empty()
        && extra_headers.is_empty()
        && pre_status.is_none()
    {
        let preamble = render_preamble_items(preamble_items);
        return Some(InlineResponse {
            kind: InlineKind::RawResponse,
            body_expr: "Response.error()".to_string(),
            status: 0,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    if obj.name.as_str() == c_name
        && mem.property.name.as_str() == "notFound"
        && call.arguments.is_empty()
    {
        if !ctx.official_mw.is_some_and(|m| m.has_custom_not_found) {
            if !extra_headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                extra_headers.push((
                    "content-type".to_string(),
                    "text/plain; charset=UTF-8".to_string(),
                ));
            }
            let preamble = render_preamble_items(preamble_items);
            return Some(InlineResponse {
                kind: InlineKind::Text,
                body_expr: "\"404 Not Found\"".to_string(),
                status: 404,
                status_expr: None,
                extra_headers,
                dyn_headers: Vec::new(),
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            });
        }
        if let Some(nf) = ctx.inlined_not_found {
            let mut nf_resolved = nf.clone();
            if nf_resolved
                .body_expr
                .contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
                || nf_resolved.status_expr.as_deref().is_some_and(|s| {
                    s.contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
                })
                || nf_resolved.dyn_headers.iter().any(|(_, v, _)| {
                    v.contains(super::inliner_placeholder::MW_ROUTE_INDEX_PLACEHOLDER)
                })
            {
                let super::inliner_types::RouteIndexMode::Exact(ridx) = ctx.route_index else {
                    return None;
                };
                let vars = [(
                    super::inliner_placeholder::MW_ROUTE_INDEX_SENTINEL.to_string(),
                    ridx.to_string(),
                )];
                super::inliner::resolve_mw_var_placeholders_in_response(
                    &mut nf_resolved,
                    &vars,
                    &[],
                );
            }
            for (k, v) in &nf_resolved.extra_headers {
                if let Some(existing) = extra_headers
                    .iter_mut()
                    .find(|(ek, _)| ek.eq_ignore_ascii_case(k))
                {
                    existing.1 = v.clone();
                } else {
                    extra_headers.push((k.clone(), v.clone()));
                }
            }
            let preamble = render_preamble_items(preamble_items);
            return Some(InlineResponse {
                kind: nf_resolved.kind,
                body_expr: nf_resolved.body_expr,
                status: nf_resolved.status,
                status_expr: nf_resolved.status_expr,
                extra_headers,
                dyn_headers: nf_resolved.dyn_headers,
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call || nf.has_user_call,
                is_async: false,
            });
        }
    }

    if obj.name.as_str() != c_name || call.arguments.is_empty() || call.arguments.len() > 3 {
        return None;
    }
    let method_name = mem.property.name.as_str();
    if method_name == "redirect" && call.arguments.len() > 2 {
        return None;
    }
    let is_fused_render =
        method_name == "render" && renderer_mw.is_some() && call.arguments.len() <= 2;
    let mut status_expr: Option<String> = None;
    let mut arg_dyn_headers: Vec<(String, String, bool)> = Vec::new();
    let status = if method_name == "render" {
        if !is_fused_render {
            return None;
        }
        status_expr = pre_status_expr;
        pre_status.unwrap_or(200)
    } else if call.arguments.len() >= 2 {
        if method_name != "redirect"
            && matches!(
                call.arguments[1].as_expression(),
                Some(Expression::ObjectExpression(_))
            )
        {
            let Expression::ObjectExpression(init_obj) = call.arguments[1].as_expression()? else {
                unreachable!()
            };
            let (st, st_expr, hdrs, dhdrs) =
                parse_response_init_expr(init_obj, ctx, wrapped, has_user_call)?;
            status_expr = st_expr;
            for (hk, hv) in hdrs {
                let low = hk.to_ascii_lowercase();
                if low != "set-cookie" {
                    extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(&low));
                }
                extra_headers.push((low, hv));
            }
            arg_dyn_headers.extend(dhdrs);
            st
        } else if let Some(st) = parse_static_status_arg(&call.arguments[1]) {
            st
        } else {
            // Round 105 (v0.8.5): Dynamic status expression in c.json/text/html/body/redirect
            let st_arg = call.arguments[1].as_expression()?;
            let mut st_reps = Vec::new();
            if !collect_ctx_replacements(st_arg, ctx, &mut st_reps, has_user_call) {
                return None;
            }
            status_expr = Some(inline_fast_decode_calls(&apply_span_replacements(
                wrapped,
                st_arg.span(),
                st_reps,
            )?));
            200
        }
    } else if method_name == "redirect" {
        302
    } else {
        status_expr = pre_status_expr;
        pre_status.unwrap_or(200)
    };
    // Optimization 22 + Round 105 + Cycle 83: Support 3rd-argument Hono HeaderRecord
    // (static/dynamic strings and `string[]` array values, matching Hono v5 delete+append semantics)
    if !is_fused_render && call.arguments.len() == 3 {
        let Expression::ObjectExpression(hobj) = call.arguments[2].as_expression()? else {
            return None;
        };
        let (arg_hdrs, arg_dhdrs, clear_keys) = parse_header_record_object_expr(
            hobj,
            ctx,
            wrapped,
            has_user_call,
            has_early_returns,
        )?;
        for ck in &clear_keys {
            extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case(ck));
        }
        extra_headers.extend(arg_hdrs);
        arg_dyn_headers.extend(arg_dhdrs);
    }
    let arg_expr = call.arguments[0].as_expression()?;

    if method_name == "redirect" {
        // Hono's `c.redirect(location, status?)` always overrides any preceding `c.header("Location", ...)`.
        extra_headers.retain(|(ek, _)| !ek.eq_ignore_ascii_case("location"));
        if status_expr.is_none() {
            if let Expression::StringLiteral(s) = arg_expr {
                let loc = s.value.as_str()?.to_string();
                let preamble = render_preamble_items(preamble_items);
                return Some(InlineResponse {
                    kind: InlineKind::RedirectStatic(loc),
                    body_expr: "null".to_string(),
                    status,
                    status_expr: None,
                    extra_headers,
                    dyn_headers: Vec::new(),
                    preamble,
                    steps: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                });
            }
        }
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rewritten = inline_fast_decode_calls(&apply_span_replacements(
            wrapped,
            arg_expr.span(),
            replacements,
        )?);
        let preamble = render_preamble_items(preamble_items);
        return Some(InlineResponse {
            kind: InlineKind::RedirectDynamic,
            body_expr: rewritten,
            status,
            status_expr,
            extra_headers,
            dyn_headers: Vec::new(),
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        });
    }

    let kind = match method_name {
        "text" => InlineKind::Text,
        "json" => InlineKind::Json,
        "html" => InlineKind::Html,
        "body" | "newResponse" => InlineKind::Body,
        "render" if is_fused_render => InlineKind::Html,
        _ => return None,
    };

    // If there is a single `const x = <expr>; return c.xxx(x);` (with no early returns),
    // fold `x` directly into arg so Fast-JSON template & constant pre-serialization still trigger!
    let (rewritten, preamble): (String, Vec<String>) = if !has_early_returns
        && preamble_items.len() == 1
        && matches!(
            (&preamble_items[0], arg_expr),
            (PreambleItem::Const { lhs, .. }, Expression::Identifier(id)) if id.name.as_str() == lhs
        )
    {
        let PreambleItem::Const { init, .. } = preamble_items.remove(0) else {
            unreachable!();
        };
        (init, Vec::new())
    } else {
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        if !collect_ctx_replacements(
            arg_expr,
            ctx,
            &mut replacements,
            has_user_call,
        ) {
            return None;
        }
        let rw = apply_span_replacements(wrapped, arg_expr.span(), replacements)?;
        let pre = render_preamble_items(preamble_items);
        (rw, pre)
    };

    match kind {
        InlineKind::Text | InlineKind::Body => Some(InlineResponse {
            kind,
            body_expr: inline_fast_decode_calls(&rewritten),
            status,
            status_expr,
            extra_headers,
            dyn_headers: arg_dyn_headers,
            preamble,
            steps: Vec::new(),
            has_user_call: *has_user_call,
            is_async: false,
        }),
        InlineKind::Json => {
            let mut safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
                safe_raw_vars.insert("__pyris_req_id");
            }
            let known_string_vars: HashSet<&str> =
                ctx.known_string_vars.iter().map(|s| s.as_str()).collect();
            let body = if let Some(pre_serialized) = try_pre_serialize_json_expr(&rewritten) {
                format!("{pre_serialized:?}")
            } else if let Some(fast_tpl) =
                try_compile_fast_json_template(&rewritten, &safe_raw_vars, &known_string_vars)
            {
                simplify_header_coalesce(&inline_fast_decode_calls(&fast_tpl))
            } else {
                format!("JSON.stringify({})", inline_fast_decode_calls(&rewritten))
            };
            Some(InlineResponse {
                kind,
                body_expr: body,
                status,
                status_expr,
                extra_headers,
                dyn_headers: arg_dyn_headers,
                preamble,
                steps: Vec::new(),
                has_user_call: *has_user_call,
                is_async: false,
            })
        }
        InlineKind::Html => {
            use oxc_ast::ast::{ObjectPropertyKind, PropertyKey};
            let mut safe_raw_vars: HashSet<&str> = params
                .iter()
                .filter(|p| p.safe_raw)
                .map(|p| p.expr.as_str())
                .collect();
            if ctx.promoted_vars.iter().any(|(_, v)| v == "__pyris_req_id") {
                safe_raw_vars.insert("__pyris_req_id");
            }
            if is_fused_render {
                let renderer = renderer_mw?;
                let mut extra_render_props: HashMap<String, String> = HashMap::new();
                if call.arguments.len() == 2 {
                    let Some(Expression::ObjectExpression(pobj)) = call.arguments[1].as_expression()
                    else {
                        return None;
                    };
                    for prop in &pobj.properties {
                        let ObjectPropertyKind::ObjectProperty(p) = prop else {
                            return None;
                        };
                        let key = match &p.key {
                            PropertyKey::StaticIdentifier(id) => id.name.as_str().to_string(),
                            PropertyKey::StaticStringLiteral(s) | PropertyKey::StringLiteral(s) => {
                                s.value.as_str()?.to_string()
                            }
                            _ => return None,
                        };
                        let mut p_reps = Vec::new();
                        if !collect_ctx_replacements(
                            &p.value,
                            ctx,
                            &mut p_reps,
                            has_user_call,
                        ) {
                            return None;
                        }
                        let val_js = apply_span_replacements(wrapped, p.value.span(), p_reps)?;
                        extra_render_props.insert(key, val_js);
                    }
                }
                let body_html = if let Some(compiled) =
                    jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars)
                {
                    compiled
                } else {
                    let t = rewritten.trim();
                    if t.starts_with('"') || t.starts_with('\'') {
                        jsx_aot::CompiledHtml::from_static_js_literal(t.to_string())
                    } else {
                        return None;
                    }
                };
                let fused =
                    renderer.fuse_with_body(&body_html, &extra_render_props, jsx_ctx, &safe_raw_vars)?;
                let user_call = fused.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&fused.js_expr),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: user_call,
                    is_async: fused.is_async,
                });
            }
            // Optimization 51 (Round 8-9): AOT-compile `hono/jsx` trees inside `c.html(<JSX>)`
            if let Some(compiled) = jsx_aot::compile_jsx_expr(&rewritten, jsx_ctx, &safe_raw_vars) {
                let user_call = compiled.has_user_call || (!preamble.is_empty() && *has_user_call);
                return Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&compiled.js_expr),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: user_call,
                    is_async: compiled.is_async,
                });
            }
            // Optimization 30: Allow arbitrary safe string expressions in `c.html(...)`
            // (Skip JSX/Promise-like expressions by requiring non-async safe expressions)
            let t = rewritten.trim();
            if t.starts_with('"')
                || t.starts_with('\'')
                || t.starts_with('`')
                || !*has_user_call
            {
                Some(InlineResponse {
                    kind,
                    body_expr: inline_fast_decode_calls(&rewritten),
                    status,
                    status_expr,
                    extra_headers,
                    dyn_headers: arg_dyn_headers,
                    preamble,
                    steps: Vec::new(),
                    has_user_call: *has_user_call,
                    is_async: false,
                })
            } else {
                None
            }
        }
        InlineKind::RedirectStatic(_)
        | InlineKind::RedirectDynamic
        | InlineKind::RawResponse
        | InlineKind::Throw => {
            unreachable!()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::inline_fast_decode_calls;

    #[test]
    fn inline_fast_decode_calls_requires_at_least_one_digit_after_prefix() {
        // Exact boundary: "__s" has len == 3 (no trailing digits) and must NOT be rewritten.
        assert_eq!(
            inline_fast_decode_calls("const x = __pyris_decode(__s);"),
            "const x = __pyris_decode(__s);"
        );
        // Valid "__s0" (len == 4) must be rewritten to the fast `%` indexOf check.
        assert_eq!(
            inline_fast_decode_calls("const x = __pyris_decode(__s0);"),
            "const x = __s0.indexOf(\"%\") === -1 ? __s0 : __pyris_decode(__s0);"
        );
    }
}
