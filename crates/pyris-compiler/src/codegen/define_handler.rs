//! Zero-Context AOT code generation for Hono v5 `defineHandler` Form 2
//! (`defineHandler({ param, query, header, cookie, form, json, body, response })(...mws, handler)`).

use std::collections::{BTreeMap, HashSet};

use crate::trie::TrieParam;
use super::FusedHeaderPool;
use super::dispatch::{emit_custom_guard_return, emit_fast_decode};
use super::dispatch_cors::emit_conditional_cors_headers_js;
use super::inliner::{InlineKind, InlineResponse, InlinedStep};
use super::middleware_fusion::{CorsMw, CorsOrigin, StaticHeaderMw};

#[derive(Clone)]
pub(super) struct DefineHandlerForm2Guard {
    /// Input targets in Hono v5 fixed order:
    /// `("param" | "query" | "header" | "cookie" | "form" | "json" | "body", schema_or_fn_js)`
    pub(super) inputs: Vec<(String, String)>,
    /// Subset of `inputs` targets whose validator is an adapted inline function `(value) => ...`.
    pub(super) fn_targets: Vec<String>,
    /// True when the app defines an inlinable `app.onError` so Form 2 validation / malformed-body
    /// failures must throw an HTTPException-shaped error into `onError` instead of returning 400 directly.
    pub(super) has_on_error: bool,
    /// Imported `HTTPException` class identifier (from `hono/http-exception`) when available,
    /// enabling genuine `new HTTPException(400, ...)` instances so `err instanceof HTTPException` succeeds.
    pub(super) http_exc_ident: Option<String>,
}

/// Rewrite `const __dh_r = await __pyris_dh_resp(schema, val);` calls inside an inlined Form 2
/// response (including nested early-return / try steps) to pass `, HTTPException` (or `, 1`) so
/// response schema validation failures throw into `app.onError`.
pub(super) fn mark_dh_resp_throw_on_error(
    res: &mut InlineResponse,
    http_exc_ident: Option<&str>,
) {
    let throw_arg = http_exc_ident.unwrap_or("1");
    for stmt in &mut res.preamble {
        if stmt.starts_with("const __dh_r = await __pyris_dh_resp(") && stmt.ends_with(");") {
            let trimmed = &stmt[..stmt.len() - 2];
            *stmt = format!("{trimmed}, {throw_arg});");
        }
    }
    mark_dh_resp_throw_on_error_steps(&mut res.steps, http_exc_ident);
}

fn mark_dh_resp_throw_on_error_steps(steps: &mut [InlinedStep], http_exc_ident: Option<&str>) {
    for step in steps {
        match step {
            InlinedStep::EarlyReturn(er) => {
                mark_dh_resp_throw_on_error(&mut er.res, http_exc_ident);
            }
            InlinedStep::TryReturn { res: inner, .. }
            | InlinedStep::TryCatchReturn { res: inner, .. } => {
                mark_dh_resp_throw_on_error(inner, http_exc_ident);
            }
            InlinedStep::Loop { body, .. } => {
                mark_dh_resp_throw_on_error_steps(body, http_exc_ident);
            }
            InlinedStep::Switch { cases, .. } => {
                for (_, _, body) in cases {
                    mark_dh_resp_throw_on_error_steps(body, http_exc_ident);
                }
            }
            InlinedStep::IfBranch {
                consequent,
                alternate,
                ..
            } => {
                mark_dh_resp_throw_on_error_steps(consequent, http_exc_ident);
                if let Some(alt) = alternate {
                    mark_dh_resp_throw_on_error_steps(alt, http_exc_ident);
                }
            }
            InlinedStep::TryBlock {
                try_body,
                catch,
                finally_body,
            } => {
                mark_dh_resp_throw_on_error_steps(try_body, http_exc_ident);
                if let Some((_, cb)) = catch {
                    mark_dh_resp_throw_on_error_steps(cb, http_exc_ident);
                }
                if let Some(fb) = finally_body {
                    mark_dh_resp_throw_on_error_steps(fb, http_exc_ident);
                }
            }
            InlinedStep::Block(body) => {
                mark_dh_resp_throw_on_error_steps(body, http_exc_ident);
            }
            InlinedStep::Labeled { body, .. } => {
                mark_dh_resp_throw_on_error_steps(std::slice::from_mut(body.as_mut()), http_exc_ident);
            }
            InlinedStep::Stmt(_) => {}
        }
    }
}

fn emit_dh_response_return(
    val_var: &str,
    outer_refs: &[&StaticHeaderMw],
    head_aware: bool,
) -> String {
    let mut ops: Vec<String> = Vec::new();
    let mut dyn_cors_origin: Option<&CorsOrigin> = None;
    let mut cond_cors: Option<&CorsMw> = None;
    let mut dyn_req_id_hdr: Option<(String, bool)> = None;
    let mut add_vary_origin = false;

    for outer in outer_refs {
        for (k, v) in &outer.pre {
            let low = k.to_ascii_lowercase();
            ops.push(format!("if (!__dh_h.has({low:?})) __dh_h.set({low:?}, {v:?});"));
        }
        if let Some(cm) = &outer.cors {
            if cm.skip_cond.is_some() {
                cond_cors = Some(cm);
                dyn_cors_origin = None;
                add_vary_origin = false;
            } else {
                cond_cors = None;
                if cm.credentials {
                    ops.push("__dh_h.set(\"access-control-allow-credentials\", \"true\");".to_string());
                }
                if let Some(exp) = &cm.expose_headers {
                    ops.push(format!("__dh_h.set(\"access-control-expose-headers\", {exp:?});"));
                }
                match &cm.origin {
                    CorsOrigin::Any => {
                        ops.push("__dh_h.set(\"access-control-allow-origin\", \"*\");".to_string());
                        dyn_cors_origin = None;
                    }
                    CorsOrigin::Single(_) | CorsOrigin::List(_) | CorsOrigin::Dynamic { .. } => {
                        dyn_cors_origin = Some(&cm.origin);
                        add_vary_origin = true;
                    }
                }
            }
        }
        for rid in &outer.request_ids {
            if let Some(hname) = &rid.header_name {
                dyn_req_id_hdr = Some((hname.to_ascii_lowercase(), rid.skip_cond.is_some()));
            }
        }
    }
    if let Some((req_id_key, is_opt)) = &dyn_req_id_hdr {
        if *is_opt {
            ops.push(format!(
                "if (__pyris_req_id_opt !== undefined) __dh_h.set({req_id_key:?}, __pyris_req_id_opt);"
            ));
        } else {
            ops.push(format!("__dh_h.set({req_id_key:?}, __pyris_req_id);"));
        }
    }
    if let Some(cm) = cond_cors {
        ops.push(emit_conditional_cors_headers_js(
            cm,
            "__dh_h",
            "__pyris_cors_skip",
        ));
    } else if let Some(cors_origin) = dyn_cors_origin {
        match cors_origin {
            CorsOrigin::Dynamic { .. } => {
                ops.push("if (__pyris_co) __dh_h.set(\"access-control-allow-origin\", __pyris_co);".to_string());
            }
            CorsOrigin::Single(s) => {
                ops.push(format!(
                    "const __dh_co = request.headers.get(\"origin\"); if (__dh_co === {s:?}) __dh_h.set(\"access-control-allow-origin\", __dh_co);"
                ));
            }
            CorsOrigin::List(list) if !list.is_empty() => {
                let cond = list
                    .iter()
                    .map(|s| format!("__dh_co === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                ops.push(format!(
                    "const __dh_co = request.headers.get(\"origin\"); if ({cond}) __dh_h.set(\"access-control-allow-origin\", __dh_co);"
                ));
            }
            _ => {}
        }
    }
    if add_vary_origin {
        ops.push("const __dh_v = __dh_h.get(\"vary\"); if (!__dh_v) __dh_h.set(\"vary\", \"Origin\"); else if (!__dh_v.includes(\"Origin\")) __dh_h.set(\"vary\", __dh_v + \", Origin\");".to_string());
    }
    for outer in outer_refs.iter().rev() {
        for (k, v) in &outer.post {
            let low = k.to_ascii_lowercase();
            ops.push(format!("__dh_h.set({low:?}, {v:?});"));
        }
        for k in &outer.post_delete {
            let low = k.to_ascii_lowercase();
            ops.push(format!("__dh_h.delete({low:?});"));
        }
    }

    if ops.is_empty() {
        if head_aware {
            format!("return __isHead ? new Response(null, {{ status: {val_var}.status, headers: {val_var}.headers }}) : {val_var};")
        } else {
            format!("return {val_var};")
        }
    } else if head_aware {
        format!(
            "const __dh_h = new Headers({val_var}.headers); {} return new Response(__isHead ? null : {val_var}.body, {{ status: {val_var}.status, headers: __dh_h }});",
            ops.join(" ")
        )
    } else {
        format!(
            "const __dh_h = new Headers({val_var}.headers); {} return new Response({val_var}.body, {{ status: {val_var}.status, headers: __dh_h }});",
            ops.join(" ")
        )
    }
}

fn emit_fallback_400(
    body_expr: &str,
    content_type: Option<&str>,
    mws: &[StaticHeaderMw],
    mw_idx: usize,
    header_pool: &mut FusedHeaderPool,
) -> String {
    let mut h = BTreeMap::new();
    for outer in &mws[..mw_idx] {
        for (k, v) in &outer.pre {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if let Some(ct) = content_type {
        h.entry("content-type".to_string())
            .or_insert_with(|| ct.to_string());
    }
    for outer in mws[..mw_idx].iter().rev() {
        for (k, v) in &outer.post {
            h.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            h.remove(&k.to_ascii_lowercase());
        }
    }
    let hdr = header_pool.intern(400, h);
    format!("return new Response({body_expr}, {hdr});")
}

fn emit_400_guard_return(
    kind: InlineKind,
    body_expr: String,
    is_throw: bool,
    outer_refs: &[&StaticHeaderMw],
    mws: &[StaticHeaderMw],
    mw_idx: usize,
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    throw_err_msg: Option<&str>,
    http_exc_ident: Option<&str>,
) -> String {
    let fallback_ct = match kind {
        InlineKind::Json => Some("application/json; charset=UTF-8"),
        _ => None,
    };
    if let Some(msg_expr) = throw_err_msg {
        let mut h = BTreeMap::new();
        if let Some(ct) = fallback_ct {
            h.insert("content-type".to_string(), ct.to_string());
        }
        let hdr = header_pool.intern(400, h);
        if let Some(cls) = http_exc_ident {
            return format!(
                "throw new {cls}(400, {{ res: new Response({body_expr}, {hdr}), message: {msg_expr} }});"
            );
        }
        return format!(
            "throw Object.assign(new Error({msg_expr}), {{ status: 400, getResponse: () => new Response({body_expr}, {hdr}) }});"
        );
    }
    let res = InlineResponse {
        kind,
        body_expr: body_expr.clone(),
        status: 400,
        status_expr: None,
        extra_headers: Vec::new(),
        dyn_headers: Vec::new(),
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: false,
        is_async: false,
    };
    emit_custom_guard_return(&res, is_throw, outer_refs, "", head_aware, header_pool)
        .unwrap_or_else(|| emit_fallback_400(&body_expr, fallback_ct, mws, mw_idx, header_pool))
}

/// Emit Zero-Context AOT Standard Schema input validation guards for Hono v5
/// `defineHandler({ param, query, header, cookie, form, json, body, response })`.
///
/// Matches Hono v5 `define-handler.js` semantics:
/// - Validates all declared targets in fixed order (`param`, `query`, `header`, `cookie`, `form`, `json`, `body`),
///   accumulating all failures into `issues` rather than short-circuiting on the first failure.
/// - Populates both `__pyris_dh_input.<target>` (for `(c, input) => ...`) and `__pyris_valid_<read>`
///   (for `c.req.valid(...)`).
/// - Returns 400 `{ error: "Validation failed", issues }` with all outer middleware headers preserved.
pub(super) fn emit_define_handler_form2_guard(
    dh: &DefineHandlerForm2Guard,
    mw_idx: usize,
    mws: &[StaticHeaderMw],
    params: &[TrieParam],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    async_guards: &mut Vec<String>,
) -> bool {
    if dh.inputs.is_empty() {
        async_guards.push("const __pyris_dh_input = {};".to_string());
        return true;
    }

    let outer_refs: Vec<&StaticHeaderMw> = mws[..mw_idx].iter().collect();
    let mut declared_valid: HashSet<String> = HashSet::new();
    for m in &mws[..mw_idx] {
        for z in &m.z_validators {
            declared_valid.insert(z.target.clone());
        }
        for h in &m.hono_validators {
            declared_valid.insert(h.target.clone());
        }
    }

    let has_schema_input = dh
        .inputs
        .iter()
        .any(|(t, _)| !dh.fn_targets.iter().any(|ft| ft == t));

    let mut stmts: Vec<String> = Vec::new();
    if has_schema_input {
        stmts.push("const __pyris_dh_input = {}; const __dh_fail = [];".to_string());
    } else {
        stmts.push("const __pyris_dh_input = {};".to_string());
    }

    for (target, schema) in &dh.inputs {
        let val_var = format!("__dh_v_{target}");
        let is_fn = dh.fn_targets.iter().any(|ft| ft == target);
        let emit_validate = |raw_expr: &str| -> String {
            if is_fn {
                let ret_resp = emit_dh_response_return(&val_var, &outer_refs, head_aware);
                format!(
                    "let {val_var} = ({schema})({raw_expr}); if ({val_var} instanceof Promise) {val_var} = await {val_var}; if ({val_var} instanceof Response) {{ {ret_resp} }}"
                )
            } else {
                format!(
                    "const {val_var} = await __pyris_dh_val(({schema}), {raw_expr}, {target:?}, __dh_fail);"
                )
            }
        };
        let assign_valid = |read_target: &str, declared: &mut HashSet<String>| -> String {
            if declared.insert(read_target.to_string()) {
                format!("const __pyris_valid_{read_target} = {val_var};")
            } else {
                format!("__pyris_valid_{read_target} = {val_var};")
            }
        };

        match target.as_str() {
            "param" => {
                let mut seen = HashSet::<&str>::new();
                let mut fields = Vec::new();
                for p in params.iter().rev() {
                    if seen.insert(p.name.as_str()) {
                        let val = emit_fast_decode(&p.expr, p.safe_raw);
                        fields.push(format!("{:?}: {val}", p.name));
                    }
                }
                fields.reverse();
                let param_obj = format!("{{ {} }}", fields.join(", "));
                let av = assign_valid("param", &mut declared_valid);
                let val_stmt = emit_validate(&param_obj);
                stmts.push(format!("{val_stmt} {av} __pyris_dh_input.param = {val_var};"));
            }
            "query" => {
                let av = assign_valid("query", &mut declared_valid);
                let val_stmt = emit_validate("__pyris_query_obj(__url, __queryStart)");
                stmts.push(format!("{val_stmt} {av} __pyris_dh_input.query = {val_var};"));
            }
            "header" => {
                let av = assign_valid("header", &mut declared_valid);
                let val_stmt = emit_validate("Object.fromEntries(request.headers)");
                stmts.push(format!("{val_stmt} {av} __pyris_dh_input.header = {val_var};"));
            }
            "cookie" => {
                let av = assign_valid("cookie", &mut declared_valid);
                let val_stmt = emit_validate("__pyris_cookies_obj(request)");
                stmts.push(format!("{val_stmt} {av} __pyris_dh_input.cookie = {val_var};"));
            }
            "form" => {
                let ret_bad_form = emit_400_guard_return(
                    InlineKind::Body,
                    "__dh_raw_form.__pyris_form_err".to_string(),
                    true,
                    &outer_refs,
                    mws,
                    mw_idx,
                    head_aware,
                    header_pool,
                    dh.has_on_error.then_some("__dh_raw_form.__pyris_form_err"),
                    dh.http_exc_ident.as_deref(),
                );
                let av = assign_valid("form", &mut declared_valid);
                let val_stmt = emit_validate("__dh_raw_form");
                stmts.push(format!(
                    "const __dh_raw_form = await __pyris_zval_form(request); if (__dh_raw_form && \"__pyris_form_err\" in __dh_raw_form) {{ {ret_bad_form} }} {val_stmt} {av} __pyris_dh_input.form = {val_var};"
                ));
            }
            "json" => {
                let ret_bad_json = emit_400_guard_return(
                    InlineKind::Body,
                    "\"Malformed JSON in request body\"".to_string(),
                    true,
                    &outer_refs,
                    mws,
                    mw_idx,
                    head_aware,
                    header_pool,
                    dh.has_on_error.then_some("\"Malformed JSON in request body\""),
                    dh.http_exc_ident.as_deref(),
                );
                let av = assign_valid("json", &mut declared_valid);
                let val_stmt = emit_validate("__dh_raw_json");
                stmts.push(format!(
                    "const __dh_ct_j = request.headers.get(\"content-type\"); let __dh_raw_json; if (!__dh_ct_j || !__JSON_CT_RE.test(__dh_ct_j)) {{ __dh_raw_json = {{}}; }} else {{ try {{ __dh_raw_json = await request.json(); }} catch {{ {ret_bad_json} }} }} {val_stmt} {av} __pyris_dh_input.json = {val_var};"
                ));
            }
            "body" => {
                let ret_bad_form = emit_400_guard_return(
                    InlineKind::Body,
                    "__dh_raw_body.__pyris_form_err".to_string(),
                    true,
                    &outer_refs,
                    mws,
                    mw_idx,
                    head_aware,
                    header_pool,
                    dh.has_on_error.then_some("__dh_raw_body.__pyris_form_err"),
                    dh.http_exc_ident.as_deref(),
                );
                let ret_bad_json = emit_400_guard_return(
                    InlineKind::Body,
                    "\"Malformed JSON in request body\"".to_string(),
                    true,
                    &outer_refs,
                    mws,
                    mw_idx,
                    head_aware,
                    header_pool,
                    dh.has_on_error.then_some("\"Malformed JSON in request body\""),
                    dh.http_exc_ident.as_deref(),
                );
                let mut decl_valid_prefix = String::new();
                if declared_valid.insert("form".to_string()) {
                    decl_valid_prefix.push_str("let __pyris_valid_form; ");
                }
                if declared_valid.insert("json".to_string()) {
                    decl_valid_prefix.push_str("let __pyris_valid_json; ");
                }
                let val_stmt = emit_validate("__dh_raw_body");
                stmts.push(format!(
                    "{decl_valid_prefix}const __dh_ct_b = request.headers.get(\"content-type\"); const __dh_is_form = !!(__dh_ct_b && __FORM_CT_RE.test(__dh_ct_b)); let __dh_raw_body; if (__dh_is_form) {{ __dh_raw_body = await __pyris_zval_form(request); if (__dh_raw_body && \"__pyris_form_err\" in __dh_raw_body) {{ {ret_bad_form} }} }} else if (!__dh_ct_b || !__JSON_CT_RE.test(__dh_ct_b)) {{ __dh_raw_body = {{}}; }} else {{ try {{ __dh_raw_body = await request.json(); }} catch {{ {ret_bad_json} }} }} {val_stmt} if (__dh_is_form) {{ __pyris_valid_form = {val_var}; }} else {{ __pyris_valid_json = {val_var}; }} __pyris_dh_input.body = {val_var};"
                ));
            }
            _ => return false,
        }
    }

    if has_schema_input {
        let ret_400 = emit_400_guard_return(
            InlineKind::Json,
            "JSON.stringify({ error: \"Validation failed\", issues: __dh_fail })".to_string(),
            true,
            &outer_refs,
            mws,
            mw_idx,
            head_aware,
            header_pool,
            dh.has_on_error.then_some("\"\""),
            dh.http_exc_ident.as_deref(),
        );
        stmts.push(format!("if (__dh_fail.length) {{ {ret_400} }}"));
    }
    async_guards.push(stmts.join(" "));
    true
}
