//! Zero-Context AOT code generation for Hono v5 `defineHandler` Form 2
//! (`defineHandler({ param, query, header, cookie, form, json, body, response })(...mws, handler)`).

use std::collections::{BTreeMap, HashSet};

use crate::trie::TrieParam;
use super::FusedHeaderPool;
use super::dispatch::{emit_custom_guard_return, emit_fast_decode};
use super::inliner::{InlineKind, InlineResponse};
use super::middleware_fusion::StaticHeaderMw;

#[derive(Clone)]
pub(super) struct DefineHandlerForm2Guard {
    /// Input targets in Hono v5 fixed order:
    /// `("param" | "query" | "header" | "cookie" | "form" | "json" | "body", schema_js)`
    pub(super) inputs: Vec<(String, String)>,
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
) -> String {
    let fallback_ct = match kind {
        InlineKind::Json => Some("application/json; charset=UTF-8"),
        _ => None,
    };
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

    let mut stmts: Vec<String> = Vec::new();
    stmts.push("const __pyris_dh_input = {}; const __dh_fail = [];".to_string());

    for (target, schema) in &dh.inputs {
        let val_var = format!("__dh_v_{target}");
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
                stmts.push(format!(
                    "const {val_var} = await __pyris_dh_val(({schema}), {param_obj}, \"param\", __dh_fail); {av} __pyris_dh_input.param = {val_var};"
                ));
            }
            "query" => {
                let av = assign_valid("query", &mut declared_valid);
                stmts.push(format!(
                    "const {val_var} = await __pyris_dh_val(({schema}), __pyris_query_obj(__url, __queryStart), \"query\", __dh_fail); {av} __pyris_dh_input.query = {val_var};"
                ));
            }
            "header" => {
                let av = assign_valid("header", &mut declared_valid);
                stmts.push(format!(
                    "const {val_var} = await __pyris_dh_val(({schema}), Object.fromEntries(request.headers), \"header\", __dh_fail); {av} __pyris_dh_input.header = {val_var};"
                ));
            }
            "cookie" => {
                let av = assign_valid("cookie", &mut declared_valid);
                stmts.push(format!(
                    "const {val_var} = await __pyris_dh_val(({schema}), __pyris_cookies_obj(request), \"cookie\", __dh_fail); {av} __pyris_dh_input.cookie = {val_var};"
                ));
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
                );
                let av = assign_valid("form", &mut declared_valid);
                stmts.push(format!(
                    "const __dh_raw_form = await __pyris_zval_form(request); if (__dh_raw_form && \"__pyris_form_err\" in __dh_raw_form) {{ {ret_bad_form} }} const {val_var} = await __pyris_dh_val(({schema}), __dh_raw_form, \"form\", __dh_fail); {av} __pyris_dh_input.form = {val_var};"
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
                );
                let av = assign_valid("json", &mut declared_valid);
                stmts.push(format!(
                    "const __dh_ct_j = request.headers.get(\"content-type\"); let __dh_raw_json; if (!__dh_ct_j || !__JSON_CT_RE.test(__dh_ct_j)) {{ __dh_raw_json = {{}}; }} else {{ try {{ __dh_raw_json = await request.json(); }} catch {{ {ret_bad_json} }} }} const {val_var} = await __pyris_dh_val(({schema}), __dh_raw_json, \"json\", __dh_fail); {av} __pyris_dh_input.json = {val_var};"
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
                );
                let mut decl_valid_prefix = String::new();
                if declared_valid.insert("form".to_string()) {
                    decl_valid_prefix.push_str("let __pyris_valid_form; ");
                }
                if declared_valid.insert("json".to_string()) {
                    decl_valid_prefix.push_str("let __pyris_valid_json; ");
                }
                stmts.push(format!(
                    "{decl_valid_prefix}const __dh_ct_b = request.headers.get(\"content-type\"); const __dh_is_form = !!(__dh_ct_b && __FORM_CT_RE.test(__dh_ct_b)); let __dh_raw_body; if (__dh_is_form) {{ __dh_raw_body = await __pyris_zval_form(request); if (__dh_raw_body && \"__pyris_form_err\" in __dh_raw_body) {{ {ret_bad_form} }} }} else if (!__dh_ct_b || !__JSON_CT_RE.test(__dh_ct_b)) {{ __dh_raw_body = {{}}; }} else {{ try {{ __dh_raw_body = await request.json(); }} catch {{ {ret_bad_json} }} }} const {val_var} = await __pyris_dh_val(({schema}), __dh_raw_body, \"body\", __dh_fail); if (__dh_is_form) {{ __pyris_valid_form = {val_var}; }} else {{ __pyris_valid_json = {val_var}; }} __pyris_dh_input.body = {val_var};"
                ));
            }
            _ => return false,
        }
    }

    let ret_400 = emit_400_guard_return(
        InlineKind::Json,
        "JSON.stringify({ error: \"Validation failed\", issues: __dh_fail })".to_string(),
        true,
        &outer_refs,
        mws,
        mw_idx,
        head_aware,
        header_pool,
    );
    stmts.push(format!("if (__dh_fail.length) {{ {ret_400} }}"));
    async_guards.push(stmts.join(" "));
    true
}
