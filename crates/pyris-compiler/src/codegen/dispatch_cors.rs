//! CORS preflight & OPTIONS fast-path codegen extracted from `dispatch.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::ir::AppIR;
use crate::jsx_aot::{self, JsxContext};

use super::FusedHeaderPool;
use super::dispatch::{
    append_vary_header, is_simple_static_mw_path, mw_path_covers, mw_paths_can_overlap,
};
use super::middleware_fusion::{
    CorsMw, CorsOrigin, OfficialMwBindings, StaticHeaderMw, extract_static_header_middleware,
};

fn emit_cors_preflight_return(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    emit_cors_preflight_return_ex(cm, outer_mws, header_pool, None, false)
}

pub(super) fn emit_cors_preflight_return_ex(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
    async_catch: Option<&str>,
    precomputed_dyn_co: bool,
) -> String {
    let mut outer_pre_dyn: Vec<(String, String, bool)> = Vec::new();
    for (mw_i, outer) in outer_mws.iter().enumerate() {
        for (k, v_expr, append) in &outer.pre_dyn {
            if k != "set-cookie" {
                let overridden = outer_mws[mw_i + 1..].iter().any(|later| {
                    later.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                        || later.pre_dyn.iter().any(|(dk, dv, d_app)| {
                            !*d_app && dk == k && !dv.starts_with("__pyris_chd")
                        })
                }) || outer_mws.iter().any(|any_mw| {
                    any_mw.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k))
                        || any_mw.post_delete.iter().any(|dk| dk.eq_ignore_ascii_case(k))
                });
                if overridden {
                    continue;
                }
            }
            outer_pre_dyn.push((k.clone(), v_expr.clone(), *append));
        }
    }
    let defer_vary = outer_pre_dyn.iter().any(|(k, _, _)| k == "vary");

    let mut base = BTreeMap::new();
    for outer in outer_mws {
        for (k, v) in &outer.pre {
            base.insert(k.to_ascii_lowercase(), v.clone());
        }
    }
    if cm.credentials {
        base.insert("access-control-allow-credentials".to_string(), "true".to_string());
    }
    if let Some(exp) = &cm.expose_headers {
        base.insert("access-control-expose-headers".to_string(), exp.clone());
    }
    if !defer_vary && !matches!(cm.origin, CorsOrigin::Any) {
        append_vary_header(&mut base, "Origin");
    }
    if let Some(ma) = cm.max_age {
        base.insert("access-control-max-age".to_string(), ma.to_string());
    }
    if !cm.allow_methods.is_empty() {
        base.insert(
            "access-control-allow-methods".to_string(),
            cm.allow_methods.clone(),
        );
    }
    if let Some(ah) = &cm.allow_headers {
        base.insert("access-control-allow-headers".to_string(), ah.clone());
        if !defer_vary {
            append_vary_header(&mut base, "Access-Control-Request-Headers");
        }
    }
    for outer in outer_mws.iter().rev() {
        for (k, v) in &outer.post {
            base.insert(k.to_ascii_lowercase(), v.clone());
        }
        for k in &outer.post_delete {
            base.remove(&k.to_ascii_lowercase());
        }
    }
    base.remove("content-length");
    base.remove("content-type");
    let mut pre_dyn_js = String::new();
    for (k, v_expr, append) in &outer_pre_dyn {
        if *append {
            pre_dyn_js.push_str(&format!("__r.headers.append({k:?}, {v_expr}); "));
        } else {
            pre_dyn_js.push_str(&format!("__r.headers.set({k:?}, {v_expr}); "));
        }
    }
    if defer_vary {
        if !matches!(cm.origin, CorsOrigin::Any) {
            pre_dyn_js.push_str("__r.headers.append(\"vary\", \"Origin\"); ");
        }
        if cm.allow_headers.is_some() {
            pre_dyn_js.push_str("__r.headers.append(\"vary\", \"Access-Control-Request-Headers\"); ");
        }
    }
    let rid_set_js = outer_mws
        .iter()
        .flat_map(|o| &o.request_ids)
        .filter_map(|r| {
            r.header_name
                .as_ref()
                .map(|h| (h.to_ascii_lowercase(), r.skip_cond.is_some()))
        })
        .next_back()
        .map(|(rk, is_opt)| {
            if is_opt {
                format!("if (__pyris_req_id_opt !== undefined) __r.headers.set({rk:?}, __pyris_req_id_opt); ")
            } else {
                format!("__r.headers.set({rk:?}, __pyris_req_id); ")
            }
        })
        .unwrap_or_default();

    let (am_setup, am_set_js, am_is_async) = if let Some(am_cb) = &cm.allow_methods_cb {
        let am_eval = am_cb.expr_js.replace("__PYRIS_CORS_ORIGIN__", "__co_in");
        let am_await = if am_cb.is_async { "await " } else { "" };
        (
            format!(
                "const __am_raw = {am_await}({am_eval}); const __am = Array.isArray(__am_raw) ? __am_raw.join(\",\") : \"\"; "
            ),
            "if (__am) __r.headers.set(\"access-control-allow-methods\", __am); ",
            am_cb.is_async,
        )
    } else {
        (String::new(), "", false)
    };

    if let CorsOrigin::Dynamic {
        expr_js, is_async, ..
    } = &cm.origin
    {
        let hdr_no = header_pool.intern(204, base.clone());
        let (co_setup, ao_var) = if precomputed_dyn_co {
            let co_in = if cm.allow_methods_cb.is_some() {
                "const __co_in = request.headers.get(\"origin\") || \"\"; ".to_string()
            } else {
                String::new()
            };
            (co_in, "__pyris_co")
        } else {
            let eval = expr_js.replace("__PYRIS_CORS_ORIGIN__", "__co_in");
            (
                format!(
                    "const __co_in = request.headers.get(\"origin\") || \"\"; const __ao = {eval}; "
                ),
                "__ao",
            )
        };
        let core_body = if cm.allow_headers.is_some() {
            format!(
                "{co_setup}{am_setup}const __r = new Response(null, {hdr_no}); {rid_set_js}{pre_dyn_js}{am_set_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); return __r;"
            )
        } else {
            let (hdr_rh, rh_vary_js) = if defer_vary {
                (
                    hdr_no.clone(),
                    "__r.headers.append(\"vary\", \"Access-Control-Request-Headers\"); ",
                )
            } else {
                let mut with_rh = base;
                append_vary_header(&mut with_rh, "Access-Control-Request-Headers");
                (header_pool.intern(204, with_rh), "")
            };
            let rh_val_expr = "__rh.split(\",\").map((h) => h.trim()).join(\",\")";
            format!(
                "{co_setup}{am_setup}const __rh = request.headers.get(\"access-control-request-headers\"); if (!__rh) {{ const __r = new Response(null, {hdr_no}); {rid_set_js}{pre_dyn_js}{am_set_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); return __r; }} const __r = new Response(null, {hdr_rh}); {rid_set_js}{pre_dyn_js}{am_set_js}{rh_vary_js}if ({ao_var}) __r.headers.set(\"access-control-allow-origin\", {ao_var}); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
            )
        };
        if (*is_async && !precomputed_dyn_co) || (am_is_async && !(precomputed_dyn_co && *is_async))
        {
            let catch_js = async_catch.unwrap_or("return __pyris_err(err);");
            return format!(
                "return (async () => {{ try {{ {core_body} }} catch (err) {{ {catch_js} }} }})();"
            );
        }
        return format!("{{ {core_body} }}");
    }

    if !outer_pre_dyn.is_empty() || cm.allow_methods_cb.is_some() {
        let hdr_no = header_pool.intern(204, base.clone());
        let co_in_js = if cm.allow_methods_cb.is_some() {
            "const __co_in = request.headers.get(\"origin\") || \"\"; "
        } else {
            ""
        };
        let ao_js = match &cm.origin {
            CorsOrigin::Any => {
                "__r.headers.set(\"access-control-allow-origin\", \"*\"); ".to_string()
            }
            CorsOrigin::Single(s) => format!(
                "if (request.headers.get(\"origin\") === {s:?}) __r.headers.set(\"access-control-allow-origin\", {s:?}); "
            ),
            CorsOrigin::List(list) if !list.is_empty() => {
                let cond = list
                    .iter()
                    .map(|s| format!("__co === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                format!(
                    "const __co = request.headers.get(\"origin\"); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); "
                )
            }
            CorsOrigin::List(_) => String::new(),
            CorsOrigin::Dynamic { .. } => unreachable!(),
        };
        let core_body = if cm.allow_headers.is_some() {
            format!(
                "{co_in_js}{am_setup}const __r = new Response(null, {hdr_no}); {rid_set_js}{pre_dyn_js}{am_set_js}{ao_js}return __r;"
            )
        } else {
            let rh_val_expr = "__rh.split(\",\").map((h) => h.trim()).join(\",\")";
            let (hdr_rh, rh_vary_js) = if defer_vary {
                (
                    hdr_no.clone(),
                    "__r.headers.append(\"vary\", \"Access-Control-Request-Headers\"); ",
                )
            } else {
                let mut with_rh = base;
                append_vary_header(&mut with_rh, "Access-Control-Request-Headers");
                (header_pool.intern(204, with_rh), "")
            };
            format!(
                "{co_in_js}{am_setup}const __rh = request.headers.get(\"access-control-request-headers\"); const __r = new Response(null, __rh ? {hdr_rh} : {hdr_no}); {rid_set_js}{pre_dyn_js}{am_set_js}{ao_js}if (__rh) {{ {rh_vary_js}__r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); }} return __r;"
            )
        };
        if am_is_async {
            let catch_js = async_catch.unwrap_or("return __pyris_err(err);");
            return format!(
                "return (async () => {{ try {{ {core_body} }} catch (err) {{ {catch_js} }} }})();"
            );
        }
        return format!("{{ {core_body} }}");
    }

    let build_no_req_hdrs_expr = |pool: &mut FusedHeaderPool| -> String {
        match &cm.origin {
            CorsOrigin::Any => {
                let mut h = base.clone();
                h.insert("access-control-allow-origin".to_string(), "*".to_string());
                let hdr = pool.intern(204, h);
                format!("new Response(null, {hdr})")
            }
            CorsOrigin::Single(s) => {
                let hdr_no = pool.intern(204, base.clone());
                let mut h_yes = base.clone();
                h_yes.insert("access-control-allow-origin".to_string(), s.clone());
                let hdr_yes = pool.intern(204, h_yes);
                format!(
                    "new Response(null, request.headers.get(\"origin\") === {s:?} ? {hdr_yes} : {hdr_no})"
                )
            }
            CorsOrigin::List(list) => {
                let hdr_no = pool.intern(204, base.clone());
                if list.is_empty() {
                    return format!("new Response(null, {hdr_no})");
                }
                let cond = list
                    .iter()
                    .map(|s| format!("__co === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                format!(
                    "((__co) => {{ const __r = new Response(null, {hdr_no}); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }})(request.headers.get(\"origin\"))"
                )
            }
            CorsOrigin::Dynamic { .. } => unreachable!(),
        }
    };

    if cm.allow_headers.is_some() {
        if let CorsOrigin::List(list) = &cm.origin {
            if !list.is_empty() {
                let hdr_no = header_pool.intern(204, base.clone());
                if list.len() <= 4 {
                    let mut chain = hdr_no;
                    for s in list.iter().rev() {
                        let mut h_yes = base.clone();
                        h_yes.insert("access-control-allow-origin".to_string(), s.clone());
                        let hdr_yes = header_pool.intern(204, h_yes);
                        chain = format!("__co === {s:?} ? {hdr_yes} : {chain}");
                    }
                    return format!(
                        "{{ const __co = request.headers.get(\"origin\"); return new Response(null, {chain}); }}"
                    );
                }
                let cond = list
                    .iter()
                    .map(|s| format!("__co === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                return format!(
                    "{{ const __co = request.headers.get(\"origin\"); const __r = new Response(null, {hdr_no}); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                );
            }
        }
        let resp = build_no_req_hdrs_expr(header_pool);
        return format!("return {resp};");
    }

    // `allowHeaders` omitted: reflect `Access-Control-Request-Headers` when present (Hono v5 parity)
    let mut with_rh = base.clone();
    append_vary_header(&mut with_rh, "Access-Control-Request-Headers");
    let rh_val_expr = "__rh.split(\",\").map((h) => h.trim()).join(\",\")";
    if let CorsOrigin::List(list) = &cm.origin {
        if !list.is_empty() {
            let hdr_no = header_pool.intern(204, base.clone());
            let hdr_rh = header_pool.intern(204, with_rh);
            let cond = list
                .iter()
                .map(|s| format!("__co === {s:?}"))
                .collect::<Vec<_>>()
                .join(" || ");
            let no_rh_branch = if list.len() <= 4 {
                let mut chain = hdr_no;
                for s in list.iter().rev() {
                    let mut h_yes = base.clone();
                    h_yes.insert("access-control-allow-origin".to_string(), s.clone());
                    let hdr_yes = header_pool.intern(204, h_yes);
                    chain = format!("__co === {s:?} ? {hdr_yes} : {chain}");
                }
                format!("if (!__rh) return new Response(null, {chain});")
            } else {
                format!(
                    "if (!__rh) {{ const __r = new Response(null, {hdr_no}); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                )
            };
            return format!(
                "{{ const __rh = request.headers.get(\"access-control-request-headers\"); const __co = request.headers.get(\"origin\"); {no_rh_branch} const __r = new Response(null, {hdr_rh}); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r; }}"
            );
        }
    }
    let fast_resp = build_no_req_hdrs_expr(header_pool);
    let slow_body = match &cm.origin {
        CorsOrigin::Any => {
            with_rh.insert("access-control-allow-origin".to_string(), "*".to_string());
            let hdr = header_pool.intern(204, with_rh);
            format!(
                "const __r = new Response(null, {hdr}); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
            )
        }
        CorsOrigin::Single(s) => {
            let hdr = header_pool.intern(204, with_rh);
            format!(
                "const __r = new Response(null, {hdr}); if (request.headers.get(\"origin\") === {s:?}) __r.headers.set(\"access-control-allow-origin\", {s:?}); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
            )
        }
        CorsOrigin::List(list) => {
            let hdr = header_pool.intern(204, with_rh);
            if list.is_empty() {
                format!(
                    "const __r = new Response(null, {hdr}); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
                )
            } else {
                let cond = list
                    .iter()
                    .map(|s| format!("__co === {s:?}"))
                    .collect::<Vec<_>>()
                    .join(" || ");
                format!(
                    "const __co = request.headers.get(\"origin\"); const __r = new Response(null, {hdr}); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); __r.headers.set(\"access-control-allow-headers\", {rh_val_expr}); return __r;"
                )
            }
        }
        CorsOrigin::Dynamic { .. } => unreachable!(),
    };
    format!(
        "{{ const __rh = request.headers.get(\"access-control-request-headers\"); if (!__rh) return {fast_resp}; {slow_body} }}"
    )
}

pub(super) fn emit_conditional_cors_headers_js(
    cm: &CorsMw,
    hdrs_expr: &str,
    skip_var: &str,
) -> String {
    let mut ops = Vec::new();
    if cm.credentials {
        ops.push(format!(
            "{hdrs_expr}.set(\"access-control-allow-credentials\", \"true\");"
        ));
    }
    if let Some(exp) = &cm.expose_headers {
        ops.push(format!(
            "{hdrs_expr}.set(\"access-control-expose-headers\", {exp:?});"
        ));
    }
    match &cm.origin {
        CorsOrigin::Any => {
            ops.push(format!(
                "{hdrs_expr}.set(\"access-control-allow-origin\", \"*\");"
            ));
        }
        CorsOrigin::Single(s) => {
            ops.push(format!(
                "if (request.headers.get(\"origin\") === {s:?}) {hdrs_expr}.set(\"access-control-allow-origin\", {s:?});"
            ));
        }
        CorsOrigin::List(list) if !list.is_empty() => {
            let cond = list
                .iter()
                .map(|s| format!("__co === {s:?}"))
                .collect::<Vec<_>>()
                .join(" || ");
            ops.push(format!(
                "const __co = request.headers.get(\"origin\"); if ({cond}) {hdrs_expr}.set(\"access-control-allow-origin\", __co);"
            ));
        }
        CorsOrigin::Dynamic { .. } => {
            ops.push(format!(
                "if (__pyris_co) {hdrs_expr}.set(\"access-control-allow-origin\", __pyris_co);"
            ));
        }
        _ => {}
    }
    if !cm.omit_vary && !matches!(cm.origin, CorsOrigin::Any) {
        ops.push(format!(
            "const __cv = {hdrs_expr}.get(\"vary\"); {hdrs_expr}.set(\"vary\", __cv ? (__cv.includes(\"Origin\") ? __cv : __cv + \", Origin\") : \"Origin\");"
        ));
    }
    format!("if (!{skip_var}) {{ {} }}", ops.join(" "))
}

pub(super) fn emit_cors_preflight_guard(
    cm: &CorsMw,
    outer_mws: &[&StaticHeaderMw],
    header_pool: &mut FusedHeaderPool,
) -> String {
    let ret = emit_cors_preflight_return(cm, outer_mws, header_pool);
    if let Some(cond) = &cm.skip_cond {
        format!("if (method === \"OPTIONS\" && !(({cond}) === true)) {ret}")
    } else {
        format!("if (method === \"OPTIONS\") {ret}")
    }
}


fn is_pure_static_header_mw(m: &StaticHeaderMw) -> bool {
    m.cors.is_none()
        && m.bearer_tokens.is_empty()
        && m.basic_auths.is_empty()
        && m.z_validators.is_empty()
        && m.define_handler_form2.is_none()
        && m.hono_validators.is_empty()
        && m.csrf_guards.is_empty()
        && m.request_ids.is_empty()
        && m.trailing_slashes.is_empty()
        && m.body_limits.is_empty()
        && m.loggers.is_empty()
        && m.timings.is_empty()
        && m.etags.is_empty()
        && m.compresses.is_empty()
        && m.caches.is_empty()
        && m.mounts.is_empty()
        && m.jwt_auths.is_empty()
        && m.pretty_jsons.is_empty()
        && m.language_detectors.is_empty()
        && !m.has_method_not_allowed
        && m.ip_restrictions.is_empty()
        && m.some_guards.is_empty()
        && m.method_overrides.is_empty()
        && m.custom_steps.is_empty()
        && m.custom_post_steps.is_empty()
        && !m
            .pre_dyn
            .iter()
            .any(|(_, v, _)| v.contains("__PYRIS_MW_") || v.starts_with("__pyris_chd"))
}

fn is_options_noop_mw(m: &StaticHeaderMw) -> bool {
    m.pre.is_empty()
        && m.pre_dyn.is_empty()
        && m.post.is_empty()
        && m.post_delete.is_empty()
        && m.cors.is_none()
        && m.bearer_tokens.is_empty()
        && m.basic_auths.is_empty()
        && m.z_validators.is_empty()
        && m.define_handler_form2.is_none()
        && m.hono_validators.is_empty()
        && m.request_ids.is_empty()
        && m.body_limits.is_empty()
        && m.loggers.is_empty()
        && m.timings.is_empty()
        && m.compresses.is_empty()
        && m.mounts.is_empty()
        && m.jwt_auths.is_empty()
        && m.language_detectors.iter().all(|ld| ld.cache_cookie.is_none())
        && m.custom_steps.is_empty()
        && m.custom_post_steps.is_empty()
        && (!m.csrf_guards.is_empty()
            || !m.trailing_slashes.is_empty()
            || !m.etags.is_empty()
            || !m.caches.is_empty()
            || !m.pretty_jsons.is_empty()
            || !m.language_detectors.is_empty())
}

pub(super) fn emit_options_preflight_fast_path(
    out: &mut String,
    app: &AppIR,
    handler_code_map: &HashMap<String, String>,
    official_mw: &OfficialMwBindings,
    jsx_ctx: &JsxContext,
    header_pool: &mut FusedHeaderPool,
) {
    if !app.dynamic_stmts.is_empty() || app.middlewares.is_empty() {
        return;
    }
    let mut sorted_mws: Vec<_> = app.middlewares.iter().collect();
    sorted_mws.sort_by_key(|m| m.order);

    let mut handled_mw_indices: HashSet<usize> = HashSet::new();
    let mut fast_branches: Vec<String> = Vec::new();

    for (k, mw) in sorted_mws.iter().enumerate() {
        if !is_simple_static_mw_path(&mw.path.raw) || mw.handlers.is_empty() {
            continue;
        }
        // Find a pure cors() handler inside this middleware entry
        let mut cors_found: Option<(usize, CorsMw, Vec<StaticHeaderMw>)> = None;
        let mut local_outers: Vec<StaticHeaderMw> = Vec::new();
        for (h_pos, h) in mw.handlers.iter().enumerate() {
            let Some(mc) = handler_code_map.get(&h.id) else {
                break;
            };
            if let Some(m) = extract_static_header_middleware(mc, official_mw) {
                if let Some(cm) = m.cors.clone() {
                    if m.bearer_tokens.is_empty()
                        && m.basic_auths.is_empty()
                        && m.z_validators.is_empty()
        && m.define_handler_form2.is_none()
        && m.hono_validators.is_empty()
                        && m.csrf_guards.is_empty()
                        && m.request_ids.is_empty()
                        && m.custom_steps.is_empty()
                        && m.custom_post_steps.is_empty()
                        && cm.skip_cond.is_none()
                        && !cm.origin.expr_uses_placeholders()
                        && !cm.allow_methods_uses_placeholders()
                    {
                        cors_found = Some((h_pos, cm, local_outers));
                    }
                    break;
                } else if is_pure_static_header_mw(&m) {
                    local_outers.push(m);
                } else if is_options_noop_mw(&m) {
                    // csrf() skips OPTIONS
                } else {
                    break;
                }
            } else if jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some() {
                // jsxRenderer is a no-op on OPTIONS 204
            } else {
                break;
            }
        }
        let Some((_, cm, local_outers)) = cors_found else {
            continue;
        };

        // Verify all earlier overlapping middlewares can be fused as outer static headers or are no-ops
        let mut outer_mws: Vec<StaticHeaderMw> = Vec::new();
        let mut ok = true;
        for j in 0..k {
            if handled_mw_indices.contains(&j) {
                continue;
            }
            let prev = sorted_mws[j];
            if !mw_paths_can_overlap(&prev.path.raw, &mw.path.raw) {
                continue;
            }
            if !mw_path_covers(&prev.path.raw, &mw.path.raw) || prev.handlers.is_empty() {
                ok = false;
                break;
            }
            for h in &prev.handlers {
                let Some(mc) = handler_code_map.get(&h.id) else {
                    ok = false;
                    break;
                };
                if let Some(m) = extract_static_header_middleware(mc, official_mw) {
                    if is_pure_static_header_mw(&m) {
                        outer_mws.push(m);
                    } else if is_options_noop_mw(&m) {
                        // no-op on OPTIONS
                    } else {
                        ok = false;
                        break;
                    }
                } else if jsx_aot::extract_jsx_renderer_middleware(mc, jsx_ctx).is_some() {
                    // no-op on OPTIONS 204
                } else {
                    ok = false;
                    break;
                }
            }
            if !ok {
                break;
            }
        }
        if !ok {
            continue;
        }
        outer_mws.extend(local_outers);
        let outer_refs: Vec<&StaticHeaderMw> = outer_mws.iter().collect();
        let ret_stmt = emit_cors_preflight_return(&cm, &outer_refs, header_pool);

        if mw.path.raw == "*" || mw.path.raw == "/*" {
            fast_branches.push(ret_stmt);
            handled_mw_indices.insert(k);
            break;
        } else if let Some(prefix) = mw.path.raw.strip_suffix("/*") {
            let prefix_slash = format!("{prefix}/");
            fast_branches.push(format!(
                "if (pathname === {prefix:?} || pathname.startsWith({prefix_slash:?})) {ret_stmt}"
            ));
            handled_mw_indices.insert(k);
        } else {
            fast_branches.push(format!("if (pathname === {:?}) {ret_stmt}", mw.path.raw));
            handled_mw_indices.insert(k);
        }
    }

    if !fast_branches.is_empty() {
        out.push_str("    if (method === \"OPTIONS\") {\n");
        for b in fast_branches {
            out.push_str(&format!("      {b}\n"));
        }
        out.push_str("    }\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cors(origin: CorsOrigin, omit_vary: bool) -> CorsMw {
        CorsMw {
            origin,
            allow_methods: "GET,HEAD,PUT,POST,DELETE,PATCH".to_string(),
            allow_methods_cb: None,
            allow_headers: None,
            expose_headers: None,
            credentials: false,
            max_age: None,
            skip_cond: None,
            omit_vary,
        }
    }

    #[test]
    fn preflight_retains_self_pre_dyn_and_set_cookie_while_dropping_overridden_dyn() {
        let cm = test_cors(CorsOrigin::Single("https://app.test".to_string()), false);

        // Single outer middleware must not treat its own non-append pre_dyn as overridden.
        let mut self_mw = StaticHeaderMw::default();
        self_mw.pre_dyn.push((
            "x-self".to_string(),
            "request.headers.get(\"x-self\") || \"1\"".to_string(),
            false,
        ));
        let mut pool = FusedHeaderPool::default();
        let self_js = emit_cors_preflight_return_ex(&cm, &[&self_mw], &mut pool, None, false);
        assert!(
            self_js.contains("x-self"),
            "outer middleware's own pre_dyn must be preserved on OPTIONS preflight: {self_js}"
        );

        // Later outer middleware's non-append pre_dyn overrides earlier non-set-cookie pre_dyn,
        // while set-cookie pre_dyn headers are always retained in order.
        let mut mw0 = StaticHeaderMw::default();
        mw0.pre_dyn.push((
            "x-tag".to_string(),
            "request.headers.get(\"x-first\") || \"a\"".to_string(),
            false,
        ));
        mw0.pre_dyn
            .push(("set-cookie".to_string(), "\"a=1\"".to_string(), true));

        let mut mw1 = StaticHeaderMw::default();
        mw1.pre_dyn.push((
            "x-tag".to_string(),
            "request.headers.get(\"x-second\") || \"b\"".to_string(),
            false,
        ));
        mw1.pre_dyn
            .push(("set-cookie".to_string(), "\"b=2\"".to_string(), false));

        let mut pool2 = FusedHeaderPool::default();
        let chain_js =
            emit_cors_preflight_return_ex(&cm, &[&mw0, &mw1], &mut pool2, None, false);
        assert!(
            !chain_js.contains("x-first"),
            "earlier non-set-cookie pre_dyn overridden by later pre_dyn must be dropped: {chain_js}"
        );
        assert!(
            chain_js.contains("x-second"),
            "later overriding pre_dyn must be emitted: {chain_js}"
        );
        assert!(
            chain_js.contains("\"a=1\"") && chain_js.contains("\"b=2\""),
            "set-cookie pre_dyn headers must never be dropped as overridden: {chain_js}"
        );
    }

    #[test]
    fn conditional_cors_headers_vary_respects_omit_vary_and_wildcard_origin() {
        let any_cors = test_cors(CorsOrigin::Any, false);
        let any_js = emit_conditional_cors_headers_js(&any_cors, "__h", "__skip");
        assert!(
            !any_js.contains("\"vary\""),
            "wildcard cors() must not emit Vary: Origin: {any_js}"
        );

        let omit_cors = test_cors(CorsOrigin::Single("https://a.test".to_string()), true);
        let omit_js = emit_conditional_cors_headers_js(&omit_cors, "__h", "__skip");
        assert!(
            !omit_js.contains("\"vary\""),
            "cors() with omit_vary=true must not emit Vary: Origin: {omit_js}"
        );

        let single_cors = test_cors(CorsOrigin::Single("https://a.test".to_string()), false);
        let single_js = emit_conditional_cors_headers_js(&single_cors, "__h", "__skip");
        assert!(
            single_js.contains("\"vary\""),
            "non-wildcard cors() with omit_vary=false must emit Vary: Origin: {single_js}"
        );
    }
}


