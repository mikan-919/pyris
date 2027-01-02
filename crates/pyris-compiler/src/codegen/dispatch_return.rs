//! Inlined response return-statement assembly, dynamic header/language-cookie wrappers,
//! and custom guard return emission for route dispatch codegen.

use std::collections::{BTreeMap, HashSet};

use super::FusedHeaderPool;
use super::dispatch::append_vary_header;
use super::dispatch_cors::emit_conditional_cors_headers_js;
use super::inliner::{InlineKind, InlineResponse};
use super::middleware_fusion::{CorsMw, CorsOrigin, LanguageDetectorMw, StaticHeaderMw};

fn format_req_id_set_stmt(req_id: &(String, bool), res_var: &str) -> String {
    let (key, is_opt) = req_id;
    if *is_opt {
        format!(
            "if (__pyris_req_id_opt !== undefined) {res_var}.headers.set({key:?}, __pyris_req_id_opt);"
        )
    } else {
        format!("{res_var}.headers.set({key:?}, __pyris_req_id);")
    }
}

pub(super) fn emit_language_detect_call(ld: &LanguageDetectorMw) -> String {
    let sup_js = format!(
        "[{}]",
        ld.supported
            .iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let comp_js = if ld.ignore_case
        && ld
            .supported
            .iter()
            .any(|s| s.bytes().any(|b| b.is_ascii_uppercase()))
    {
        format!(
            "[{}]",
            ld.supported
                .iter()
                .map(|s| format!("{:?}", s.to_lowercase()))
                .collect::<Vec<_>>()
                .join(", ")
        )
    } else {
        "null".to_string()
    };
    let conv_suffix = match &ld.convert_detected_language_expr {
        Some(conv) => format!(", {conv}"),
        None => String::new(),
    };
    format!(
        "__pyris_detect_lang(request, __url, __queryStart, pathname, {:?}, {sup_js}, {comp_js}, {}, {:?}, {:?}, {:?}, {}{conv_suffix})",
        ld.order,
        ld.ignore_case,
        ld.lookup_query,
        ld.lookup_cookie,
        ld.lookup_header,
        ld.lookup_path_index,
    )
}

pub(super) fn emit_language_detect_stmt(ld: &LanguageDetectorMw) -> String {
    let call = emit_language_detect_call(ld);
    if let Some(cond) = &ld.skip_cond {
        if ld.cache_cookie.is_some() {
            format!(
                "const __pyris_lang_skip = ({cond}) === true; const __pyris_lang_d = __pyris_lang_skip ? null : {call}; const __pyris_lang_opt = __pyris_lang_skip ? void 0 : (__pyris_lang_d || {:?});",
                ld.fallback
            )
        } else {
            format!(
                "const __pyris_lang_opt = (({cond}) === true) ? void 0 : ({call} || {:?});",
                ld.fallback
            )
        }
    } else if ld.cache_cookie.is_some() {
        format!(
            "const __pyris_lang_d = {call}; const __pyris_lang = __pyris_lang_d || {:?};",
            ld.fallback
        )
    } else {
        format!("const __pyris_lang = {call} || {:?};", ld.fallback)
    }
}

pub(super) fn format_lang_cookie_expr(prefix: &str, suffix: &str, needs_encode: bool, var: &str) -> String {
    if needs_encode {
        format!("{prefix:?} + encodeURIComponent({var}) + {suffix:?}")
    } else {
        format!("{prefix:?} + {var} + {suffix:?}")
    }
}

pub(super) fn wrap_return_with_lang_cookie(
    stmt: String,
    cookie: Option<&(String, String, bool)>,
) -> String {
    let Some((prefix, suffix, needs_encode)) = cookie else {
        return stmt;
    };
    let val_expr = format_lang_cookie_expr(prefix, suffix, *needs_encode, "__pyris_lang_d");
    let append_stmt = format!("if (__pyris_lang_d) __r.headers.append(\"set-cookie\", {val_expr});");
    if let Some(head) = stmt.strip_suffix("return __r; }") {
        return format!("{head}{append_stmt} return __r; }}");
    }
    if let Some(inner) = stmt.strip_prefix("return ").and_then(|s| s.strip_suffix(';')) {
        return format!("{{ const __r = {inner}; {append_stmt} return __r; }}");
    }
    if let Some(idx) = stmt.rfind("return ") {
        if let Some(expr) = stmt[idx + "return ".len()..].strip_suffix("; }") {
            let head = &stmt[..idx];
            return format!("{head}const __r = {expr}; {append_stmt} return __r; }}");
        }
    }
    stmt
}

pub(super) fn wrap_return_with_dyn_headers(
    stmt: String,
    dyn_headers: &[(String, String, bool)],
) -> String {
    if dyn_headers.is_empty() {
        return stmt;
    }
    let mut ops = String::new();
    for (idx, (k, v_expr, append)) in dyn_headers.iter().enumerate() {
        let dyn_key = k.strip_prefix('\0');
        if let Some(arr_expr) = v_expr.strip_prefix('\x01') {
            let arr_expr = arr_expr.trim();
            if let Some(k_expr) = dyn_key {
                ops.push_str(&format!(
                    "const __hk{idx} = {k_expr}; const __hv{idx} = {arr_expr}; if (Array.isArray(__hv{idx})) {{ __r.headers.delete(__hk{idx}); for (let __hi{idx} = 0; __hi{idx} < __hv{idx}.length; __hi{idx}++) __r.headers.append(__hk{idx}, __hv{idx}[__hi{idx}]); }} else if (__hv{idx} !== undefined) __r.headers.set(__hk{idx}, __hv{idx}); "
                ));
            } else {
                ops.push_str(&format!(
                    "const __hv{idx} = {arr_expr}; if (Array.isArray(__hv{idx})) {{ __r.headers.delete({k:?}); for (let __hi{idx} = 0; __hi{idx} < __hv{idx}.length; __hi{idx}++) __r.headers.append({k:?}, __hv{idx}[__hi{idx}]); }} else if (__hv{idx} !== undefined) __r.headers.set({k:?}, __hv{idx}); "
                ));
            }
            continue;
        }
        let trimmed = v_expr.trim();
        if trimmed == "undefined" || trimmed == "void 0" {
            if !*append {
                if let Some(k_expr) = dyn_key {
                    ops.push_str(&format!(
                        "const __hk{idx} = {k_expr}; if (String(__hk{idx}).toLowerCase() !== \"content-type\") __r.headers.delete(__hk{idx}); "
                    ));
                } else {
                    ops.push_str(&format!("__r.headers.delete({k:?}); "));
                }
            }
            continue;
        }
        let definitely_string = trimmed.starts_with('"')
            || trimmed.starts_with('\'')
            || trimmed.starts_with('`')
            || trimmed.starts_with("__pyris_sc_")
            || trimmed.starts_with("encodeURIComponent(");
        if let Some(k_expr) = dyn_key {
            if definitely_string {
                let method = if *append { "append" } else { "set" };
                ops.push_str(&format!("__r.headers.{method}({k_expr}, {v_expr}); "));
            } else if trimmed.starts_with("__pyris_chd") {
                let method = if *append { "append" } else { "set" };
                ops.push_str(&format!(
                    "if ({trimmed} !== undefined) __r.headers.{method}({k_expr}, {trimmed}); "
                ));
            } else if *append {
                ops.push_str(&format!(
                    "const __hv{idx} = {v_expr}; if (__hv{idx} !== undefined) __r.headers.append({k_expr}, __hv{idx}); "
                ));
            } else if k_expr.starts_with("__pyris_hk") || k_expr.starts_with("__pyris_chk") {
                ops.push_str(&format!(
                    "const __hv{idx} = {v_expr}; if (__hv{idx} !== undefined) __r.headers.set({k_expr}, __hv{idx}); else if (String({k_expr}).toLowerCase() !== \"content-type\") __r.headers.delete({k_expr}); "
                ));
            } else {
                ops.push_str(&format!(
                    "const __hk{idx} = {k_expr}; const __hv{idx} = {v_expr}; if (__hv{idx} !== undefined) __r.headers.set(__hk{idx}, __hv{idx}); else if (String(__hk{idx}).toLowerCase() !== \"content-type\") __r.headers.delete(__hk{idx}); "
                ));
            }
        } else if definitely_string {
            let method = if *append { "append" } else { "set" };
            ops.push_str(&format!("__r.headers.{method}({k:?}, {v_expr}); "));
        } else if trimmed.starts_with("__pyris_cha") {
            ops.push_str(&format!(
                "for (const __hv{idx} of {trimmed}) __r.headers.append({k:?}, __hv{idx}); "
            ));
        } else if trimmed.starts_with("__pyris_chd") {
            let method = if *append { "append" } else { "set" };
            ops.push_str(&format!(
                "if ({trimmed} !== undefined) __r.headers.{method}({k:?}, {trimmed}); "
            ));
        } else if *append {
            ops.push_str(&format!(
                "const __hv{idx} = {v_expr}; if (__hv{idx} !== undefined) __r.headers.append({k:?}, __hv{idx}); "
            ));
        } else {
            ops.push_str(&format!(
                "const __hv{idx} = {v_expr}; if (__hv{idx} !== undefined) __r.headers.set({k:?}, __hv{idx}); else __r.headers.delete({k:?}); "
            ));
        }
    }
    let ops = ops.trim_end();
    if ops.is_empty() {
        return stmt;
    }
    if let Some(head) = stmt.strip_suffix("return __r; }") {
        return format!("{head}{ops} return __r; }}");
    }
    if let Some(inner) = stmt.strip_prefix("return ").and_then(|s| s.strip_suffix(';')) {
        return format!("{{ const __r = {inner}; {ops} return __r; }}");
    }
    if let Some(idx) = stmt.rfind("return ") {
        if let Some(expr) = stmt[idx + "return ".len()..].strip_suffix("; }") {
            let head = &stmt[..idx];
            return format!("{head}const __r = {expr}; {ops} return __r; }}");
        }
    }
    stmt
}

pub(super) fn build_inlined_return_stmt(
    res: &InlineResponse,
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    inlined_on_error: Option<&InlineResponse>,
) -> Option<String> {
    let stmt =
        build_inlined_return_stmt_inner(res, mws, head_aware, header_pool, inlined_on_error)?;
    if matches!(res.kind, InlineKind::Throw) {
        return Some(stmt);
    }
    let mw_post_handles_location = mws.iter().any(|m| {
        m.post.iter().any(|(k, _)| k.eq_ignore_ascii_case("location"))
            || m.post_delete
                .iter()
                .any(|k| k.eq_ignore_ascii_case("location"))
    });
    let is_fused_redirect_dyn = matches!(res.kind, InlineKind::RedirectDynamic)
        && !(mws.is_empty() && res.extra_headers.is_empty() && res.dyn_headers.is_empty());
    let static_redir_override = match &res.kind {
        InlineKind::RedirectStatic(loc)
            if !mw_post_handles_location
                && res
                    .dyn_headers
                    .iter()
                    .any(|(k, _, _)| k.eq_ignore_ascii_case("location")) =>
        {
            Some(format!("{loc:?}"))
        }
        _ => None,
    };
    let stmt = if is_fused_redirect_dyn && !mw_post_handles_location {
        let mut dyn_hdrs = res.dyn_headers.clone();
        dyn_hdrs.push(("location".to_string(), res.body_expr.clone(), false));
        wrap_return_with_dyn_headers(stmt, &dyn_hdrs)
    } else if let Some(loc_lit) = static_redir_override {
        let mut dyn_hdrs = res.dyn_headers.clone();
        dyn_hdrs.push(("location".to_string(), loc_lit, false));
        wrap_return_with_dyn_headers(stmt, &dyn_hdrs)
    } else {
        wrap_return_with_dyn_headers(stmt, &res.dyn_headers)
    };
    let dyn_lang_cookie = mws.iter().rev().find_map(|m| {
        m.language_detectors
            .iter()
            .rev()
            .find_map(|ld| ld.cache_cookie.as_ref())
    });
    Some(wrap_return_with_lang_cookie(stmt, dyn_lang_cookie))
}

pub(super) fn mws_have_headers(mws: &[StaticHeaderMw]) -> bool {
    mws.iter().any(|m| {
        !m.pre.is_empty()
            || !m.post.is_empty()
            || !m.post_delete.is_empty()
            || m.cors.is_some()
            || !m.request_ids.is_empty()
    })
}

fn build_inlined_return_stmt_inner(
    res: &InlineResponse,
    mws: &[StaticHeaderMw],
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
    inlined_on_error: Option<&InlineResponse>,
) -> Option<String> {
    if matches!(res.kind, InlineKind::Throw) {
        let has_static_hdr_mw = mws
            .iter()
            .any(|m| !m.pre.is_empty() || !m.post.is_empty() || !m.post_delete.is_empty());
        if has_static_hdr_mw {
            let oe = inlined_on_error?;
            let oe_steps = super::dispatch_inlined::emit_inlined_steps(
                &oe.steps,
                mws,
                head_aware,
                header_pool,
                None,
            )?;
            let oe_ret = build_inlined_return_stmt(oe, mws, head_aware, header_pool, None)?;
            let body = if oe_steps.is_empty() {
                oe_ret
            } else {
                format!("{} {oe_ret}", oe_steps.join(" "))
            };
            let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
            let bytes = res.body_expr.as_bytes();
            let refs_err = res.body_expr.match_indices("err").any(|(idx, _)| {
                (idx == 0 || !is_ident_byte(bytes[idx - 1]))
                    && (idx + 3 >= bytes.len() || !is_ident_byte(bytes[idx + 3]))
            });
            return Some(if refs_err {
                format!("return ((err) => {{ {body} }})({});", res.body_expr)
            } else {
                format!("{{ const err = {}; {body} }}", res.body_expr)
            });
        }
        return Some(format!("throw {};", res.body_expr));
    }
    let status = res.status;
    let body_expr = &res.body_expr;

    if mws.is_empty() && res.extra_headers.is_empty() && res.dyn_headers.is_empty() {
        if let Some(st_expr) = &res.status_expr {
            let (get_expr, head_expr) = match &res.kind {
                InlineKind::Text | InlineKind::Body => (
                    format!("new Response({body_expr}, {{ status: {st_expr} }})"),
                    format!("new Response(null, {{ status: {st_expr} }})"),
                ),
                InlineKind::Json => (
                    format!("new Response({body_expr}, {{ status: {st_expr}, headers: {{ \"content-type\": \"application/json; charset=UTF-8\" }} }})"),
                    format!("new Response(null, {{ status: {st_expr}, headers: {{ \"content-type\": \"application/json; charset=UTF-8\" }} }})"),
                ),
                InlineKind::Html => (
                    format!("new Response({body_expr}, {{ status: {st_expr}, headers: {{ \"content-type\": \"text/html; charset=UTF-8\" }} }})"),
                    format!("new Response(null, {{ status: {st_expr}, headers: {{ \"content-type\": \"text/html; charset=UTF-8\" }} }})"),
                ),
                InlineKind::RedirectStatic(loc) => {
                    let expr = format!(
                        "new Response(null, {{ status: {st_expr}, headers: {{ location: {loc:?} }} }})"
                    );
                    (expr.clone(), expr)
                }
                InlineKind::RedirectDynamic => {
                    let expr = format!(
                        "new Response(null, {{ status: {st_expr}, headers: {{ location: {body_expr} }} }})"
                    );
                    (expr.clone(), expr)
                }
                InlineKind::RawResponse => (body_expr.clone(), body_expr.clone()),
                InlineKind::Throw => unreachable!(),
            };
            return Some(if head_aware && get_expr != head_expr {
                format!("return __isHead ? {head_expr} : {get_expr};")
            } else {
                format!("return {get_expr};")
            });
        }
        let (get_expr, head_expr) = match &res.kind {
            InlineKind::Text | InlineKind::Body => {
                if status == 200 {
                    (
                        format!("new Response({body_expr})"),
                        "new Response(null)".to_string(),
                    )
                } else {
                    let hdr = header_pool.intern(status, BTreeMap::new());
                    (
                        format!("new Response({body_expr}, {hdr})"),
                        format!("new Response(null, {hdr})"),
                    )
                }
            }
            InlineKind::Json => {
                if status == 200 {
                    (
                        format!("new Response({body_expr}, __JSON_200)"),
                        "new Response(null, __JSON_200)".to_string(),
                    )
                } else {
                    let mut h = BTreeMap::new();
                    h.insert(
                        "content-type".to_string(),
                        "application/json; charset=UTF-8".to_string(),
                    );
                    let hdr = header_pool.intern(status, h);
                    (
                        format!("new Response({body_expr}, {hdr})"),
                        format!("new Response(null, {hdr})"),
                    )
                }
            }
            InlineKind::Html => {
                if status == 200 {
                    (
                        format!("new Response({body_expr}, __HTML_200)"),
                        "new Response(null, __HTML_200)".to_string(),
                    )
                } else {
                    let mut h = BTreeMap::new();
                    h.insert(
                        "content-type".to_string(),
                        "text/html; charset=UTF-8".to_string(),
                    );
                    let hdr = header_pool.intern(status, h);
                    (
                        format!("new Response({body_expr}, {hdr})"),
                        format!("new Response(null, {hdr})"),
                    )
                }
            }
            InlineKind::RedirectStatic(loc) => {
                let mut h = BTreeMap::new();
                h.insert("location".to_string(), loc.clone());
                let hdr = header_pool.intern(status, h);
                let expr = format!("new Response(null, {hdr})");
                (expr.clone(), expr)
            }
            InlineKind::RedirectDynamic => {
                let expr = format!(
                    "new Response(null, {{ status: {status}, headers: {{ location: {body_expr} }} }})"
                );
                (expr.clone(), expr)
            }
            InlineKind::RawResponse => (body_expr.clone(), body_expr.clone()),
            InlineKind::Throw => unreachable!(),
        };
        return Some(if head_aware && get_expr != head_expr {
            format!("return __isHead ? {head_expr} : {get_expr};")
        } else {
            format!("return {get_expr};")
        });
    }

    if matches!(res.kind, InlineKind::RawResponse)
        && !mws_have_headers(mws)
        && res.extra_headers.is_empty()
        && res.dyn_headers.is_empty()
    {
        return Some(format!("return {body_expr};"));
    }
    if matches!(res.kind, InlineKind::RawResponse) {
        return None;
    }
    // For RedirectDynamic on the fused path, `res.body_expr` carries the dynamic Location URL
    // (applied via `wrap_return_with_dyn_headers` in `build_inlined_return_stmt`), while the HTTP
    // response body itself must always be `null`.
    let body_expr: &str = if matches!(res.kind, InlineKind::RedirectDynamic) {
        "null"
    } else {
        body_expr.as_str()
    };
    let mut headers = BTreeMap::new();
    let mut dyn_req_id_hdr: Option<(String, bool)> = None;
    let mut dyn_cors_origin: Option<&CorsOrigin> = None;
    let mut cond_cors: Option<&CorsMw> = None;
    for mw in mws {
        for (k, v) in &mw.pre {
            headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        if let Some(cm) = &mw.cors {
            if cm.skip_cond.is_some() {
                cond_cors = Some(cm);
                dyn_cors_origin = None;
            } else {
                cond_cors = None;
                if cm.credentials {
                    headers.insert(
                        "access-control-allow-credentials".to_string(),
                        "true".to_string(),
                    );
                }
                if let Some(exp) = &cm.expose_headers {
                    headers.insert("access-control-expose-headers".to_string(), exp.clone());
                }
                match &cm.origin {
                    CorsOrigin::Any => {
                        headers.insert("access-control-allow-origin".to_string(), "*".to_string());
                        dyn_cors_origin = None;
                    }
                    CorsOrigin::Single(_) | CorsOrigin::List(_) | CorsOrigin::Dynamic { .. } => {
                        headers.remove("access-control-allow-origin");
                        dyn_cors_origin = Some(&cm.origin);
                    }
                }
            }
        }
        for rid in &mw.request_ids {
            if let Some(hname) = &rid.header_name {
                let low = hname.to_ascii_lowercase();
                headers.remove(&low);
                dyn_req_id_hdr = Some((low, rid.skip_cond.is_some()));
            }
        }
    }
    match &res.kind {
        InlineKind::Json => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "application/json; charset=UTF-8".to_string());
        }
        InlineKind::Html => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "text/html; charset=UTF-8".to_string());
        }
        InlineKind::Text => {
            headers
                .entry("content-type".to_string())
                .or_insert_with(|| "text/plain; charset=UTF-8".to_string());
        }
        InlineKind::RedirectStatic(loc) => {
            headers.insert("location".to_string(), loc.clone());
        }
        InlineKind::Body
        | InlineKind::RedirectDynamic
        | InlineKind::RawResponse
        | InlineKind::Throw => {}
    }
    let mut seen_extra_keys = HashSet::with_capacity(res.extra_headers.len());
    let has_dup_extra = res
        .extra_headers
        .iter()
        .any(|(k, _)| !seen_extra_keys.insert(k.to_ascii_lowercase()));
    if has_dup_extra {
        if dyn_cors_origin.is_some()
            || cond_cors.is_some()
            || dyn_req_id_hdr.is_some()
            || res.status_expr.is_some()
        {
            return None;
        }
        let mut post_overwritten = HashSet::new();
        for mw in mws.iter().rev() {
            if let Some(cm) = &mw.cors {
                if cm.skip_cond.is_none() && !cm.omit_vary && !matches!(cm.origin, CorsOrigin::Any) {
                    append_vary_header(&mut headers, "Origin");
                }
            }
            for (k, v) in &mw.post {
                let low = k.to_ascii_lowercase();
                post_overwritten.insert(low.clone());
                headers.insert(low, v.clone());
            }
            for k in &mw.post_delete {
                let low = k.to_ascii_lowercase();
                post_overwritten.insert(low.clone());
                headers.remove(&low);
            }
        }
        let mut pairs: Vec<(String, String)> = headers
            .into_iter()
            .filter(|(k, _)| post_overwritten.contains(k) || !seen_extra_keys.contains(k))
            .collect();
        for (k, v) in &res.extra_headers {
            let low = k.to_ascii_lowercase();
            if !post_overwritten.contains(&low) {
                pairs.push((low, v.clone()));
            }
        }
        let init_const = header_pool.intern_pairs(status, pairs);
        return Some(if head_aware && body_expr != "null" {
            format!("return __isHead ? new Response(null, {init_const}) : new Response({body_expr}, {init_const});")
        } else {
            format!("return new Response({body_expr}, {init_const});")
        });
    }
    for (k, v) in &res.extra_headers {
        let low = k.to_ascii_lowercase();
        if dyn_req_id_hdr.as_ref().is_some_and(|(rk, _)| rk == &low) {
            dyn_req_id_hdr = None;
        }
        headers.insert(low, v.clone());
    }
    for mw in mws.iter().rev() {
        if let Some(cm) = &mw.cors {
            if cm.skip_cond.is_none() && !cm.omit_vary && !matches!(cm.origin, CorsOrigin::Any) {
                append_vary_header(&mut headers, "Origin");
            }
        }
        for (k, v) in &mw.post {
            let low = k.to_ascii_lowercase();
            if dyn_req_id_hdr.as_ref().is_some_and(|(rk, _)| rk == &low) {
                dyn_req_id_hdr = None;
            }
            headers.insert(low, v.clone());
        }
        for k in &mw.post_delete {
            let low = k.to_ascii_lowercase();
            if dyn_req_id_hdr.as_ref().is_some_and(|(rk, _)| rk == &low) {
                dyn_req_id_hdr = None;
            }
            headers.remove(&low);
        }
    }
    let is_null_body = matches!(res.kind, InlineKind::RedirectStatic(_)) || body_expr == "null";
    if let Some(st_expr) = &res.status_expr {
        let init_js = if headers.is_empty() {
            format!("{{ status: {st_expr} }}")
        } else {
            let hdr_pairs: Vec<String> = headers
                .iter()
                .map(|(k, v)| format!("{k:?}: {v:?}"))
                .collect();
            format!("{{ status: {st_expr}, headers: {{ {} }} }}", hdr_pairs.join(", "))
        };
        if dyn_cors_origin.is_none() && cond_cors.is_none() && dyn_req_id_hdr.is_none() {
            return Some(if is_null_body {
                format!("return new Response(null, {init_js});")
            } else if head_aware {
                format!("return __isHead ? new Response(null, {init_js}) : new Response({body_expr}, {init_js});")
            } else {
                format!("return new Response({body_expr}, {init_js});")
            });
        }
        let mk_res = if is_null_body {
            format!("const __r = new Response(null, {init_js});")
        } else if head_aware {
            format!("const __r = __isHead ? new Response(null, {init_js}) : new Response({body_expr}, {init_js});")
        } else {
            format!("const __r = new Response({body_expr}, {init_js});")
        };
        let mut stmts = vec![mk_res];
        if let Some(req_id) = &dyn_req_id_hdr {
            stmts.push(format_req_id_set_stmt(req_id, "__r"));
        }
        if let Some(cm) = cond_cors {
            stmts.push(emit_conditional_cors_headers_js(
                cm,
                "__r.headers",
                "__pyris_cors_skip",
            ));
        } else if let Some(cors_origin) = dyn_cors_origin {
            match cors_origin {
                CorsOrigin::Dynamic { .. } => {
                    stmts.push(
                        "if (__pyris_co) __r.headers.set(\"access-control-allow-origin\", __pyris_co);"
                            .to_string(),
                    );
                }
                CorsOrigin::Single(s) => {
                    stmts.push(format!(
                        "const __co = request.headers.get(\"origin\"); if (__co === {s:?}) __r.headers.set(\"access-control-allow-origin\", __co);"
                    ));
                }
                CorsOrigin::List(list) if !list.is_empty() => {
                    let cond = list
                        .iter()
                        .map(|s| format!("__co === {s:?}"))
                        .collect::<Vec<_>>()
                        .join(" || ");
                    stmts.push(format!(
                        "const __co = request.headers.get(\"origin\"); if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co);"
                    ));
                }
                _ => {}
            }
        }
        stmts.push("return __r;".to_string());
        return Some(format!("{{ {} }}", stmts.join(" ")));
    }
    if let Some(cm) = cond_cors {
        let base_hdr = header_pool.intern(status, headers);
        let mk_res = if head_aware && !is_null_body {
            format!(
                "const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr});"
            )
        } else {
            format!("const __r = new Response({body_expr}, {base_hdr});")
        };
        let cors_stmt = emit_conditional_cors_headers_js(cm, "__r.headers", "__pyris_cors_skip");
        if let Some(req_id) = &dyn_req_id_hdr {
            let rid_stmt = format_req_id_set_stmt(req_id, "__r");
            return Some(format!("{{ {mk_res} {rid_stmt} {cors_stmt} return __r; }}"));
        }
        return Some(format!("{{ {mk_res} {cors_stmt} return __r; }}"));
    }
    if let Some(cors_origin) = dyn_cors_origin {
        match (cors_origin, &dyn_req_id_hdr) {
            (CorsOrigin::Dynamic { .. }, req_id_opt) => {
                let base_hdr = header_pool.intern(status, headers);
                let mk_res = if head_aware && !is_null_body {
                    format!(
                        "const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr});"
                    )
                } else {
                    format!("const __r = new Response({body_expr}, {base_hdr});")
                };
                if let Some(req_id) = req_id_opt {
                    let rid_stmt = format_req_id_set_stmt(req_id, "__r");
                    return Some(format!(
                        "{{ {mk_res} {rid_stmt} if (__pyris_co) __r.headers.set(\"access-control-allow-origin\", __pyris_co); return __r; }}"
                    ));
                }
                return Some(format!(
                    "{{ {mk_res} if (__pyris_co) __r.headers.set(\"access-control-allow-origin\", __pyris_co); return __r; }}"
                ));
            }
            (CorsOrigin::Single(s), None) => {
                let hdr_no = header_pool.intern(status, headers.clone());
                let mut h_yes = headers;
                h_yes.insert("access-control-allow-origin".to_string(), s.clone());
                let hdr_yes = header_pool.intern(status, h_yes);
                let init_expr = format!(
                    "request.headers.get(\"origin\") === {s:?} ? {hdr_yes} : {hdr_no}"
                );
                return Some(if head_aware && !is_null_body {
                    format!("{{ const __h = {init_expr}; return __isHead ? new Response(null, __h) : new Response({body_expr}, __h); }}")
                } else {
                    format!("return new Response({body_expr}, {init_expr});")
                });
            }
            (CorsOrigin::List(list), None) if !list.is_empty() && list.len() <= 4 => {
                let hdr_no = header_pool.intern(status, headers.clone());
                let mut chain = hdr_no;
                for s in list.iter().rev() {
                    let mut h_yes = headers.clone();
                    h_yes.insert("access-control-allow-origin".to_string(), s.clone());
                    let hdr_yes = header_pool.intern(status, h_yes);
                    chain = format!("__co === {s:?} ? {hdr_yes} : {chain}");
                }
                return Some(if head_aware && !is_null_body {
                    format!("{{ const __co = request.headers.get(\"origin\"); const __h = {chain}; return __isHead ? new Response(null, __h) : new Response({body_expr}, __h); }}")
                } else {
                    format!("{{ const __co = request.headers.get(\"origin\"); return new Response({body_expr}, {chain}); }}")
                });
            }
            (origin, req_id_opt) => {
                let cond = match origin {
                    CorsOrigin::Single(s) => format!("__co === {s:?}"),
                    CorsOrigin::List(list) if !list.is_empty() => list
                        .iter()
                        .map(|s| format!("__co === {s:?}"))
                        .collect::<Vec<_>>()
                        .join(" || "),
                    _ => "false".to_string(),
                };
                if !headers.is_empty() || req_id_opt.as_ref().is_some_and(|(_, opt)| *opt) {
                    let base_hdr = header_pool.intern(status, headers);
                    let mk_res = if head_aware && !is_null_body {
                        format!("const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr});")
                    } else {
                        format!("const __r = new Response({body_expr}, {base_hdr});")
                    };
                    if let Some(req_id) = req_id_opt {
                        let rid_stmt = format_req_id_set_stmt(req_id, "__r");
                        return Some(format!(
                            "{{ const __co = request.headers.get(\"origin\"); {mk_res} {rid_stmt} if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                        ));
                    }
                    return Some(format!(
                        "{{ const __co = request.headers.get(\"origin\"); {mk_res} if ({cond}) __r.headers.set(\"access-control-allow-origin\", __co); return __r; }}"
                    ));
                }
                let mut base_entries: Vec<String> = Vec::new();
                if let Some((req_id_key, _)) = req_id_opt {
                    base_entries.push(format!("{req_id_key:?}: __pyris_req_id"));
                }
                let nomatch_init = if req_id_opt.is_some() {
                    format!(
                        "{{ status: {status}, headers: {{ {} }} }}",
                        base_entries.join(", ")
                    )
                } else {
                    header_pool.intern(status, headers)
                };
                let mut matched_entries = base_entries;
                matched_entries.push("\"access-control-allow-origin\": __co".to_string());
                let matched_init = format!(
                    "{{ status: {status}, headers: {{ {} }} }}",
                    matched_entries.join(", ")
                );
                let init_var = format!(
                    "const __co = request.headers.get(\"origin\"); const __h = ({cond}) ? {matched_init} : {nomatch_init};"
                );
                return Some(if head_aware && !is_null_body {
                    format!("{{ {init_var} return __isHead ? new Response(null, __h) : new Response({body_expr}, __h); }}")
                } else {
                    format!("{{ {init_var} return new Response({body_expr}, __h); }}")
                });
            }
        }
    }
    if let Some(req_id) = &dyn_req_id_hdr {
        let (req_id_key, is_opt) = req_id;
        if !headers.is_empty() || *is_opt {
            let base_hdr = header_pool.intern(status, headers);
            let rid_stmt = format_req_id_set_stmt(req_id, "__r");
            return Some(if head_aware && !is_null_body {
                format!(
                    "{{ const __r = __isHead ? new Response(null, {base_hdr}) : new Response({body_expr}, {base_hdr}); {rid_stmt} return __r; }}"
                )
            } else {
                format!(
                    "{{ const __r = new Response({body_expr}, {base_hdr}); {rid_stmt} return __r; }}"
                )
            });
        }
        let init_expr = format!("{{ status: {status}, headers: {{ {req_id_key:?}: __pyris_req_id }} }}");
        return Some(if head_aware && !is_null_body {
            format!("return __isHead ? new Response(null, {init_expr}) : new Response({body_expr}, {init_expr});")
        } else {
            format!("return new Response({body_expr}, {init_expr});")
        });
    }
    let hdr = header_pool.intern(status, headers);
    Some(if head_aware && !is_null_body {
        format!("return __isHead ? new Response(null, {hdr}) : new Response({body_expr}, {hdr});")
    } else {
        format!("return new Response({body_expr}, {hdr});")
    })
}

pub(super) fn emit_custom_guard_return(
    res: &InlineResponse,
    _is_throw: bool,
    outer_mws: &[&StaticHeaderMw],
    mw_prefix: &str,
    head_aware: bool,
    header_pool: &mut FusedHeaderPool,
) -> Option<String> {
    let mut dyn_headers: Vec<(String, String, bool)> = Vec::new();
    for (oi, outer) in outer_mws.iter().enumerate() {
        for (k, v, append) in &outer.pre_dyn {
            if k.contains("__PYRIS_MW_") || v.contains("__PYRIS_MW_") {
                continue;
            }
            if !*append {
                let overridden_by_later_outer = outer_mws[oi + 1..]
                    .iter()
                    .any(|m| m.pre.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k)))
                    || outer_mws
                        .iter()
                        .any(|m| m.post.iter().any(|(pk, _)| pk.eq_ignore_ascii_case(k)));
                let overridden_by_res = res
                    .extra_headers
                    .iter()
                    .any(|(ek, _)| ek.eq_ignore_ascii_case(k));
                if overridden_by_later_outer || overridden_by_res {
                    continue;
                }
            }
            dyn_headers.push((k.clone(), v.clone(), *append));
        }
    }
    dyn_headers.extend(res.dyn_headers.iter().map(|(k, v, append)| {
        (
            k.replace("__PYRIS_MW_", mw_prefix),
            v.replace("__PYRIS_MW_", mw_prefix),
            *append,
        )
    }));
    let rewritten_res = InlineResponse {
        kind: res.kind.clone(),
        body_expr: res.body_expr.replace("__PYRIS_MW_", mw_prefix),
        status: res.status,
        status_expr: res.status_expr.as_ref().map(|s| s.replace("__PYRIS_MW_", mw_prefix)),
        extra_headers: res.extra_headers.clone(),
        dyn_headers,
        preamble: Vec::new(),
        steps: Vec::new(),
        has_user_call: res.has_user_call,
        is_async: false,
    };
    let eff_mws: Vec<StaticHeaderMw> = outer_mws
        .iter()
        .map(|outer| StaticHeaderMw {
            pre: outer.pre.clone(),
            post: outer.post.clone(),
            post_delete: outer.post_delete.clone(),
            cors: outer.cors.clone(),
            request_ids: outer.request_ids.clone(),
            ..Default::default()
        })
        .collect();
    if matches!(rewritten_res.kind, InlineKind::RawResponse)
        && rewritten_res.body_expr.starts_with("__pyris_auth_err(")
    {
        let body = &rewritten_res.body_expr;
        let ret_expr = if head_aware {
            "__isHead ? new Response(null, { status: __ar.status, headers: __ar.headers }) : __ar"
        } else {
            "__ar"
        };
        if !mws_have_headers(&eff_mws) && rewritten_res.dyn_headers.is_empty() {
            return Some(if head_aware {
                format!("{{ const __ar = {body}; return {ret_expr}; }}")
            } else {
                format!("return {body};")
            });
        }
        let outer_probe = InlineResponse {
            kind: InlineKind::Body,
            body_expr: "null".to_string(),
            status: rewritten_res.status,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: rewritten_res.dyn_headers,
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: false,
            is_async: false,
        };
        let outer_stmt =
            build_inlined_return_stmt(&outer_probe, &eff_mws, false, header_pool, None)?;
        return Some(format!(
            "{{ const __ar = {body}; const __or = (() => {{ {outer_stmt} }})(); __or.headers.forEach((__v, __k) => {{ if (__k === \"set-cookie\") __ar.headers.append(__k, __v); else if (!__ar.headers.has(__k)) __ar.headers.set(__k, __v); }}); return {ret_expr}; }}"
        ));
    }
    build_inlined_return_stmt(&rewritten_res, &eff_mws, head_aware, header_pool, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_dynamic_post_delete_location_suppresses_dyn_location_set() {
        let res = InlineResponse {
            kind: InlineKind::RedirectDynamic,
            body_expr: "\"/target\"".to_string(),
            status: 302,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: false,
            is_async: false,
        };
        let mw = StaticHeaderMw {
            post_delete: vec!["Location".to_string()],
            ..Default::default()
        };
        let mut pool = FusedHeaderPool::default();
        let stmt = build_inlined_return_stmt(&res, &[mw], false, &mut pool, None)
            .expect("should build return stmt");
        assert!(
            !stmt.contains(r#".headers.set("location""#),
            "post_delete of Location must suppress re-setting location header: {stmt}"
        );
    }

    #[test]
    fn emit_custom_guard_return_does_not_self_override_same_mw_pre_dyn() {
        let res = InlineResponse {
            kind: InlineKind::Text,
            body_expr: "\"denied\"".to_string(),
            status: 403,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: false,
            is_async: false,
        };
        let outer = StaticHeaderMw {
            pre: vec![("x-trace".to_string(), "init".to_string())],
            pre_dyn: vec![(
                "x-trace".to_string(),
                r#"request.headers.get("x-id") ?? "none""#.to_string(),
                false,
            )],
            ..Default::default()
        };
        let mut pool = FusedHeaderPool::default();
        let stmt = emit_custom_guard_return(&res, false, &[&outer], "__mw0_", false, &mut pool)
            .expect("should build guard return stmt");
        assert!(
            stmt.contains(r#".headers.set("x-trace""#),
            "same outer mw pre must not override its own pre_dyn header: {stmt}"
        );
    }

    #[test]
    fn emit_custom_guard_return_skips_outer_pre_dyn_with_mw_local_value_placeholder() {
        let res = InlineResponse {
            kind: InlineKind::Text,
            body_expr: "\"denied\"".to_string(),
            status: 403,
            status_expr: None,
            extra_headers: Vec::new(),
            dyn_headers: Vec::new(),
            preamble: Vec::new(),
            steps: Vec::new(),
            has_user_call: false,
            is_async: false,
        };
        let outer = StaticHeaderMw {
            pre_dyn: vec![("x-tag".to_string(), "__PYRIS_MW_tag".to_string(), false)],
            ..Default::default()
        };
        let mut pool = FusedHeaderPool::default();
        let stmt = emit_custom_guard_return(&res, false, &[&outer], "__mw0_", false, &mut pool)
            .expect("should build guard return stmt");
        assert!(
            !stmt.contains("__PYRIS_MW_"),
            "outer pre_dyn referencing __PYRIS_MW_ value must be skipped: {stmt}"
        );
    }
}
